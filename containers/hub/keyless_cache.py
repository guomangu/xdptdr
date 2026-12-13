#!/usr/bin/env python3
"""
LOT 1 — Cache persistant « zero-key » en SQLite WAL + file de requêtes à
backoff exponentiel avec rotation automatique du circuit Tor sur HTTP 403/429.

- Base locale `hub-data/keyless_cache.db`, `PRAGMA journal_mode=WAL` +
  `PRAGMA synchronous=NORMAL` (léger, résistant aux coupures).
- TTL par source (ex. : 3600 s InternetDB, 86400 s crt.sh, 1800 s Dark Web).
- `RateLimitQueue` : backoff `t = min(30, 2^n + jitter)` et déclenchement de
  `TorCircuitManager.renew_circuit()` sur statut HTTP 403 ou 429.

100 % bibliothèque standard Python 3.11.
"""

import asyncio
import contextlib
import hashlib
import hmac
import json
import os
import random
import stat
import threading
import time
from pathlib import Path

import vault_crypto
import vault_storage

DATA_DIR = Path(os.environ.get("HUB_DATA_DIR", "/data"))
CACHE_DB_PATH = DATA_DIR / "keyless_cache.db"

# TTL par source (secondes) — surchargeable par source
DEFAULT_TTLS = {
    "internetdb": 3600,
    "crtsh": 86400,
    "wayback": 86400,
    "ripestat": 86400,
    "doh": 1800,
    "otx": 3600,
    "darkweb": 1800,
    "socmint": 3600,
    "netrecon": 3600,
    "_default": 3600,
}

MAX_BACKOFF_DELAY = 30.0
CACHE_SCHEMA_VERSION = 2
_DB_LOCKS = {}
_DB_LOCKS_GUARD = threading.Lock()


@contextlib.contextmanager
def _connect(db_path):
    """Open a private WAL connection and always close it after the transaction."""
    db_path = Path(db_path)
    for path in (db_path, Path(f"{db_path}-wal"), Path(f"{db_path}-shm"), Path(f"{db_path}-journal")):
        try:
            info = path.lstat()
        except FileNotFoundError:
            continue
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
            raise ValueError("keyless cache database and sidecars must be regular files, never symlinks")
    conn = vault_storage.connect(db_path)
    try:
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def _db_lock_for(path):
    key = str(Path(path).resolve(strict=False))
    with _DB_LOCKS_GUARD:
        return _DB_LOCKS.setdefault(key, threading.RLock())


def _keyless_cache_schema_is_current(conn):
    columns = {row["name"] for row in conn.execute("PRAGMA table_info(keyless_cache)").fetchall()}
    primary_key = [
        row["name"] for row in sorted(
            conn.execute("PRAGMA table_info(keyless_cache)").fetchall(),
            key=lambda row: int(row["pk"] or 0),
        ) if int(row["pk"] or 0)
    ]
    return (
        conn.execute("PRAGMA user_version").fetchone()[0] == CACHE_SCHEMA_VERSION
        and {"inv_id", "source", "query_key", "payload", "created_at", "ttl", "hits"}.issubset(columns)
        and primary_key == ["inv_id", "source", "query_key"]
        and conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='keyless_cache_meta'"
        ).fetchone() is not None
    )


def _discard_cache_database(db_path):
    """Remove a legacy derived-cache file and SQLite sidecars below its private root."""
    db_path = Path(db_path)
    root = vault_storage.ensure_private_dir(db_path.parent)
    expected = vault_storage.resolve_under_root(root, db_path.name)
    paths = [expected, Path(f"{expected}-wal"), Path(f"{expected}-shm"), Path(f"{expected}-journal")]
    for path in paths:
        safe = vault_storage.resolve_under_root(root, path.name)
        try:
            info = safe.lstat()
        except FileNotFoundError:
            continue
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
            raise ValueError("keyless cache migration refuses a non-regular database file")
    for path in paths:
        safe = vault_storage.resolve_under_root(root, path.name)
        try:
            safe.unlink()
        except FileNotFoundError:
            pass
    try:
        dir_fd = os.open(root, os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    except OSError:
        pass


class KeylessCache:
    """Investigation-scoped SQLite cache with keyed query fingerprints and TTL."""

    def __init__(self, db_path=None, now_fn=None, ttls=None):
        requested_path = Path(db_path) if db_path else CACHE_DB_PATH
        if requested_path.name in ("", ".", ".."):
            raise ValueError("keyless cache database path must name a file")
        parent = vault_storage.ensure_private_dir(requested_path.parent)
        self.db_path = parent / requested_path.name
        try:
            db_info = self.db_path.lstat()
        except FileNotFoundError:
            db_info = None
        if db_info is not None and (stat.S_ISLNK(db_info.st_mode) or not stat.S_ISREG(db_info.st_mode)):
            raise ValueError("keyless cache database path must be a regular file, never a symlink")
        self._now = now_fn or time.time
        self.ttls = dict(DEFAULT_TTLS)
        if ttls:
            self.ttls.update(ttls)
        self._lock = _db_lock_for(self.db_path)
        master_key = vault_crypto.get_or_create_secret_key(
            parent, parent / "vault_secret.key"
        )
        self._query_hmac_key = hmac.new(
            master_key, b"xdptdr:keyless-cache:query-key:v1\0", hashlib.sha256
        ).digest()
        self._key_tag = hmac.new(
            self._query_hmac_key, b"xdptdr:keyless-cache:key-tag:v1\0", hashlib.sha256
        ).hexdigest()
        self._initialize_database()

    def _create_schema(self):
        with _connect(self.db_path) as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS keyless_cache (
                    inv_id TEXT NOT NULL,
                    source TEXT NOT NULL,
                    query_key TEXT NOT NULL,
                    payload TEXT NOT NULL,
                    created_at REAL NOT NULL,
                    ttl REAL NOT NULL,
                    hits INTEGER NOT NULL DEFAULT 0,
                    PRIMARY KEY (inv_id, source, query_key)
                )
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_keyless_cache_created ON keyless_cache(created_at)"
            )
            conn.execute(
                "CREATE TABLE IF NOT EXISTS keyless_cache_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)"
            )
            conn.execute(
                "INSERT OR REPLACE INTO keyless_cache_meta (key,value) VALUES ('key_tag',?)",
                (self._key_tag,),
            )
            conn.execute(f"PRAGMA user_version = {CACHE_SCHEMA_VERSION}")

    def _initialize_database(self):
        with self._lock:
            if not self.db_path.exists():
                # Orphaned WAL/SHM/journal files can still hold data even when
                # the main database was removed. Discard this derived cache
                # state before creating an empty database; reject unsafe paths.
                sidecars = [Path(f"{self.db_path}{suffix}") for suffix in ("-wal", "-shm", "-journal")]
                if any(path.exists() or path.is_symlink() for path in sidecars):
                    _discard_cache_database(self.db_path)
                self._create_schema()
            else:
                with _connect(self.db_path) as conn:
                    tables = {
                        row["name"] for row in conn.execute(
                            "SELECT name FROM sqlite_master WHERE type='table'"
                        ).fetchall()
                    }
                    has_cache_table = "keyless_cache" in tables
                    current = has_cache_table and _keyless_cache_schema_is_current(conn)
                if has_cache_table and not current:
                    # Legacy query/result rows are unscoped plaintext. This file
                    # contains only derived cache data, so invalidate the entire
                    # cache DB and its WAL sidecars instead of assigning owners.
                    _discard_cache_database(self.db_path)
                    self._create_schema()
                elif not has_cache_table:
                    self._create_schema()
                else:
                    with _connect(self.db_path) as conn:
                        row = conn.execute(
                            "SELECT value FROM keyless_cache_meta WHERE key='key_tag'"
                        ).fetchone()
                        if not row or not hmac.compare_digest(str(row["value"]), self._key_tag):
                            conn.execute("DELETE FROM keyless_cache")
                            conn.execute(
                                "INSERT OR REPLACE INTO keyless_cache_meta (key,value) VALUES ('key_tag',?)",
                                (self._key_tag,),
                            )
            with _connect(self.db_path) as conn:
                conn.execute(
                    "DELETE FROM keyless_cache WHERE created_at + ttl <= ?",
                    (float(self._now()),),
                )

    def _scope_and_key(self, source, query_norm, inv_id):
        scope = str(inv_id or "").strip()
        src = str(source or "").strip().lower()
        query = str(query_norm or "").strip().lower()
        if not scope or not src or not query:
            return None, None, None
        payload = json.dumps([scope, src, query], ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        key = hmac.new(
            self._query_hmac_key,
            b"xdptdr:keyless-cache:query:v1\0" + payload,
            hashlib.sha256,
        ).hexdigest()
        return scope, src, key

    def ttl_for(self, source: str) -> float:
        return float(self.ttls.get(str(source), self.ttls["_default"]))

    def get(self, source: str, query_norm: str, *, inv_id=None):
        """Return a scoped cached payload; absent investigation scope always misses."""
        scope, src, key = self._scope_and_key(source, query_norm, inv_id)
        if scope is None:
            return None
        now = self._now()
        with self._lock, _connect(self.db_path) as conn:
            conn.execute("DELETE FROM keyless_cache WHERE created_at + ttl <= ?", (float(now),))
            row = conn.execute(
                "SELECT payload FROM keyless_cache WHERE inv_id = ? AND source = ? AND query_key = ?",
                (scope, src, key),
            ).fetchone()
            if not row:
                return None
            conn.execute(
                "UPDATE keyless_cache SET hits = hits + 1 WHERE inv_id = ? AND source = ? AND query_key = ?",
                (scope, src, key),
            )
            try:
                return json.loads(row["payload"])
            except (ValueError, TypeError):
                return None

    def set(self, source: str, query_norm: str, payload, ttl=None, *, inv_id=None) -> None:
        scope, src, key = self._scope_and_key(source, query_norm, inv_id)
        if scope is None:
            return
        ttl_val = float(ttl if ttl is not None else self.ttl_for(src))
        blob = json.dumps(payload, ensure_ascii=False)
        with self._lock, _connect(self.db_path) as conn:
            conn.execute("DELETE FROM keyless_cache WHERE created_at + ttl <= ?", (float(self._now()),))
            conn.execute(
                """
                INSERT INTO keyless_cache (inv_id, source, query_key, payload, created_at, ttl, hits)
                VALUES (?, ?, ?, ?, ?, ?, 0)
                ON CONFLICT(inv_id, source, query_key) DO UPDATE SET
                    payload = excluded.payload,
                    created_at = excluded.created_at,
                    ttl = excluded.ttl
                """,
                (scope, src, key, blob, self._now(), ttl_val),
            )

    def delete_expired(self) -> int:
        now = self._now()
        with self._lock, _connect(self.db_path) as conn:
            cur = conn.execute(
                "DELETE FROM keyless_cache WHERE created_at + ttl <= ?",
                (now,),
            )
            return cur.rowcount or 0

    def purge_investigation(self, inv_id: str) -> int:
        """Delete only one investigation's derived provider cache rows."""
        scope = str(inv_id or "").strip()
        if not scope:
            return 0
        with self._lock, _connect(self.db_path) as conn:
            cur = conn.execute("DELETE FROM keyless_cache WHERE inv_id = ?", (scope,))
            return cur.rowcount or 0

    def stats(self) -> dict:
        with self._lock, _connect(self.db_path) as conn:
            conn.execute("DELETE FROM keyless_cache WHERE created_at + ttl <= ?", (float(self._now()),))
            total = conn.execute("SELECT COUNT(*) AS c FROM keyless_cache").fetchone()["c"]
            by_source = {
                r["source"]: r["c"]
                for r in conn.execute(
                    "SELECT source, COUNT(*) AS c FROM keyless_cache GROUP BY source"
                ).fetchall()
            }
        return {"total": total, "by_source": by_source, "db_path": str(self.db_path)}

    # --- variantes asynchrones (le hub tourne en threads : délégation via to_thread) ---
    async def aget(self, source, query_norm, *, inv_id=None):
        return await asyncio.to_thread(self.get, source, query_norm, inv_id=inv_id)

    async def aset(self, source, query_norm, payload, ttl=None, *, inv_id=None):
        return await asyncio.to_thread(self.set, source, query_norm, payload, ttl, inv_id=inv_id)


class RateLimitQueue:
    """
    File de requêtes à backoff exponentiel (`min(30, 2^n + jitter)`) qui
    déclenche automatiquement `TorCircuitManager.renew_circuit()` lorsqu'un
    statut HTTP 403/429 est reçu d'une source.
    """

    def __init__(self, tor_manager=None, max_delay=MAX_BACKOFF_DELAY, rand_fn=None):
        self.tor = tor_manager
        self.max_delay = float(max_delay)
        self._rand = rand_fn
        self._attempts = {}  # (source, query_norm) -> essai courant
        self._lock = threading.Lock()

    def next_delay(self, source: str, query_norm: str) -> float:
        """Incrémente le compteur d'essais et retourne le délai à attendre."""
        key = (str(source or ""), str(query_norm or "").strip().lower())
        with self._lock:
            attempt = self._attempts.get(key, 0)
            self._attempts[key] = attempt + 1
        rand_fn = self._rand or random.random
        return min(self.max_delay, (2.0 ** attempt) + rand_fn())

    def reset(self, source: str, query_norm: str) -> None:
        key = (str(source or ""), str(query_norm or "").strip().lower())
        with self._lock:
            self._attempts.pop(key, None)

    async def handle_http_status(self, status, source: str = "", query_norm: str = "") -> dict:
        """
        Sur 403/429 : calcule le backoff et demande une rotation NEWNYM.
        Retourne {"rate_limited": bool, "delay": float, "circuit_renewed": bool}.
        """
        try:
            code = int(status)
        except (TypeError, ValueError):
            code = 0
        if code not in (403, 429):
            self.reset(source, query_norm)
            return {"rate_limited": False, "delay": 0.0, "circuit_renewed": False}
        delay = self.next_delay(source, query_norm)
        renewed = False
        if self.tor is not None:
            renewed = await self.tor.renew_circuit()
        return {"rate_limited": True, "delay": delay, "circuit_renewed": renewed}


# Singletons paresseux (partagés par le hub et les connecteurs keyless)
_CACHE = None
_CACHE_PATH = None
_QUEUE = None


def get_cache(db_path=None) -> KeylessCache:
    global _CACHE, _CACHE_PATH
    if db_path is not None:
        return KeylessCache(db_path=db_path)
    requested = Path(CACHE_DB_PATH).resolve(strict=False)
    if _CACHE is None or _CACHE_PATH != requested:
        _CACHE = KeylessCache()
        _CACHE_PATH = requested
    return _CACHE


def get_rate_limit_queue(tor_manager=None) -> RateLimitQueue:
    global _QUEUE
    if _QUEUE is None:
        _QUEUE = RateLimitQueue(tor_manager=tor_manager)
    elif tor_manager is not None:
        _QUEUE.tor = tor_manager
    return _QUEUE


def fetch_with_cache(source: str, query_norm: str, fetcher, ttl=None, cache=None, *, inv_id=None):
    """
    Helper synchrone : retourne la réponse en cache si valide, sinon appelle
    `fetcher()` (qui doit retourner un dict JSON-sérialisable) et la met en cache.
    """
    if not str(inv_id or "").strip():
        return {"cached": False, "payload": fetcher()}
    c = cache or get_cache()
    hit = c.get(source, query_norm, inv_id=inv_id)
    if hit is not None:
        return {"cached": True, "payload": hit}
    payload = fetcher()
    if payload is not None:
        c.set(source, query_norm, payload, ttl=ttl, inv_id=inv_id)
    return {"cached": False, "payload": payload}
