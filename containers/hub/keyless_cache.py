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
import json
import os
import random
import sqlite3
import threading
import time
from pathlib import Path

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


def _connect(db_path) -> sqlite3.Connection:
    conn = sqlite3.connect(str(db_path), timeout=10.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA synchronous=NORMAL;")
    return conn


class KeylessCache:
    """Cache persistant clé/valeur (source, query_norm) → payload JSON avec TTL."""

    def __init__(self, db_path=None, now_fn=None, ttls=None):
        self.db_path = Path(db_path) if db_path else CACHE_DB_PATH
        self._now = now_fn or time.time
        self.ttls = dict(DEFAULT_TTLS)
        if ttls:
            self.ttls.update(ttls)
        self._lock = threading.RLock()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        with self._lock, _connect(self.db_path) as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS keyless_cache (
                    source TEXT NOT NULL,
                    query_norm TEXT NOT NULL,
                    payload TEXT NOT NULL,
                    created_at REAL NOT NULL,
                    ttl REAL NOT NULL,
                    hits INTEGER DEFAULT 0,
                    PRIMARY KEY (source, query_norm)
                )
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_keyless_cache_created ON keyless_cache(created_at)"
            )

    def ttl_for(self, source: str) -> float:
        return float(self.ttls.get(str(source), self.ttls["_default"]))

    def get(self, source: str, query_norm: str):
        """Retourne le payload (dict) s'il est encore valide, sinon None (et le purge)."""
        key = str(query_norm or "").strip().lower()
        src = str(source or "").strip().lower()
        if not src or not key:
            return None
        now = self._now()
        with self._lock, _connect(self.db_path) as conn:
            row = conn.execute(
                "SELECT payload, created_at, ttl, hits FROM keyless_cache WHERE source = ? AND query_norm = ?",
                (src, key),
            ).fetchone()
            if not row:
                return None
            if now - float(row["created_at"]) > float(row["ttl"]):
                conn.execute(
                    "DELETE FROM keyless_cache WHERE source = ? AND query_norm = ?",
                    (src, key),
                )
                return None
            conn.execute(
                "UPDATE keyless_cache SET hits = hits + 1 WHERE source = ? AND query_norm = ?",
                (src, key),
            )
            try:
                return json.loads(row["payload"])
            except (ValueError, TypeError):
                return None

    def set(self, source: str, query_norm: str, payload, ttl=None) -> None:
        key = str(query_norm or "").strip().lower()
        src = str(source or "").strip().lower()
        if not src or not key:
            return
        ttl_val = float(ttl if ttl is not None else self.ttl_for(src))
        blob = json.dumps(payload, ensure_ascii=False)
        with self._lock, _connect(self.db_path) as conn:
            conn.execute(
                """
                INSERT INTO keyless_cache (source, query_norm, payload, created_at, ttl, hits)
                VALUES (?, ?, ?, ?, ?, 0)
                ON CONFLICT(source, query_norm) DO UPDATE SET
                    payload = excluded.payload,
                    created_at = excluded.created_at,
                    ttl = excluded.ttl
                """,
                (src, key, blob, self._now(), ttl_val),
            )

    def delete_expired(self) -> int:
        now = self._now()
        with self._lock, _connect(self.db_path) as conn:
            cur = conn.execute(
                "DELETE FROM keyless_cache WHERE ? - created_at > ttl",
                (now,),
            )
            return cur.rowcount or 0

    def stats(self) -> dict:
        with self._lock, _connect(self.db_path) as conn:
            total = conn.execute("SELECT COUNT(*) AS c FROM keyless_cache").fetchone()["c"]
            by_source = {
                r["source"]: r["c"]
                for r in conn.execute(
                    "SELECT source, COUNT(*) AS c FROM keyless_cache GROUP BY source"
                ).fetchall()
            }
        return {"total": total, "by_source": by_source, "db_path": str(self.db_path)}

    # --- variantes asynchrones (le hub tourne en threads : délégation via to_thread) ---
    async def aget(self, source, query_norm):
        return await asyncio.to_thread(self.get, source, query_norm)

    async def aset(self, source, query_norm, payload, ttl=None):
        return await asyncio.to_thread(self.set, source, query_norm, payload, ttl)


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
_QUEUE = None


def get_cache(db_path=None) -> KeylessCache:
    global _CACHE
    if db_path is not None:
        return KeylessCache(db_path=db_path)
    if _CACHE is None:
        _CACHE = KeylessCache()
    return _CACHE


def get_rate_limit_queue(tor_manager=None) -> RateLimitQueue:
    global _QUEUE
    if _QUEUE is None:
        _QUEUE = RateLimitQueue(tor_manager=tor_manager)
    elif tor_manager is not None:
        _QUEUE.tor = tor_manager
    return _QUEUE


def fetch_with_cache(source: str, query_norm: str, fetcher, ttl=None, cache=None):
    """
    Helper synchrone : retourne la réponse en cache si valide, sinon appelle
    `fetcher()` (qui doit retourner un dict JSON-sérialisable) et la met en cache.
    """
    c = cache or get_cache()
    hit = c.get(source, query_norm)
    if hit is not None:
        return {"cached": True, "payload": hit}
    payload = fetcher()
    if payload is not None:
        c.set(source, query_norm, payload, ttl=ttl)
    return {"cached": False, "payload": payload}
