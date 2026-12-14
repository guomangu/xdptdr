#!/usr/bin/env python3
"""
LOT 5 — Couche pure d'accès à la base SQLite du Coffre (extraite de vault.py).

Contient UNIQUEMENT la mécanique de stockage (connexion WAL, schéma idempotent,
cache d'appels externes, file de pivots) — aucune logique métier de corrélation
ni d'intégrité (qui reste dans vault.py / vault_correlator.py / tree_engine.py).
`vault.py` conserve ses signatures publiques et délègue ici.

100 % bibliothèque standard Python 3.11.
"""

import hashlib
import hmac
import json
import os
import re
import sqlite3
import threading
import time
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

import taxonomy
import vault_schema


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


EXTERNAL_CALL_CACHE_TTL = timedelta(hours=24)
EXTERNAL_CALL_CACHE_MAX_ENTRIES = 512
EXTERNAL_CALL_CACHE_MAX_PAYLOAD_BYTES = 32 * 1024 * 1024
EXTERNAL_CALL_CACHE_MAX_ENTRY_BYTES = 400_000


def _purge_external_call_cache(conn, now=None):
    """Apply logical expiry and global payload budgets to the external-call cache."""
    now = datetime.now(timezone.utc) if now is None else now
    if now.tzinfo is None:
        raise ValueError("cache purge time must be timezone-aware")
    cutoff = (now.astimezone(timezone.utc) - EXTERNAL_CALL_CACHE_TTL).strftime("%Y-%m-%dT%H:%M:%SZ")
    expired = conn.execute(
        "DELETE FROM external_call_cache "
        "WHERE julianday(created_at) IS NULL OR julianday(created_at) <= julianday(?)",
        (cutoff,),
    )
    deleted = max(0, expired.rowcount)

    rows = conn.execute(
        """
        SELECT inv_id, call_key, length(CAST(response_json AS BLOB)) AS payload_bytes
        FROM external_call_cache
        ORDER BY COALESCE(julianday(last_hit_at), 0) ASC,
                 COALESCE(julianday(created_at), 0) ASC,
                 inv_id ASC, call_key ASC
        """
    ).fetchall()
    remaining_bytes = sum(max(0, int(row["payload_bytes"] or 0)) for row in rows)
    remaining_count = len(rows)
    for row in rows:
        if (remaining_count <= EXTERNAL_CALL_CACHE_MAX_ENTRIES and
                remaining_bytes <= EXTERNAL_CALL_CACHE_MAX_PAYLOAD_BYTES):
            break
        conn.execute(
            "DELETE FROM external_call_cache WHERE inv_id = ? AND call_key = ?",
            (row["inv_id"], row["call_key"]),
        )
        remaining_count -= 1
        remaining_bytes -= max(0, int(row["payload_bytes"] or 0))
        deleted += 1
    return deleted


def _chmod_private_file(path):
    path = Path(path)
    try:
        if path.exists() and not path.is_symlink():
            os.chmod(path, 0o600)
    except OSError:
        pass


def ensure_private_dir(path):
    """Create a private directory and tighten its mode without following a symlink."""
    directory = Path(os.path.abspath(Path(path)))
    cursor = Path(directory.anchor)
    for part in directory.parts[1:]:
        cursor = cursor / part
        if cursor.is_symlink():
            raise ValueError("private directory path contains a symlink")
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    cursor = Path(directory.anchor)
    for part in directory.parts[1:]:
        cursor = cursor / part
        if cursor.is_symlink():
            raise ValueError("private directory path contains a symlink")
    if directory.resolve() == Path("/"):
        raise ValueError("refusing to change permissions on filesystem root")
    os.chmod(directory, 0o700)
    return directory.resolve()


def resolve_under_root(root, path, *, allow_absolute=False):
    """Resolve a relative path under root; reject traversal and symlink escapes."""
    root_path = Path(root).resolve()
    raw = Path(path)
    if raw.is_absolute():
        if not allow_absolute:
            raise ValueError("absolute path is not allowed")
        candidate = raw
    else:
        if any(part in ("..", "") for part in raw.parts):
            raise ValueError("path traversal is not allowed")
        candidate = root_path / raw
    lexical = Path(os.path.abspath(candidate))
    try:
        lexical_relative = lexical.relative_to(root_path)
    except ValueError:
        if not raw.is_absolute():
            raise ValueError("path is not lexically inside its storage root")
        lexical_relative = None
    if lexical_relative is not None:
        cursor = root_path
        for part in lexical_relative.parts:
            cursor = cursor / part
            if cursor.is_symlink():
                raise ValueError("symlink path is not allowed")
    resolved = candidate.resolve(strict=False)
    try:
        relative = resolved.relative_to(root_path)
    except ValueError as exc:
        raise ValueError("path resolves outside its storage root") from exc
    if not relative.parts:
        raise ValueError("storage root itself is not a file path")
    if lexical_relative is None:
        cursor = root_path
        for part in relative.parts:
            cursor = cursor / part
            if cursor.is_symlink():
                raise ValueError("symlink path is not allowed")
    return resolved


def resolve_storage_root(data_root, root):
    """Validate an owned root itself before using it as a confinement boundary."""
    base = Path(data_root)
    if base.is_symlink():
        raise ValueError("data directory must not be a symlink")
    base = base.resolve(strict=False)
    raw = Path(root)
    if raw.is_symlink() or any(part == ".." for part in raw.parts):
        raise ValueError("storage root is symlinked or traverses outside the data directory")
    lexical = Path(os.path.abspath(raw))
    try:
        relative = lexical.relative_to(base)
    except ValueError as exc:
        raise ValueError("storage root is outside the data directory") from exc
    cursor = base
    for part in relative.parts:
        cursor = cursor / part
        if cursor.is_symlink():
            raise ValueError("storage root contains a symlink")
    resolved = raw.resolve(strict=False)
    if not resolved.is_relative_to(base) or resolved == base:
        raise ValueError("storage root is outside the data directory")
    return resolved


def atomic_write_private(path, data, *, root):
    """Atomically write bytes/text as 0600 below a 0700 root directory."""
    root_path = ensure_private_dir(root)
    final_path = resolve_under_root(root_path, path, allow_absolute=True)
    parent = final_path.parent
    rel_parent = parent.relative_to(root_path)
    cursor = root_path
    for part in rel_parent.parts:
        cursor = ensure_private_dir(cursor / part)
    payload = data.encode("utf-8") if isinstance(data, str) else bytes(data)
    fd, temp_name = tempfile.mkstemp(prefix=f".{final_path.name}.", suffix=".tmp", dir=str(parent))
    temp_path = Path(temp_name)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        if final_path.is_symlink():
            raise ValueError("destination became a symlink")
        os.replace(temp_path, final_path)
        os.chmod(final_path, 0o600)
        try:
            dir_fd = os.open(parent, os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        except OSError:
            pass
        return final_path
    finally:
        try:
            temp_path.unlink(missing_ok=True)
        except OSError:
            pass


def atomic_create_private(path, data, *, root):
    """Atomically create a private file without replacing a concurrent winner."""
    root_path = ensure_private_dir(root)
    final_path = resolve_under_root(root_path, path, allow_absolute=True)
    parent = final_path.parent
    cursor = root_path
    for part in parent.relative_to(root_path).parts:
        cursor = ensure_private_dir(cursor / part)
    payload = data.encode("utf-8") if isinstance(data, str) else bytes(data)
    fd, temp_name = tempfile.mkstemp(prefix=f".{final_path.name}.", suffix=".tmp", dir=str(parent))
    temp_path = Path(temp_name)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        if final_path.is_symlink():
            raise ValueError("destination became a symlink")
        try:
            os.link(temp_path, final_path, follow_symlinks=False)
        except FileExistsError:
            return False
        os.chmod(final_path, 0o600)
        try:
            dir_fd = os.open(parent, os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        except OSError:
            pass
        return True
    finally:
        try:
            temp_path.unlink(missing_ok=True)
        except OSError:
            pass


def connect(db_path, data_dir=None) -> sqlite3.Connection:
    """Connexion SQLite en mode WAL (création des répertoires si `data_dir` fourni)."""
    db_path = Path(db_path)
    if data_dir is not None:
        data_dir = ensure_private_dir(data_dir)
        ensure_private_dir(data_dir / "archives")
    else:
        data_dir = ensure_private_dir(db_path.parent)
    if db_path.is_symlink():
        raise ValueError("database path must not be a symlink")
    if db_path.parent.is_symlink():
        raise ValueError("database directory must not be a symlink")
    db_name = db_path.name
    db_parent = data_dir if db_path.parent.resolve() == data_dir.resolve() else resolve_storage_root(data_dir, db_path.parent)
    db_path = db_parent / db_name
    if db_path.is_symlink():
        raise ValueError("database path must not be a symlink")
    ensure_private_dir(db_parent)
    conn = sqlite3.connect(str(db_path), timeout=15.0, check_same_thread=False, factory=_PrivateSQLiteConnection)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA busy_timeout=10000")
        conn.execute("PRAGMA synchronous=NORMAL")
    except sqlite3.OperationalError:
        pass
    _chmod_database_files(db_path)
    return conn


def _chmod_database_files(db_path):
    db_path = Path(db_path)
    for path in (db_path, Path(f"{db_path}-wal"), Path(f"{db_path}-shm"), Path(f"{db_path}-journal")):
        _chmod_private_file(path)


class _PrivateSQLiteConnection(sqlite3.Connection):
    """Keep the database and WAL sidecars private after commits and close."""
    def __init__(self, database, *args, **kwargs):
        self._private_db_path = Path(database)
        super().__init__(database, *args, **kwargs)

    def commit(self):
        super().commit()
        _chmod_database_files(self._private_db_path)

    def close(self):
        try:
            super().close()
        finally:
            _chmod_database_files(self._private_db_path)


def ensure_column(conn, table_name, column_name, column_def):
    vault_schema.ensure_column(conn, table_name, column_name, column_def)


def apply_schema(conn):
    vault_schema.apply_schema_and_migrations(conn)


def init_db(db_path, data_dir=None, post_schema_callback=None):
    """Initialisation idempotente du schéma (migrations comprises)."""
    conn = connect(db_path, data_dir)
    try:
        apply_schema(conn)
        _purge_external_call_cache(conn)
        conn.commit()
        if post_schema_callback is not None:
            post_schema_callback(conn)
            conn.commit()
        _chmod_database_files(db_path)
    finally:
        conn.close()
        _chmod_database_files(db_path)


def _owned_tree_entries(root, relative_path):
    """List files and directories below root in deletion order; reject links/specials."""
    root_path = Path(root).resolve()
    target = resolve_under_root(root_path, relative_path)
    if not target.exists():
        return []
    if target.is_symlink():
        raise ValueError("symlink directory is not allowed")
    if not target.is_dir():
        if not target.is_file():
            raise ValueError("unsupported file type in owned directory")
        return [target]

    os.chmod(target, 0o700)
    entries = []
    for child in sorted(target.iterdir(), key=lambda item: item.name):
        rel = child.relative_to(root_path)
        safe_child = resolve_under_root(root_path, rel)
        if child.is_symlink():
            raise ValueError("symlink entry is not allowed")
        if safe_child.is_dir():
            os.chmod(safe_child, 0o700)
            entries.extend(_owned_tree_entries(root_path, rel))
        elif safe_child.is_file():
            entries.append(safe_child)
        else:
            raise ValueError("unsupported file type in owned directory")
    entries.append(target)
    return entries


def _delete_owned_entries(entries, root, data_root, expected_root, deleted_counter=None):
    deleted = 0
    for path in entries:
        current_root = resolve_storage_root(data_root, root)
        if current_root != expected_root:
            raise ValueError("storage root changed after preflight")
        path = resolve_under_root(current_root, path, allow_absolute=True)
        if not path.exists():
            continue
        if path.is_symlink():
            raise ValueError(f"refusing to remove symlink: {path.name}")
        if path.is_dir():
            current_root = resolve_storage_root(data_root, root)
            if current_root != expected_root:
                raise ValueError("storage root changed before directory removal")
            path = resolve_under_root(current_root, path, allow_absolute=True)
            path.rmdir()
        elif path.is_file():
            current_root = resolve_storage_root(data_root, root)
            if current_root != expected_root:
                raise ValueError("storage root changed before file removal")
            path = resolve_under_root(current_root, path, allow_absolute=True)
            path.unlink()
            deleted += 1
            if deleted_counter is not None:
                deleted_counter[0] += 1
        else:
            raise ValueError(f"refusing to remove unsupported path: {path.name}")
    return deleted


def _remove_dossier_tree(entries, dossiers_root, data_root, expected_root, deleted_counter=None):
    """Remove a preflighted dossier tree after its scoped DB transaction commits."""
    return _delete_owned_entries(entries, dossiers_root, data_root, expected_root, deleted_counter)


def _delete_fts_refs(conn, ref_type, ids):
    ids = list(dict.fromkeys(str(value) for value in ids if value))
    deleted = 0
    for offset in range(0, len(ids), 500):
        batch = ids[offset:offset + 500]
        placeholders = ",".join("?" for _ in batch)
        cur = conn.execute(
            f"DELETE FROM vault_fts WHERE ref_type = ? AND ref_id IN ({placeholders})",
            [ref_type, *batch],
        )
        deleted += max(0, cur.rowcount)
    return deleted


def _snapshot_ref_path(data_root, snapshots_root, value):
    """Resolve a persisted snapshot reference only below DATA_DIR/snapshots."""
    raw = Path(str(value or "").strip())
    if not str(value or "").strip():
        return None
    if raw.is_absolute():
        return resolve_under_root(snapshots_root, raw, allow_absolute=True)
    if raw.parts and raw.parts[0] == "snapshots":
        raw = Path(*raw.parts[1:])
    return resolve_under_root(snapshots_root, raw)


def _custody_snapshot_refs(dossiers_root, snapshots_root, current_inv_id):
    """Collect snapshot references from custody chains without following links.

    Returns own snapshot refs (with raw HTML hashes), other refs, and flags for
    chains that could not be inspected safely.
    """
    own_refs, other_refs = {}, set()
    unknown_other = False
    unknown_own = False
    if dossiers_root is None:
        return own_refs, other_refs, unknown_other, unknown_own
    safe_scope = "".join(ch if ch.isalnum() or ch in "_-" else "_" for ch in str(current_inv_id or "global"))[:64] or "global"
    root = resolve_storage_root(Path(dossiers_root).parent, dossiers_root)
    snapshots_root = resolve_storage_root(Path(snapshots_root).parent, snapshots_root)
    if not root.exists():
        return own_refs, other_refs, unknown_other, unknown_own
    for dossier in root.iterdir():
        if dossier.is_symlink():
            if dossier.name != safe_scope:
                unknown_other = True
            else:
                unknown_own = True
            continue
        if not dossier.is_dir():
            continue
        is_own = dossier.name == safe_scope
        chain = dossier / "custody_chain.jsonl"
        if chain.is_symlink():
            if not is_own:
                unknown_other = True
            else:
                unknown_own = True
            continue
        if not chain.exists():
            continue
        try:
            chain = resolve_under_root(root, chain, allow_absolute=True)
            content = chain.read_text(encoding="utf-8", errors="replace")
        except (OSError, ValueError):
            if not is_own:
                unknown_other = True
            else:
                unknown_own = True
            continue
        for line in content.splitlines():
            if not line.strip():
                continue
            try:
                item = json.loads(line)
            except json.JSONDecodeError:
                if not is_own:
                    unknown_other = True
                else:
                    unknown_own = True
                continue
            value = item.get("snapshot_path") if isinstance(item, dict) else None
            if not value:
                continue
            try:
                resolved = _snapshot_ref_path(root.parent, snapshots_root, value)
            except (OSError, ValueError):
                raw_value = Path(str(value))
                if raw_value.is_absolute():
                    lexical = Path(os.path.abspath(raw_value))
                    try:
                        lexical.relative_to(Path(snapshots_root).resolve())
                        inside_snapshot_root = True
                    except ValueError:
                        inside_snapshot_root = False
                else:
                    inside_snapshot_root = bool(raw_value.parts and raw_value.parts[0] == "snapshots")
                if inside_snapshot_root and is_own:
                    unknown_own = True
                elif inside_snapshot_root:
                    unknown_other = True
                continue
            if resolved is not None:
                if is_own:
                    own_refs.setdefault(resolved, set())
                    digest = str(item.get("sha256") or "").strip().lower()
                    if re.fullmatch(r"[0-9a-f]{64}", digest):
                        own_refs[resolved].add(digest)
                else:
                    other_refs.add(resolved)
    return own_refs, other_refs, unknown_other, unknown_own


def _gzip_raw_sha256(path, max_bytes=5 * 1024 * 1024):
    """Hash the decompressed gzip stream with a hard output limit."""
    import gzip

    with Path(path).open("rb") as stream:
        with gzip.GzipFile(fileobj=stream, mode="rb") as gz:
            payload = gz.read(max_bytes + 1)
    if len(payload) > max_bytes:
        raise ValueError("snapshot exceeds decompressed size limit")
    return hashlib.sha256(payload).hexdigest()


def purge_investigation_data(db_path, inv_id, archives_dir, dossiers_root=None, lock=None):
    """Purge one investigation's rows and owned files, refusing unsafe paths.

    The SQL inventory is discovered from ``inv_id`` columns so new scoped tables,
    including scoped external-call cache rows, are covered automatically. Archive
    files and persisted dossier exports are preflighted before removal; symlink
    escapes abort the purge. Archive copies are unlinked before the SQL commit so
    rows retain retry paths if commit fails. The dossier tree is removed only
    after commit; post-commit filesystem errors are returned as retryable because
    a later call can rescan ``dossiers/{inv_id}`` even after its DB rows are gone.
    """
    scope = str(inv_id or "").strip()
    if not scope:
        return {"ok": False, "complete": False, "inv_id": "", "deleted_rows": {}, "deleted_files": 0,
                "retained_external_archives": 0, "retained_shared_snapshots": 0,
                "partial_reasons": [], "errors": ["missing_inv_id"]}

    files_deleted = [0]
    try:
        init_db(db_path)
        ctx = lock if lock is not None else threading.RLock()
        with ctx:
            conn = connect(db_path)
            try:
                tables = [
                    row["name"] for row in conn.execute(
                        "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
                    ).fetchall()
                ]
                table_columns = {}
                for table in tables:
                    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", table):
                        continue
                    table_columns[table] = {row["name"] for row in conn.execute(f'PRAGMA table_info("{table}")').fetchall()}
                scoped_tables = [table for table, columns in table_columns.items() if "inv_id" in columns]

                archive_rows = []
                if "archives" in scoped_tables:
                    archive_rows = [dict(row) for row in conn.execute(
                        "SELECT id, inv_id, html_path, text_path, screenshot_path, sha256, source_snapshot_path, archivebox_sent FROM archives WHERE inv_id = ?",
                        (scope,),
                    ).fetchall()]
                retained_external_archives = sum(1 for row in archive_rows if int(row.get("archivebox_sent") or 0) > 0)
                finding_ids = []
                if "findings" in scoped_tables:
                    finding_ids = [row["id"] for row in conn.execute(
                        "SELECT id FROM findings WHERE inv_id = ?", (scope,)
                    ).fetchall()]

                # Resolve and validate every owned path before starting deletion.
                data_root = Path(db_path).parent
                archive_root = resolve_storage_root(data_root, archives_dir)
                archive_files = []
                for row in archive_rows:
                    for column in ("html_path", "text_path", "screenshot_path"):
                        relative = str(row.get(column) or "").strip()
                        if relative:
                            safe_file = resolve_under_root(archive_root, relative)
                            if safe_file.exists() and not safe_file.is_file():
                                raise ValueError("archive path is not a regular file")
                            archive_files.append(safe_file)
                archive_files = list(dict.fromkeys(archive_files))

                dossier_entries = []
                dossier_root = None
                if dossiers_root is not None:
                    dossier_root = resolve_storage_root(data_root, dossiers_root)
                    ensure_private_dir(dossier_root)
                    # The application currently derives dossier paths from a
                    # generated 12-hex id; reject transformed ids to avoid alias
                    # collisions (e.g. "a/b" and "a_b").
                    if re.fullmatch(r"[a-fA-F0-9]{12}", scope):
                        dossier_entries = _owned_tree_entries(dossier_root, scope)
                    elif (dossier_root / "".join(ch if ch.isalnum() or ch in "_-" else "_" for ch in scope)[:64]).exists():
                        # No persisted dossier files can be safely mapped for an
                        # arbitrary id without applying the app's lossy sanitizer.
                        expected = "".join(ch if ch.isalnum() or ch in "_-" else "_" for ch in scope)[:64]
                        candidate = dossier_root / expected
                        if candidate.exists():
                            raise ValueError("unsafe investigation id for persisted dossier path")

                snapshot_root = resolve_storage_root(data_root, data_root / "snapshots")
                own_custody_refs, other_custody_refs, unknown_custody_refs, unknown_own_custody_refs = _custody_snapshot_refs(
                    dossier_root, snapshot_root, scope
                )
                snapshot_rows = {}
                unknown_snapshot_ref = False
                unresolved_snapshot_refs = 1 if unknown_own_custody_refs else 0
                for row in archive_rows:
                    source_ref = str(row.get("source_snapshot_path") or "").strip()
                    if not source_ref:
                        continue
                    try:
                        source_path = _snapshot_ref_path(data_root, snapshot_root, source_ref)
                    except (OSError, ValueError):
                        unknown_snapshot_ref = True
                        unresolved_snapshot_refs += 1
                        continue
                    if source_path is not None:
                        snapshot_rows.setdefault(source_path, []).append(row)
                for source_path in own_custody_refs:
                    snapshot_rows.setdefault(source_path, [])

                other_archive_refs = set()
                if "archives" in scoped_tables:
                    for row in conn.execute(
                        "SELECT source_snapshot_path FROM archives WHERE inv_id != ? AND source_snapshot_path != ''",
                        (scope,),
                    ).fetchall():
                        try:
                            ref_path = _snapshot_ref_path(data_root, snapshot_root, row["source_snapshot_path"])
                        except (OSError, ValueError):
                            unknown_snapshot_ref = True
                            continue
                        if ref_path is not None:
                            other_archive_refs.add(ref_path)

                # Sources are shared content-addressed renderer files. Capture
                # their current identity before deleting DB-owned copies; source
                # unlink happens only after the SQL transaction commits.
                source_candidates = {}
                retained_snapshot_paths = set()
                for source_path, rows in snapshot_rows.items():
                    safe_source = resolve_under_root(snapshot_root, source_path, allow_absolute=True)
                    if not safe_source.exists():
                        continue
                    if not safe_source.is_file() or safe_source.is_symlink():
                        retained_snapshot_paths.add(source_path)
                        continue
                    stat_info = safe_source.stat()
                    source_bytes = safe_source.read_bytes()
                    source_digest = hashlib.sha256(source_bytes).hexdigest()
                    is_shared = (
                        source_path in other_archive_refs
                        or source_path in other_custody_refs
                        or unknown_custody_refs
                        or unknown_snapshot_ref
                    )
                    matched_owned_copy = False
                    for row in rows:
                        html_rel = str(row.get("html_path") or "").strip()
                        if not html_rel:
                            continue
                        copy_path = resolve_under_root(archive_root, html_rel)
                        if copy_path.is_file() and not copy_path.is_symlink():
                            copy_bytes = copy_path.read_bytes()
                            if copy_bytes == source_bytes and hmac.compare_digest(
                                hashlib.sha256(copy_bytes).hexdigest(), str(row.get("sha256") or "")
                            ):
                                matched_owned_copy = True
                                break
                    if rows and not matched_owned_copy:
                        is_shared = True
                    if not rows:
                        expected_raw_hashes = own_custody_refs.get(source_path, set())
                        try:
                            raw_hash = _gzip_raw_sha256(safe_source)
                        except (OSError, ValueError, EOFError):
                            raw_hash = ""
                        if not expected_raw_hashes or raw_hash not in expected_raw_hashes:
                            is_shared = True
                    source_candidates[source_path] = {
                        "stat": (stat_info.st_dev, stat_info.st_ino, stat_info.st_size, stat_info.st_mtime_ns),
                        "sha256": source_digest,
                        "shared": is_shared,
                    }
                    if is_shared:
                        retained_snapshot_paths.add(source_path)

                _delete_owned_entries(archive_files, archives_dir, data_root, archive_root, files_deleted)

                deleted_rows = {}
                if "vault_fts" in table_columns:
                    deleted_rows["vault_fts:findings"] = _delete_fts_refs(conn, "finding", finding_ids)
                    deleted_rows["vault_fts:archives"] = _delete_fts_refs(
                        conn, "archive", [row.get("id") for row in archive_rows]
                    )
                for table in scoped_tables:
                    cur = conn.execute(f'DELETE FROM "{table}" WHERE inv_id = ?', (scope,))
                    deleted_rows[table] = max(0, cur.rowcount)
                conn.commit()
                _chmod_database_files(db_path)
                try:
                    if dossier_root is not None:
                        _remove_dossier_tree(dossier_entries, dossiers_root, data_root, dossier_root, files_deleted)
                except (OSError, ValueError):
                    partial_reasons = []
                    if retained_external_archives:
                        partial_reasons.append("archivebox_external_retained")
                    partial_reasons.append("local_dossier_cleanup_failed")
                    if source_candidates or unresolved_snapshot_refs:
                        partial_reasons.append("renderer_snapshot_shared_retained")
                    return {
                        "ok": False,
                        "complete": False,
                        "retryable": True,
                        "inv_id": scope,
                        "deleted_rows": deleted_rows,
                        "deleted_files": files_deleted[0],
                        "retained_external_archives": retained_external_archives,
                        "deleted_snapshot_sources": 0,
                        "retained_shared_snapshots": len(source_candidates) + unresolved_snapshot_refs,
                        "partial_reasons": partial_reasons,
                        "errors": ["local_dossier_cleanup_failed"],
                    }
                deleted_snapshot_sources = 0
                # Recheck shared references after commit and immediately before
                # each source unlink. The app lock serializes DB references;
                # custody files are re-read for each source below.
                for source_path, original in source_candidates.items():
                    if original["shared"]:
                        continue
                    _, current_other_custody, current_unknown, _ = _custody_snapshot_refs(
                        dossier_root, snapshot_root, scope
                    ) if dossier_root is not None else ({}, set(), False, False)
                    # In this post-delete scan the former investigation folder
                    # is gone; all remaining custody references are external.
                    if current_other_custody or current_unknown:
                        retained_snapshot_paths.add(source_path)
                        continue
                    if "archives" in scoped_tables:
                        shared_row = False
                        for ref_row in conn.execute(
                            "SELECT source_snapshot_path FROM archives WHERE inv_id != ? AND source_snapshot_path != ''",
                            (scope,),
                        ).fetchall():
                            try:
                                other_path = _snapshot_ref_path(data_root, snapshot_root, ref_row["source_snapshot_path"])
                            except (OSError, ValueError):
                                shared_row = True
                                break
                            if other_path == source_path:
                                shared_row = True
                                break
                        if shared_row:
                            retained_snapshot_paths.add(source_path)
                            continue
                    try:
                        safe_source = resolve_under_root(snapshot_root, source_path, allow_absolute=True)
                        if not safe_source.exists():
                            continue
                        if safe_source.is_symlink() or not safe_source.is_file():
                            retained_snapshot_paths.add(source_path)
                            continue
                        current_stat = safe_source.stat()
                        identity = (current_stat.st_dev, current_stat.st_ino, current_stat.st_size, current_stat.st_mtime_ns)
                        current_digest = hashlib.sha256(safe_source.read_bytes()).hexdigest()
                        if identity != original["stat"] or not hmac.compare_digest(current_digest, original["sha256"]):
                            retained_snapshot_paths.add(source_path)
                            continue
                        _delete_owned_entries([safe_source], snapshot_root, data_root, snapshot_root, files_deleted)
                        deleted_snapshot_sources += 1
                    except (OSError, ValueError):
                        retained_snapshot_paths.add(source_path)
                partial_reasons = []
                if retained_external_archives:
                    partial_reasons.append("archivebox_external_retained")
                if retained_snapshot_paths:
                    partial_reasons.append("renderer_snapshot_shared_retained")
                if unresolved_snapshot_refs and "renderer_snapshot_shared_retained" not in partial_reasons:
                    partial_reasons.append("renderer_snapshot_shared_retained")
                return {
                    "ok": True,
                    "complete": not partial_reasons,
                    "retryable": bool(partial_reasons),
                    "inv_id": scope,
                    "deleted_rows": deleted_rows,
                    "deleted_files": files_deleted[0],
                    "retained_external_archives": retained_external_archives,
                    "deleted_snapshot_sources": deleted_snapshot_sources,
                    "retained_shared_snapshots": len(retained_snapshot_paths) + unresolved_snapshot_refs,
                    "partial_reasons": partial_reasons,
                    "errors": [],
                }
            except Exception:
                conn.rollback()
                raise
            finally:
                conn.close()
                _chmod_database_files(db_path)
    except Exception as exc:
        return {
            "ok": False,
            "complete": False,
            "inv_id": scope,
            "deleted_rows": {},
            "deleted_files": files_deleted[0],
            "retained_external_archives": 0,
            "retained_shared_snapshots": 0,
            "partial_reasons": [],
            "retryable": True,
            "errors": [str(exc)],
        }


# ------------------------------------------------------------------------------
# Cache persistant des appels externes (external_call_cache)
# ------------------------------------------------------------------------------
def make_call_cache_key(engine, *parts, key=None):
    if not key:
        raise ValueError("a local cache HMAC key is required")
    key_bytes = key.encode("utf-8") if isinstance(key, str) else bytes(key)
    norm_parts = [taxonomy.normalize_text(p) for p in parts]
    raw = json.dumps([str(engine or "").strip().lower(), norm_parts], ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    call_key = hmac.new(key_bytes, b"xdptdr:external-cache:key:v1\0" + raw, hashlib.sha256).hexdigest()
    query_fingerprint = hmac.new(key_bytes, b"xdptdr:external-cache:query:v1\0" + raw, hashlib.sha256).hexdigest()
    return call_key[:40], query_fingerprint


def get_cached_call(db_path, engine, *parts, lock=None, inv_id=None, hmac_key=None):
    # Fail closed: legacy callers without a case/global scope cannot read a
    # result written for another investigation.
    if inv_id is None or not hmac_key:
        return None
    init_db(db_path)
    ckey, _ = make_call_cache_key(engine, *parts, key=hmac_key)
    scope = str(inv_id or "").strip()
    now = utc_now_iso()
    ctx = lock if lock is not None else threading.RLock()
    with ctx:
        conn = connect(db_path)
        try:
            if _purge_external_call_cache(conn):
                conn.commit()
            row = conn.execute(
                "SELECT response_json FROM external_call_cache WHERE inv_id = ? AND call_key = ?",
                (scope, ckey),
            ).fetchone()
            if not row:
                return None
            conn.execute(
                "UPDATE external_call_cache SET hit_count = hit_count + 1, last_hit_at = ? WHERE inv_id = ? AND call_key = ?",
                (now, scope, ckey),
            )
            conn.commit()
            try:
                data = json.loads(row["response_json"])
                if isinstance(data, dict):
                    data["cached"] = True
                return data
            except Exception:
                return None
        finally:
            conn.close()


def put_cached_call(db_path, engine, response_dict, result_count, *parts, lock=None, inv_id=None, hmac_key=None):
    if inv_id is None or not hmac_key:
        return
    init_db(db_path)
    if not isinstance(response_dict, dict):
        return
    ckey, query_fingerprint = make_call_cache_key(engine, *parts, key=hmac_key)
    scope = str(inv_id or "").strip()
    now = utc_now_iso()
    try:
        payload = json.dumps(response_dict, ensure_ascii=False)
        payload_bytes = len(payload.encode("utf-8"))
    except (TypeError, ValueError, UnicodeEncodeError):
        return
    if payload_bytes > EXTERNAL_CALL_CACHE_MAX_ENTRY_BYTES:
        return
    ctx = lock if lock is not None else threading.RLock()
    with ctx:
        conn = connect(db_path)
        try:
            conn.execute(
                """
                INSERT INTO external_call_cache
                (call_key, inv_id, engine, query_norm, response_json, result_count, created_at, hit_count, last_hit_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?)
                ON CONFLICT(inv_id, call_key) DO UPDATE SET
                    response_json = excluded.response_json,
                    result_count = excluded.result_count,
                    created_at = excluded.created_at,
                    last_hit_at = excluded.last_hit_at
                """,
                (ckey, scope, str(engine)[:40], query_fingerprint, payload, int(result_count or 0), now, now),
            )
            _purge_external_call_cache(conn)
            conn.commit()
        finally:
            conn.close()


def get_call_cache_stats(db_path, lock=None):
    init_db(db_path)
    ctx = lock if lock is not None else threading.RLock()
    with ctx:
        conn = connect(db_path)
        try:
            rows = conn.execute(
                "SELECT engine, COUNT(*) AS calls, COALESCE(SUM(hit_count), 0) AS hits FROM external_call_cache GROUP BY engine"
            ).fetchall()
            by_engine = {r["engine"]: {"calls": r["calls"], "hits": r["hits"]} for r in rows}
            return {
                "ok": True,
                "total_calls": sum(v["calls"] for v in by_engine.values()),
                "total_hits": sum(v["hits"] for v in by_engine.values()),
                "by_engine": by_engine,
            }
        finally:
            conn.close()


def clear_call_cache(db_path, engine="", lock=None, inv_id=None):
    init_db(db_path)
    ctx = lock if lock is not None else threading.RLock()
    with ctx:
        conn = connect(db_path)
        try:
            if inv_id is not None and engine:
                cur = conn.execute("DELETE FROM external_call_cache WHERE inv_id = ? AND engine = ?", (str(inv_id or "").strip(), engine))
            elif inv_id is not None:
                cur = conn.execute("DELETE FROM external_call_cache WHERE inv_id = ?", (str(inv_id or "").strip(),))
            elif engine:
                cur = conn.execute("DELETE FROM external_call_cache WHERE engine = ?", (engine,))
            else:
                cur = conn.execute("DELETE FROM external_call_cache")
            conn.commit()
            return {"ok": True, "deleted": cur.rowcount}
        finally:
            conn.close()


# ------------------------------------------------------------------------------
# File persistante de pivots (pivot_queue) — mécanique de stockage pure
# ------------------------------------------------------------------------------
def enqueue_pivot(db_path, inv_id, entity_type, entity_raw, entity_norm="", source_finding_id="", priority_score=0.50, depth=1, lock=None):
    init_db(db_path)
    norm = (entity_norm or str(entity_raw or "")).strip().lower()
    if not inv_id or not entity_type or not norm:
        return {"ok": False, "enqueued": False}
    now = utc_now_iso()
    ctx = lock if lock is not None else threading.RLock()
    with ctx:
        conn = connect(db_path)
        try:
            cur = conn.execute(
                """
                INSERT OR IGNORE INTO pivot_queue
                (inv_id, entity_type, entity_raw, entity_norm, source_finding_id, priority_score, depth, status, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?)
                """,
                (inv_id, str(entity_type), str(entity_raw), norm, str(source_finding_id or ""), float(priority_score), int(depth), now, now),
            )
            conn.commit()
            row = conn.execute(
                "SELECT * FROM pivot_queue WHERE inv_id = ? AND entity_type = ? AND entity_norm = ?",
                (inv_id, str(entity_type), norm),
            ).fetchone()
            return {"ok": True, "enqueued": cur.rowcount > 0, "item": dict(row) if row else None}
        finally:
            conn.close()


def list_pivot_queue(db_path, inv_id, status=None, limit=100, lock=None):
    init_db(db_path)
    ctx = lock if lock is not None else threading.RLock()
    with ctx:
        conn = connect(db_path)
        try:
            if status:
                rows = conn.execute(
                    "SELECT * FROM pivot_queue WHERE inv_id = ? AND status = ? ORDER BY priority_score DESC, id ASC LIMIT ?",
                    (inv_id, str(status), int(limit)),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM pivot_queue WHERE inv_id = ? ORDER BY priority_score DESC, id ASC LIMIT ?",
                    (inv_id, int(limit)),
                ).fetchall()
            return [dict(r) for r in rows]
        finally:
            conn.close()


def update_pivot_status(db_path, pivot_id, status, connectors_run=None, findings_produced=0, error_msg="", lock=None):
    init_db(db_path)
    now = utc_now_iso()
    ctx = lock if lock is not None else threading.RLock()
    with ctx:
        conn = connect(db_path)
        try:
            conn.execute(
                """
                UPDATE pivot_queue
                SET status = ?, connectors_run = ?, findings_produced = ?, error_msg = ?, updated_at = ?
                WHERE id = ?
                """,
                (
                    str(status),
                    json.dumps(connectors_run or [], ensure_ascii=False),
                    int(findings_produced or 0),
                    str(error_msg or "")[:300],
                    now,
                    int(pivot_id),
                ),
            )
            conn.commit()
        finally:
            conn.close()


def skip_pivots_for_finding(db_path, inv_id, finding_id, lock=None):
    init_db(db_path)
    if not inv_id or not finding_id:
        return 0
    now = utc_now_iso()
    ctx = lock if lock is not None else threading.RLock()
    with ctx:
        conn = connect(db_path)
        try:
            cur = conn.execute(
                """
                UPDATE pivot_queue
                SET status = 'skipped', updated_at = ?
                WHERE inv_id = ? AND source_finding_id = ? AND status = 'pending'
                """,
                (now, inv_id, finding_id),
            )
            conn.commit()
            return cur.rowcount
        finally:
            conn.close()
