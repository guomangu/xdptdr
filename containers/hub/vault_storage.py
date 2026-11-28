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
import json
import sqlite3
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

import taxonomy
import vault_schema


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def connect(db_path, data_dir=None) -> sqlite3.Connection:
    """Connexion SQLite en mode WAL (création des répertoires si `data_dir` fourni)."""
    db_path = Path(db_path)
    if data_dir is not None:
        data_dir = Path(data_dir)
        data_dir.mkdir(parents=True, exist_ok=True)
        (data_dir / "archives").mkdir(parents=True, exist_ok=True)
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path), timeout=15.0, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA busy_timeout=10000")
        conn.execute("PRAGMA synchronous=NORMAL")
    except sqlite3.OperationalError:
        pass
    return conn


def ensure_column(conn, table_name, column_name, column_def):
    vault_schema.ensure_column(conn, table_name, column_name, column_def)


def apply_schema(conn):
    vault_schema.apply_schema_and_migrations(conn)


def init_db(db_path, data_dir=None):
    """Initialisation idempotente du schéma (migrations comprises)."""
    conn = connect(db_path, data_dir)
    try:
        apply_schema(conn)
        conn.commit()
    finally:
        conn.close()


# ------------------------------------------------------------------------------
# Cache persistant des appels externes (external_call_cache)
# ------------------------------------------------------------------------------
def make_call_cache_key(engine, *parts):
    norm_parts = [taxonomy.normalize_text(p) for p in parts]
    raw = f"{engine.strip().lower()}|" + "|".join(norm_parts)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:40], raw[:300]


def get_cached_call(db_path, engine, *parts, lock=None):
    init_db(db_path)
    ckey, _ = make_call_cache_key(engine, *parts)
    now = utc_now_iso()
    ctx = lock if lock is not None else threading.RLock()
    with ctx:
        conn = connect(db_path)
        try:
            row = conn.execute(
                "SELECT response_json FROM external_call_cache WHERE call_key = ?",
                (ckey,),
            ).fetchone()
            if not row:
                return None
            conn.execute(
                "UPDATE external_call_cache SET hit_count = hit_count + 1, last_hit_at = ? WHERE call_key = ?",
                (now, ckey),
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


def put_cached_call(db_path, engine, response_dict, result_count, *parts, lock=None):
    init_db(db_path)
    if not isinstance(response_dict, dict):
        return
    ckey, qnorm = make_call_cache_key(engine, *parts)
    now = utc_now_iso()
    payload = json.dumps(response_dict, ensure_ascii=False)
    if len(payload) > 400_000:  # plafond 400 Ko par entrée (budget RAM/SQLite)
        return
    ctx = lock if lock is not None else threading.RLock()
    with ctx:
        conn = connect(db_path)
        try:
            conn.execute(
                """
                INSERT INTO external_call_cache
                (call_key, engine, query_norm, response_json, result_count, created_at, hit_count, last_hit_at)
                VALUES (?, ?, ?, ?, ?, ?, 0, ?)
                ON CONFLICT(call_key) DO UPDATE SET
                    response_json = excluded.response_json,
                    result_count = excluded.result_count,
                    created_at = excluded.created_at,
                    last_hit_at = excluded.last_hit_at
                """,
                (ckey, str(engine)[:40], qnorm, payload, int(result_count or 0), now, now),
            )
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


def clear_call_cache(db_path, engine="", lock=None):
    init_db(db_path)
    ctx = lock if lock is not None else threading.RLock()
    with ctx:
        conn = connect(db_path)
        try:
            if engine:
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
