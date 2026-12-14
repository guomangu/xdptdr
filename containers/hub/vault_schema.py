#!/usr/bin/env python3
"""
Schéma SQLite & migrations idempotentes du Coffre OSINT (Lot 5).
Toute nouvelle table ou colonne est créée de manière idempotente avant les index secondaires.
100 % bibliothèque standard Python 3.11.
"""

import sqlite3


SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS findings (
    id TEXT PRIMARY KEY,
    inv_id TEXT,
    target TEXT,
    source TEXT,
    category TEXT,
    tags TEXT,
    title TEXT,
    value TEXT,
    url TEXT,
    snippet TEXT,
    engine TEXT,
    created_at TEXT,
    archive_id TEXT,
    dedup_key TEXT UNIQUE,
    confidence REAL DEFAULT 0.85,
    observed_at TEXT,
    family TEXT DEFAULT 'family:ecosystem',
    cluster_id TEXT DEFAULT '',
    data_type TEXT DEFAULT 'type:web_page',
    data_domain TEXT DEFAULT 'domain:web_presence',
    anchor_score REAL DEFAULT 0.50,
    avatar_dhash TEXT DEFAULT '',
    created_at_ext TEXT DEFAULT '',
    updated_at_ext TEXT DEFAULT '',
    closed_at_ext TEXT DEFAULT '',
    external_uid TEXT DEFAULT '',
    specificity_tier TEXT DEFAULT 'tier:common',
    specificity_score REAL DEFAULT 0.40,
    art_domain TEXT DEFAULT 'art:general',
    temporal_era TEXT DEFAULT 'era:date_inconnue',
    vitality_state TEXT DEFAULT 'vitality:date_inconnue',
    characteristics TEXT DEFAULT '[]',
    primary_profile_path TEXT DEFAULT '',
    profile_hypotheses TEXT DEFAULT '[]',
    validated_count INTEGER DEFAULT 0,
    triage_state TEXT DEFAULT 'untriaged'
);
CREATE INDEX IF NOT EXISTS idx_findings_cat ON findings(category);
CREATE INDEX IF NOT EXISTS idx_findings_inv ON findings(inv_id);
CREATE INDEX IF NOT EXISTS idx_findings_target ON findings(target);

CREATE TABLE IF NOT EXISTS archives (
    id TEXT PRIMARY KEY,
    inv_id TEXT,
    target TEXT,
    url TEXT,
    title TEXT,
    sha256 TEXT,
    vpn_ip TEXT,
    captured_at TEXT,
    html_path TEXT,
    text_path TEXT,
    text_excerpt TEXT,
    size_bytes INTEGER,
    archivebox_sent INTEGER DEFAULT 0,
    hmac_seal TEXT DEFAULT '',
    screenshot_path TEXT DEFAULT '',
    seal_version INTEGER NOT NULL DEFAULT 1,
    text_sha256 TEXT DEFAULT '',
    screenshot_sha256 TEXT DEFAULT '',
    source_snapshot_path TEXT DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_archives_url ON archives(url);
CREATE INDEX IF NOT EXISTS idx_archives_target ON archives(target);

CREATE TABLE IF NOT EXISTS relations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    inv_id TEXT NOT NULL,
    src_finding_id TEXT NOT NULL,
    relation_type TEXT NOT NULL,
    dst_finding_id TEXT NOT NULL,
    confidence REAL DEFAULT 0.85,
    evidence TEXT DEFAULT '',
    created_at TEXT NOT NULL,
    UNIQUE(inv_id, src_finding_id, relation_type, dst_finding_id)
);
CREATE INDEX IF NOT EXISTS idx_relations_inv ON relations(inv_id);

CREATE VIRTUAL TABLE IF NOT EXISTS vault_fts USING fts5(
    ref_type,
    ref_id,
    target,
    category,
    title,
    content
);

CREATE TABLE IF NOT EXISTS autopivot_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    inv_id TEXT NOT NULL,
    entity_norm TEXT NOT NULL,
    entity_raw TEXT NOT NULL,
    entity_type TEXT NOT NULL,
    depth INTEGER DEFAULT 1,
    score REAL DEFAULT 0.0,
    findings_added INTEGER DEFAULT 0,
    created_at TEXT NOT NULL,
    UNIQUE(inv_id, entity_norm)
);
CREATE INDEX IF NOT EXISTS idx_autopivot_inv ON autopivot_history(inv_id);

CREATE TABLE IF NOT EXISTS external_call_cache (
    call_key TEXT NOT NULL,
    inv_id TEXT NOT NULL DEFAULT '',
    engine TEXT NOT NULL,
    query_norm TEXT NOT NULL,
    response_json TEXT NOT NULL,
    result_count INTEGER DEFAULT 0,
    created_at TEXT NOT NULL,
    hit_count INTEGER DEFAULT 0,
    last_hit_at TEXT NOT NULL,
    PRIMARY KEY (inv_id, call_key)
);
CREATE INDEX IF NOT EXISTS idx_call_cache_engine ON external_call_cache(engine, created_at DESC);

CREATE TABLE IF NOT EXISTS term_index (
    term_norm TEXT NOT NULL,
    kind TEXT NOT NULL DEFAULT '',
    label TEXT NOT NULL DEFAULT '',
    expansions TEXT NOT NULL DEFAULT '[]',
    evidence INTEGER NOT NULL DEFAULT 1,
    sources TEXT NOT NULL DEFAULT '',
    inv_id TEXT NOT NULL DEFAULT '',
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    PRIMARY KEY (inv_id, term_norm)
);
CREATE INDEX IF NOT EXISTS idx_term_index_kind ON term_index(kind, evidence DESC, last_seen DESC);

CREATE TABLE IF NOT EXISTS extracted_entities (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    inv_id TEXT NOT NULL,
    finding_id TEXT NOT NULL,
    entity_type TEXT NOT NULL,
    value_raw TEXT NOT NULL,
    value_norm TEXT NOT NULL,
    tier TEXT DEFAULT 'tier:characteristic',
    context_score REAL DEFAULT 0.50,
    snippet_ctx TEXT DEFAULT '',
    promoted_to_pivot INTEGER DEFAULT 0,
    created_at TEXT NOT NULL,
    UNIQUE(inv_id, finding_id, entity_type, value_norm)
);
CREATE INDEX IF NOT EXISTS idx_extracted_inv_norm ON extracted_entities(inv_id, value_norm);
CREATE INDEX IF NOT EXISTS idx_extracted_finding ON extracted_entities(finding_id);

-- Contact candidates are reviewed independently from their source finding.
-- Keeping this table separate prevents a contact decision from promoting
-- unrelated extracted entities or adding a candidate to the global term index.
CREATE TABLE IF NOT EXISTS identity_contact_reviews (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    inv_id TEXT NOT NULL,
    finding_id TEXT NOT NULL,
    entity_type TEXT NOT NULL CHECK (entity_type IN ('type:email', 'type:phone')),
    value_raw TEXT NOT NULL,
    value_norm TEXT NOT NULL,
    identity_match TEXT NOT NULL DEFAULT 'unclassified',
    source_url TEXT NOT NULL,
    engine TEXT NOT NULL DEFAULT '',
    source TEXT NOT NULL DEFAULT '',
    title TEXT NOT NULL DEFAULT '',
    snippet_ctx TEXT NOT NULL DEFAULT '',
    review_status TEXT NOT NULL DEFAULT 'pending'
        CHECK (review_status IN ('pending', 'validated', 'rejected')),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(inv_id, finding_id, entity_type, value_norm)
);
CREATE INDEX IF NOT EXISTS idx_identity_contact_reviews_inv_status
    ON identity_contact_reviews(inv_id, review_status, updated_at DESC);
CREATE INDEX IF NOT EXISTS idx_identity_contact_reviews_finding
    ON identity_contact_reviews(finding_id);

CREATE TABLE IF NOT EXISTS pivot_queue (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    inv_id TEXT NOT NULL,
    entity_type TEXT NOT NULL,
    entity_raw TEXT NOT NULL,
    entity_norm TEXT NOT NULL,
    source_finding_id TEXT DEFAULT '',
    priority_score REAL DEFAULT 0.50,
    depth INTEGER DEFAULT 1,
    status TEXT DEFAULT 'pending',
    connectors_run TEXT DEFAULT '[]',
    findings_produced INTEGER DEFAULT 0,
    error_msg TEXT DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(inv_id, entity_type, entity_norm)
);
CREATE INDEX IF NOT EXISTS idx_pivot_queue_inv_status ON pivot_queue(inv_id, status, priority_score DESC);

CREATE TABLE IF NOT EXISTS executed_queries (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    inv_id TEXT NOT NULL,
    engine TEXT NOT NULL DEFAULT 'searxng',
    -- query_norm stores a scoped HMAC fingerprint after migration, never query text.
    query_norm TEXT NOT NULL,
    query_raw TEXT NOT NULL,
    result_count INTEGER DEFAULT 0,
    executed_at TEXT NOT NULL,
    UNIQUE(inv_id, engine, query_norm)
);
CREATE INDEX IF NOT EXISTS idx_executed_queries_inv ON executed_queries(inv_id, engine);

CREATE TABLE IF NOT EXISTS vault_schema_migrations (
    name TEXT PRIMARY KEY,
    applied_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS rejected_items (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    inv_id TEXT NOT NULL,
    item_type TEXT NOT NULL DEFAULT 'term',
    value_norm TEXT NOT NULL,
    value_raw TEXT NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE(inv_id, item_type, value_norm)
);
CREATE INDEX IF NOT EXISTS idx_rejected_items_inv ON rejected_items(inv_id, item_type);
"""

MIGRATION_COLUMNS = (
    ("findings", "confidence", "REAL DEFAULT 0.85"),
    ("findings", "observed_at", "TEXT"),
    ("findings", "family", "TEXT DEFAULT 'family:ecosystem'"),
    ("findings", "cluster_id", "TEXT DEFAULT ''"),
    ("findings", "data_type", "TEXT DEFAULT 'type:web_page'"),
    ("findings", "data_domain", "TEXT DEFAULT 'domain:web_presence'"),
    ("findings", "anchor_score", "REAL DEFAULT 0.50"),
    ("findings", "avatar_dhash", "TEXT DEFAULT ''"),
    ("findings", "created_at_ext", "TEXT DEFAULT ''"),
    ("findings", "updated_at_ext", "TEXT DEFAULT ''"),
    ("findings", "closed_at_ext", "TEXT DEFAULT ''"),
    ("findings", "external_uid", "TEXT DEFAULT ''"),
    ("findings", "specificity_tier", "TEXT DEFAULT 'tier:common'"),
    ("findings", "specificity_score", "REAL DEFAULT 0.40"),
    ("findings", "art_domain", "TEXT DEFAULT 'art:general'"),
    ("findings", "temporal_era", "TEXT DEFAULT 'era:date_inconnue'"),
    ("findings", "vitality_state", "TEXT DEFAULT 'vitality:date_inconnue'"),
    ("findings", "characteristics", "TEXT DEFAULT '[]'"),
    ("findings", "primary_profile_path", "TEXT DEFAULT ''"),
    ("findings", "profile_hypotheses", "TEXT DEFAULT '[]'"),
    ("findings", "validated_count", "INTEGER DEFAULT 0"),
    ("findings", "triage_state", "TEXT DEFAULT 'untriaged'"),
    ("findings", "triage_status", "TEXT DEFAULT 'pending'"),
    ("findings", "shared_infrastructure", "INTEGER DEFAULT 0"),
    ("findings", "warning_reason", "TEXT DEFAULT ''"),
    ("relations", "triage_status", "TEXT DEFAULT 'pending'"),
    ("archives", "hmac_seal", "TEXT DEFAULT ''"),
    ("archives", "screenshot_path", "TEXT DEFAULT ''"),
    ("archives", "seal_version", "INTEGER NOT NULL DEFAULT 1"),
    ("archives", "text_sha256", "TEXT DEFAULT ''"),
    ("archives", "screenshot_sha256", "TEXT DEFAULT ''"),
    ("archives", "source_snapshot_path", "TEXT DEFAULT ''"),
    ("executed_queries", "query_raw", "TEXT NOT NULL DEFAULT ''"),
)

SECONDARY_INDEXES = (
    "CREATE INDEX IF NOT EXISTS idx_call_cache_engine ON external_call_cache(engine, created_at DESC)",
    "CREATE INDEX IF NOT EXISTS idx_call_cache_scope_engine ON external_call_cache(inv_id, engine, created_at DESC)",
    "CREATE INDEX IF NOT EXISTS idx_term_index_kind ON term_index(kind, evidence DESC, last_seen DESC)",
    "CREATE INDEX IF NOT EXISTS idx_findings_inv_family ON findings(inv_id, family, confidence DESC)",
    "CREATE INDEX IF NOT EXISTS idx_findings_inv_cluster ON findings(inv_id, cluster_id)",
    "CREATE INDEX IF NOT EXISTS idx_findings_inv_art ON findings(inv_id, art_domain, confidence DESC)",
    "CREATE INDEX IF NOT EXISTS idx_findings_inv_tier ON findings(inv_id, specificity_tier, confidence DESC)",
    "CREATE INDEX IF NOT EXISTS idx_findings_inv_profile ON findings(inv_id, primary_profile_path, confidence DESC)",
    "CREATE INDEX IF NOT EXISTS idx_findings_inv_triage ON findings(inv_id, triage_state)",
    "CREATE INDEX IF NOT EXISTS idx_findings_inv_triage_status ON findings(inv_id, triage_status)",
)


def ensure_column(conn, table_name: str, column_name: str, column_def: str) -> None:
    cols = {r["name"] for r in conn.execute(f"PRAGMA table_info({table_name})").fetchall()}
    if column_name not in cols:
        try:
            conn.execute(f"ALTER TABLE {table_name} ADD COLUMN {column_name} {column_def}")
        except sqlite3.OperationalError:
            # A concurrent initializer may have added the same column after
            # our PRAGMA read. Suppress only that idempotent race; locked DBs,
            # malformed DDL, missing tables, and I/O failures must surface.
            current = {r["name"] for r in conn.execute(f"PRAGMA table_info({table_name})").fetchall()}
            if column_name not in current:
                raise


def migrate_executed_queries(conn, digest_query) -> bool:
    """Replace legacy query text with scoped HMAC fingerprints, preserving dedup.

    ``digest_query`` accepts ``(inv_id, engine, query_text)`` and must return the
    versioned fingerprint for that investigation and engine. The caller owns the
    local key and injects the callback so this schema module never reads secrets.
    Colliding legacy canonical queries merge result counts and retain the latest
    execution timestamp. Query text is removed from the live rows atomically.
    """
    migration_name = "executed_queries_scoped_hmac_v1"
    if conn.execute(
        "SELECT 1 FROM vault_schema_migrations WHERE name = ?", (migration_name,)
    ).fetchone():
        return False

    conn.execute("BEGIN IMMEDIATE")
    try:
        # Recheck after acquiring the write lock for concurrent startup.
        if conn.execute(
            "SELECT 1 FROM vault_schema_migrations WHERE name = ?", (migration_name,)
        ).fetchone():
            conn.commit()
            return False

        rows = conn.execute(
            """SELECT id, inv_id, engine, query_norm, query_raw, result_count, executed_at
               FROM executed_queries ORDER BY id"""
        ).fetchall()
        merged = {}
        for row in rows:
            row_id, inv_id, engine, query_norm, query_raw, result_count, executed_at = row
            inv_id = str(inv_id or "")
            engine = str(engine or "searxng")
            query_norm = str(query_norm or "")
            query_raw = str(query_raw or "")

            # Before this migration query_norm is already the canonical value
            # used by the dedup key. Prefer it over query_raw, which older
            # writers truncated to 500 characters. The marker makes rehashing
            # unnecessary on subsequent initializations.
            source_query = query_norm or query_raw
            fingerprint = digest_query(inv_id, engine, source_query) if source_query else ""
            if not fingerprint:
                # Empty/invalid legacy entries have no useful dedup key.
                continue

            key = (inv_id, engine, fingerprint)
            current = merged.get(key)
            if current is None:
                merged[key] = [
                    row_id,
                    inv_id,
                    engine,
                    fingerprint,
                    max(0, int(result_count or 0)),
                    str(executed_at or ""),
                ]
            else:
                current[4] = max(current[4], max(0, int(result_count or 0)))
                current[5] = max(current[5], str(executed_at or ""))

        conn.execute("DELETE FROM executed_queries")
        conn.executemany(
            """INSERT INTO executed_queries
               (id, inv_id, engine, query_norm, query_raw, result_count, executed_at)
               VALUES (?, ?, ?, ?, '', ?, ?)""",
            merged.values(),
        )
        conn.execute(
            """INSERT INTO vault_schema_migrations (name, applied_at)
               VALUES (?, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))""",
            (migration_name,),
        )
        conn.commit()
        return True
    except Exception:
        conn.rollback()
        raise


def migrate_term_index_scope(conn) -> None:
    """Change the legacy global term key into an explicit per-investigation key."""
    info = conn.execute("PRAGMA table_info(term_index)").fetchall()
    if not info:
        return
    primary_key = [row["name"] for row in sorted(info, key=lambda row: int(row["pk"] or 0)) if int(row["pk"] or 0)]
    if primary_key == ["inv_id", "term_norm"]:
        return

    conn.execute("BEGIN")
    try:
        conn.execute("DROP INDEX IF EXISTS idx_term_index_kind")
        conn.execute("ALTER TABLE term_index RENAME TO term_index_legacy_scope")
        conn.execute(
            """
            CREATE TABLE term_index (
                term_norm TEXT NOT NULL,
                kind TEXT NOT NULL DEFAULT '',
                label TEXT NOT NULL DEFAULT '',
                expansions TEXT NOT NULL DEFAULT '[]',
                evidence INTEGER NOT NULL DEFAULT 1,
                sources TEXT NOT NULL DEFAULT '',
                inv_id TEXT NOT NULL DEFAULT '',
                first_seen TEXT NOT NULL,
                last_seen TEXT NOT NULL,
                PRIMARY KEY (inv_id, term_norm)
            )
            """
        )
        conn.execute(
            """
            INSERT INTO term_index
            (term_norm, kind, label, expansions, evidence, sources, inv_id, first_seen, last_seen)
            SELECT term_norm, kind, label, expansions, evidence, sources, COALESCE(inv_id, ''), first_seen, last_seen
            FROM term_index_legacy_scope
            """
        )
        conn.execute("DROP TABLE term_index_legacy_scope")
        conn.commit()
    except Exception:
        conn.rollback()
        raise


def migrate_external_call_cache_scope(conn) -> None:
    """Drop legacy unscoped query/result cache rows and establish an inv_id key.

    The old schema retained query text and response bodies without an investigation
    identifier. Those rows cannot be safely assigned to a case, so migration
    intentionally discards them instead of making them globally reusable.
    """
    info = conn.execute("PRAGMA table_info(external_call_cache)").fetchall()
    if not info:
        return
    columns = {row["name"] for row in info}
    primary_key = [row["name"] for row in sorted(info, key=lambda row: int(row["pk"] or 0)) if int(row["pk"] or 0)]
    if "inv_id" in columns and primary_key == ["inv_id", "call_key"]:
        return

    conn.execute("BEGIN")
    try:
        conn.execute("DROP INDEX IF EXISTS idx_call_cache_engine")
        conn.execute("DROP INDEX IF EXISTS idx_call_cache_scope_engine")
        conn.execute("ALTER TABLE external_call_cache RENAME TO external_call_cache_legacy_unscoped")
        conn.execute(
            """
            CREATE TABLE external_call_cache (
                call_key TEXT NOT NULL,
                inv_id TEXT NOT NULL DEFAULT '',
                engine TEXT NOT NULL,
                query_norm TEXT NOT NULL,
                response_json TEXT NOT NULL,
                result_count INTEGER DEFAULT 0,
                created_at TEXT NOT NULL,
                hit_count INTEGER DEFAULT 0,
                last_hit_at TEXT NOT NULL,
                PRIMARY KEY (inv_id, call_key)
            )
            """
        )
        # No copying: the legacy rows contain queries/results but no trustworthy
        # owner. They must not be shared or assigned to an investigation.
        conn.execute("DROP TABLE external_call_cache_legacy_unscoped")
        conn.commit()
    except Exception:
        conn.rollback()
        raise


def apply_schema_and_migrations(conn) -> None:
    conn.executescript(SCHEMA_SQL)
    for table_name, col_name, col_def in MIGRATION_COLUMNS:
        ensure_column(conn, table_name, col_name, col_def)
    migrate_term_index_scope(conn)
    migrate_external_call_cache_scope(conn)
    for idx_sql in SECONDARY_INDEXES:
        conn.execute(idx_sql)
    conn.commit()
