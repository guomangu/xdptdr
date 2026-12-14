"""Synthetic temp-database coverage for Cycle 9 cache retention and query privacy."""

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import re
import sqlite3
import shutil
import sys
import subprocess
import tempfile
import unittest
from urllib.parse import parse_qs, urlparse
from unittest import mock


HUB_DIR = Path(__file__).resolve().parent.parent / "containers" / "hub"
if str(HUB_DIR) not in sys.path:
    sys.path.insert(0, str(HUB_DIR))

import app  # noqa: E402
import vault  # noqa: E402
import vault_storage  # noqa: E402
from routes import vault_routes  # noqa: E402


SYNTHETIC_QUERY = "synthetic Aster Example lookup aster.retention.94721@contact.invalid"
SYNTHETIC_QUERY_ALT = "  SYNTHETIC   ASTER EXAMPLE lookup aster.retention.94721@contact.invalid  "
SYNTHETIC_SECRET = "a" * 64


class Cycle9RetentionPrivacyTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="synthetic-cycle9-retention-")
        self.root = Path(self.temporary.name)
        self.original_paths = (
            vault.DATA_DIR,
            vault.DB_PATH,
            vault.ARCHIVES_DIR,
            vault.SECRET_KEY_PATH,
        )
        self._use_data_dir(self.root / "hub-data", initialize=True)

    def tearDown(self):
        (
            vault.DATA_DIR,
            vault.DB_PATH,
            vault.ARCHIVES_DIR,
            vault.SECRET_KEY_PATH,
        ) = self.original_paths
        self.temporary.cleanup()

    def _use_data_dir(self, data_dir, initialize=False):
        data_dir = Path(data_dir)
        data_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        vault.DATA_DIR = data_dir
        vault.DB_PATH = data_dir / "osint_vault.db"
        vault.ARCHIVES_DIR = data_dir / "archives"
        vault.SECRET_KEY_PATH = data_dir / "vault_secret.key"
        if initialize:
            vault.init_db()

    def _connect(self):
        conn = sqlite3.connect(str(vault.DB_PATH))
        conn.row_factory = sqlite3.Row
        return conn

    def _seed_cache_row(
        self,
        call_key,
        *,
        inv_id="synthetic-inv",
        engine="synthetic-engine",
        payload='{"ok":true,"source":"synthetic-fixture"}',
        created_at="2026-01-02T00:00:00Z",
        last_hit_at="2026-01-02T00:00:00Z",
    ):
        conn = self._connect()
        try:
            conn.execute(
                """INSERT INTO external_call_cache
                   (call_key, inv_id, engine, query_norm, response_json, result_count,
                    created_at, hit_count, last_hit_at)
                   VALUES (?, ?, ?, ?, ?, 1, ?, 0, ?)""",
                (call_key, inv_id, engine, "synthetic-query-fingerprint", payload, created_at, last_hit_at),
            )
            conn.commit()
        finally:
            conn.close()

    def _cache_key(self, engine, query):
        return vault_storage.make_call_cache_key(
            engine, query, key=vault.get_or_create_secret_key()
        )[0]

    def _timestamp(self, value):
        return value.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    def test_expiry_uses_created_at_and_expired_read_never_returns_stale_payload(self):
        now = datetime.now(timezone.utc).replace(microsecond=0)
        stale_query = "synthetic stale Aster lookup"
        live_query = "synthetic live Aster lookup"
        stale_key = self._cache_key("synthetic-engine", stale_query)
        live_key = self._cache_key("synthetic-engine", live_query)
        self._seed_cache_row(
            stale_key,
            inv_id="synthetic-stale-inv",
            created_at=self._timestamp(now - timedelta(hours=24, seconds=1)),
            # Recent access must not extend the fixed retention window.
            last_hit_at=self._timestamp(now),
            payload='{"ok":true,"marker":"expired"}',
        )
        self._seed_cache_row(
            live_key,
            inv_id="synthetic-live-inv",
            created_at=self._timestamp(now - timedelta(hours=23)),
            # Old access must not expire a row whose created_at is still fresh.
            last_hit_at=self._timestamp(now - timedelta(hours=26)),
            payload='{"ok":true,"marker":"live"}',
        )

        with mock.patch.object(vault_storage, "init_db", return_value=None):
            stale = vault_storage.get_cached_call(
                vault.DB_PATH,
                "synthetic-engine",
                stale_query,
                inv_id="synthetic-stale-inv",
                hmac_key=vault.get_or_create_secret_key(),
            )
            live = vault_storage.get_cached_call(
                vault.DB_PATH,
                "synthetic-engine",
                live_query,
                inv_id="synthetic-live-inv",
                hmac_key=vault.get_or_create_secret_key(),
            )

        self.assertIsNone(stale, "an expired cache entry must not be served")
        self.assertEqual(live, {"ok": True, "marker": "live", "cached": True})
        conn = self._connect()
        try:
            rows = conn.execute(
                "SELECT call_key, created_at FROM external_call_cache ORDER BY call_key"
            ).fetchall()
        finally:
            conn.close()
        self.assertEqual([(row[0], row[1]) for row in rows], [(live_key, self._timestamp(now - timedelta(hours=23)))])

    def test_expired_rows_are_purged_during_initialization(self):
        now = datetime.now(timezone.utc).replace(microsecond=0)
        self._seed_cache_row(
            "synthetic-expired-on-init",
            created_at=self._timestamp(now - timedelta(hours=25)),
            last_hit_at=self._timestamp(now),
        )
        self._seed_cache_row(
            "synthetic-live-on-init",
            inv_id="synthetic-live-init",
            created_at=self._timestamp(now - timedelta(hours=2)),
            last_hit_at=self._timestamp(now - timedelta(hours=2)),
        )

        vault.init_db()

        conn = self._connect()
        try:
            keys = {row[0] for row in conn.execute("SELECT call_key FROM external_call_cache")}
        finally:
            conn.close()
        self.assertEqual(keys, {"synthetic-live-on-init"})

    def test_expired_rows_are_purged_during_write(self):
        now = datetime.now(timezone.utc).replace(microsecond=0)
        self._seed_cache_row(
            "synthetic-expired-on-write",
            created_at=self._timestamp(now - timedelta(hours=25)),
            last_hit_at=self._timestamp(now),
        )

        with mock.patch.object(vault_storage, "init_db", return_value=None):
            vault_storage.put_cached_call(
                vault.DB_PATH,
                "synthetic-engine",
                {"ok": True, "marker": "new-write"},
                1,
                "synthetic new write query",
                inv_id="synthetic-new-write-inv",
                hmac_key=vault.get_or_create_secret_key(),
            )

        conn = self._connect()
        try:
            keys = {row[0] for row in conn.execute("SELECT call_key FROM external_call_cache")}
        finally:
            conn.close()
        self.assertEqual(len(keys), 1)
        self.assertNotIn("synthetic-expired-on-write", keys)

    def test_global_row_budget_is_512_across_investigations_and_engines(self):
        now = datetime.now(timezone.utc).replace(microsecond=0)
        created = now - timedelta(hours=12)
        conn = self._connect()
        try:
            conn.executemany(
                """INSERT INTO external_call_cache
                   (call_key, inv_id, engine, query_norm, response_json, result_count,
                    created_at, hit_count, last_hit_at)
                   VALUES (?, ?, ?, ?, ?, 1, ?, 0, ?)""",
                [
                    (
                        f"synthetic-row-{index:04d}",
                        f"synthetic-inv-{index % 7}",
                        f"synthetic-engine-{index % 3}",
                        f"synthetic-query-{index}",
                        '{"ok":true}',
                        self._timestamp(created + timedelta(seconds=index)),
                        self._timestamp(created + timedelta(seconds=index)),
                    )
                    for index in range(513)
                ],
            )
            conn.commit()
        finally:
            conn.close()

        vault.init_db()
        conn = self._connect()
        try:
            count = conn.execute("SELECT COUNT(*) FROM external_call_cache").fetchone()[0]
            oldest = conn.execute(
                "SELECT COUNT(*) FROM external_call_cache WHERE call_key = 'synthetic-row-0000'"
            ).fetchone()[0]
        finally:
            conn.close()

        self.assertEqual(count, 512)
        self.assertEqual(oldest, 0)

    def test_global_payload_budget_counts_utf8_bytes_and_evicts_oldest_rows(self):
        now = datetime.now(timezone.utc).replace(microsecond=0)
        created = now - timedelta(hours=12)
        # 129 payloads are individually below the 400 KB entry limit but their
        # UTF-8 bytes together exceed the global 32 MiB retention budget.
        payload = json.dumps({"pad": "é" * 131_000}, ensure_ascii=False)
        payload_bytes = len(payload.encode("utf-8"))
        self.assertLessEqual(payload_bytes, vault_storage.EXTERNAL_CALL_CACHE_MAX_ENTRY_BYTES)
        self.assertGreater(payload_bytes * 129, vault_storage.EXTERNAL_CALL_CACHE_MAX_PAYLOAD_BYTES)
        conn = self._connect()
        try:
            conn.executemany(
                """INSERT INTO external_call_cache
                   (call_key, inv_id, engine, query_norm, response_json, result_count,
                    created_at, hit_count, last_hit_at)
                   VALUES (?, ?, ?, ?, ?, 1, ?, 0, ?)""",
                [
                    (
                        f"synthetic-bytes-{index:04d}",
                        f"synthetic-byte-inv-{index}",
                        "synthetic-byte-engine",
                        f"synthetic-byte-query-{index}",
                        payload,
                        self._timestamp(created + timedelta(seconds=index)),
                        self._timestamp(created + timedelta(seconds=index)),
                    )
                    for index in range(129)
                ],
            )
            conn.commit()
        finally:
            conn.close()

        vault.init_db()
        conn = self._connect()
        try:
            count, total_bytes = conn.execute(
                "SELECT COUNT(*), SUM(length(CAST(response_json AS BLOB))) FROM external_call_cache"
            ).fetchone()
            oldest = conn.execute(
                "SELECT COUNT(*) FROM external_call_cache WHERE call_key = 'synthetic-bytes-0000'"
            ).fetchone()[0]
        finally:
            conn.close()

        self.assertEqual(count, 128)
        self.assertLessEqual(total_bytes, vault_storage.EXTERNAL_CALL_CACHE_MAX_PAYLOAD_BYTES)
        self.assertEqual(oldest, 0)

    def _seed_legacy_executed_queries(self):
        vault.DB_PATH.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        vault.SECRET_KEY_PATH.write_text(SYNTHETIC_SECRET + "\n", encoding="ascii")
        conn = self._connect()
        try:
            conn.execute(
                """CREATE TABLE executed_queries (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    inv_id TEXT NOT NULL,
                    engine TEXT NOT NULL DEFAULT 'searxng',
                    query_norm TEXT NOT NULL,
                    query_raw TEXT NOT NULL,
                    result_count INTEGER DEFAULT 0,
                    executed_at TEXT NOT NULL,
                    UNIQUE(inv_id, engine, query_norm)
                )"""
            )
            conn.executemany(
                """INSERT INTO executed_queries
                   (id, inv_id, engine, query_norm, query_raw, result_count, executed_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?)""",
                [
                    (1, "synthetic-inv-a", "searxng", "ASTER   example", "Aster Example", 2, "2026-01-01T00:00:00Z"),
                    (2, "synthetic-inv-a", "searxng", "aster example", " aster example ", 5, "2026-01-03T00:00:00Z"),
                    (3, "synthetic-inv-b", "searxng", "aster example", "Aster Example", 7, "2026-01-02T00:00:00Z"),
                    (4, "synthetic-inv-a", "other-engine", "aster example", "Aster Example", 3, "2026-01-02T00:00:00Z"),
                ],
            )
            conn.commit()
        finally:
            conn.close()

    def test_legacy_migration_is_idempotent_hmac_scoped_and_merges_canonical_duplicates(self):
        # Replace the fresh database with a legacy fixture before initializing.
        vault.DB_PATH.unlink(missing_ok=True)
        for suffix in ("-wal", "-shm", "-journal"):
            Path(f"{vault.DB_PATH}{suffix}").unlink(missing_ok=True)
        self._seed_legacy_executed_queries()
        vault.init_db()

        conn = self._connect()
        try:
            rows = [dict(row) for row in conn.execute(
                "SELECT id, inv_id, engine, query_norm, query_raw, result_count, executed_at "
                "FROM executed_queries ORDER BY inv_id, engine"
            )]
            marker = conn.execute(
                "SELECT name FROM vault_schema_migrations "
                "WHERE name = 'executed_queries_scoped_hmac_v1'"
            ).fetchone()
        finally:
            conn.close()

        self.assertEqual(len(rows), 3, "canonical legacy duplicates should be merged")
        self.assertIsNotNone(marker)
        self.assertEqual(
            [(row["result_count"], row["executed_at"]) for row in rows if row["inv_id"] == "synthetic-inv-a" and row["engine"] == "searxng"],
            [(5, "2026-01-03T00:00:00Z")],
        )
        self.assertTrue(all(row["query_raw"] == "" for row in rows))
        self.assertTrue(all(re.fullmatch(r"hmac-sha256:v1:[0-9a-f]{64}", row["query_norm"]) for row in rows))
        scoped_fingerprints = {row["query_norm"] for row in rows}
        self.assertEqual(len(scoped_fingerprints), 3, "same query in another investigation or engine must have a different HMAC")
        self.assertNotIn("aster example", json.dumps(rows).lower())
        self.assertTrue(vault.has_executed_query("synthetic-inv-a", "searxng", "ASTER example"))

        before = [(row["id"], row["query_norm"], row["result_count"], row["executed_at"]) for row in rows]
        vault.init_db()
        conn = self._connect()
        try:
            after = [tuple(row) for row in conn.execute(
                "SELECT id, query_norm, result_count, executed_at "
                "FROM executed_queries ORDER BY id"
            )]
        finally:
            conn.close()
        self.assertEqual(after, sorted(before, key=lambda row: row[0]))

    def test_new_executed_query_dedup_and_api_projection_never_exposes_raw_query(self):
        vault.record_executed_query("synthetic-api-inv", "synthetic-engine", SYNTHETIC_QUERY, 2)
        vault.record_executed_query("synthetic-api-inv", "synthetic-engine", SYNTHETIC_QUERY_ALT, 5)
        self.assertTrue(vault.has_executed_query("synthetic-api-inv", "synthetic-engine", SYNTHETIC_QUERY_ALT))

        conn = self._connect()
        try:
            rows = [dict(row) for row in conn.execute(
                "SELECT * FROM executed_queries WHERE inv_id = 'synthetic-api-inv'"
            )]
        finally:
            conn.close()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["result_count"], 5)
        self.assertEqual(rows[0]["query_raw"], "")
        self.assertRegex(rows[0]["query_norm"], r"^hmac-sha256:v1:[0-9a-f]{64}$")

        sent = {}

        class FakeHandler:
            def _send_json(self, payload, status=200):
                sent["payload"] = payload
                sent["status"] = status

        handled = vault_routes.handle_get(
            FakeHandler(),
            urlparse("/api/vault/executed-queries?inv_id=synthetic-api-inv&engine=synthetic-engine"),
            parse_qs("inv_id=synthetic-api-inv&engine=synthetic-engine"),
            app,
        )
        self.assertTrue(handled)
        self.assertEqual(sent["status"], 200)
        response = sent["payload"]
        self.assertEqual(len(response["items"]), 1)
        self.assertEqual(
            set(response["items"][0]),
            {"id", "inv_id", "engine", "query_norm", "result_count", "executed_at"},
        )
        serialized = json.dumps(response, ensure_ascii=False)
        self.assertNotIn(SYNTHETIC_QUERY.lower(), serialized.lower())
        self.assertNotIn("query_raw", serialized)

    def test_loading_investigation_never_reads_or_displays_query_fingerprints(self):
        runner_path = HUB_DIR / "static" / "js" / "07b-search-runner.js"
        actions_path = HUB_DIR / "static" / "js" / "07c-async-actions.js"
        runner = runner_path.read_text(encoding="utf-8")
        actions = actions_path.read_text(encoding="utf-8")
        self.assertNotIn("syncExecutedQueries", runner)
        self.assertNotIn("function syncExecutedQueries", actions)

        if not shutil.which("node"):
            self.skipTest("Node.js is required for the synthetic UI fingerprint contract")

        fingerprint = "hmac-sha256:v1:" + ("b" * 64)
        script = f"""
const vm = require('node:vm');
const runner = {json.dumps(runner)};
const fingerprint = {json.dumps(fingerprint)};
const start = runner.indexOf('async function fluxLoadInv(');
const end = runner.indexOf('\\n\\n// ---- Fiabilité', start);
if (start < 0 || end < 0) throw new Error('fluxLoadInv function boundary changed');
const apiCalls = [];
const elements = new Map([
  ['flux-input', {{value: ''}}],
  ['native-filter-q', {{value: ''}}],
]);
const sandbox = {{
  HubState: {{
    invId: '', invTarget: '', tokens: [], skippedTokens: new Set(),
    rejectedDomains: new Set(), executedQueries: new Set(), appliedTokens: [],
    localFilterTags: [], confBefore: {{}}, pendingNewCount: 0,
  }},
  NAV_STATE: {{activeTab: 'flux', activeInvId: ''}},
  _activeInv: null,
  document: {{getElementById: id => elements.get(id) || null}},
  api: async path => {{
    apiCalls.push(path);
    if (path === '/api/investigations') return {{items: [{{id: 'synthetic-inv', target: 'synthetic target'}}]}};
    if (path.startsWith('/api/vault/executed-queries')) return {{ok: true, items: [{{query_norm: fingerprint}}]}};
    throw new Error('unexpected synthetic API path: ' + path);
  }},
  // Simulate the old helper: if the loader calls it, an opaque signature is
  // deliberately added to the same set used for local human-readable qSigs.
  syncExecutedQueries: async invId => {{
    const response = await sandbox.api('/api/vault/executed-queries?inv_id=' + encodeURIComponent(invId));
    (response.items || []).forEach(item => sandbox.HubState.executedQueries.add(String(item.query_norm)));
  }},
  persistNavState: () => undefined,
  loadPersonalTree: () => true,
  renderTrackedInvestigationProgress: () => undefined,
  updateFluxInvLabel: () => undefined,
  switchTab: () => undefined,
  renderPersonalTree: () => undefined,
  loadFluxFeed: async () => undefined,
  loadRailDossiers: () => undefined,
  toast: () => undefined,
  console,
}};
vm.createContext(sandbox);
vm.runInContext(runner.slice(start, end), sandbox);
sandbox.fluxLoadInv('synthetic-inv', {{explicit: false}}).then(() => {{
  const visibleState = JSON.stringify({{
    elements: [...elements.values()],
    executedQueries: [...sandbox.HubState.executedQueries],
  }});
  process.stdout.write(JSON.stringify({{
    apiCalls,
    fingerprintStored: sandbox.HubState.executedQueries.has(fingerprint),
    fingerprintVisible: visibleState.includes(fingerprint),
  }}));
}}).catch(error => {{
  process.stderr.write(error && error.stack ? error.stack : String(error));
  process.exitCode = 1;
}});
"""
        completed = subprocess.run(
            ["node", "-e", script],
            check=False,
            capture_output=True,
            text=True,
            timeout=5,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        result = json.loads(completed.stdout)
        self.assertEqual(result["apiCalls"], ["/api/investigations"])
        self.assertFalse(result["fingerprintStored"], result)
        self.assertFalse(result["fingerprintVisible"], result)


if __name__ == "__main__":
    unittest.main()
