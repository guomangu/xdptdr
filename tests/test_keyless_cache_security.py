"""Synthetic, temporary-directory tests for the scoped keyless cache."""

import hashlib
import importlib
import os
from pathlib import Path
import sqlite3
import stat
import sys
import tempfile
import unittest


HUB_DIR = Path(__file__).resolve().parent.parent / "containers" / "hub"
if str(HUB_DIR) not in sys.path:
    sys.path.insert(0, str(HUB_DIR))

import keyless_cache  # noqa: E402
import vault_schema  # noqa: E402


SYNTHETIC_QUERY = "synthetic Aster Example lookup aster.review.94721@contact.invalid"
SYNTHETIC_QUERY_2 = "synthetic Aster Example lookup variant-94722@contact.invalid"
SYNTHETIC_PAYLOAD = {"ok": True, "source": "synthetic-fixture"}


class KeylessCacheSecurityTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="synthetic-keyless-cache-")
        self.root = Path(self.temporary.name) / "private-cache"
        self.db_path = self.root / "keyless_cache.db"
        self.clock = {"now": 100_000.0}

    def tearDown(self):
        self.temporary.cleanup()

    def _cache(self, path=None):
        return keyless_cache.KeylessCache(
            db_path=path or self.db_path,
            now_fn=lambda: self.clock["now"],
        )

    def _rows(self, path=None):
        database = path or self.db_path
        conn = sqlite3.connect(str(database))
        try:
            conn.row_factory = sqlite3.Row
            return conn.execute(
                "SELECT inv_id, source, query_key, payload, created_at, ttl, hits "
                "FROM keyless_cache ORDER BY inv_id, source, query_key"
            ).fetchall()
        finally:
            conn.close()

    def _cache_files(self, root=None):
        base = root or self.root
        return [path for path in base.rglob("*") if path.is_file()]

    def test_scope_and_hmac_fingerprint_cover_investigation_source_and_query(self):
        cache = self._cache()
        cache.set("synthetic-engine", SYNTHETIC_QUERY, {"label": "scope-a"}, inv_id="synthetic-inv-a")
        cache.set("synthetic-engine", SYNTHETIC_QUERY, {"label": "scope-b"}, inv_id="synthetic-inv-b")
        cache.set("other-synthetic-engine", SYNTHETIC_QUERY, {"label": "source-b"}, inv_id="synthetic-inv-a")
        cache.set("synthetic-engine", SYNTHETIC_QUERY_2, {"label": "query-b"}, inv_id="synthetic-inv-a")
        stable_key = cache._scope_and_key(
            "synthetic-engine", SYNTHETIC_QUERY, "synthetic-inv-a"
        )[2]
        reopened = self._cache()
        self.assertEqual(
            reopened._scope_and_key("synthetic-engine", SYNTHETIC_QUERY, "synthetic-inv-a")[2],
            stable_key,
        )

        self.assertIsNone(cache.get("synthetic-engine", SYNTHETIC_QUERY))
        self.assertEqual(
            cache.get("synthetic-engine", SYNTHETIC_QUERY, inv_id="synthetic-inv-a"),
            {"label": "scope-a"},
        )
        self.assertEqual(
            cache.get("synthetic-engine", SYNTHETIC_QUERY, inv_id="synthetic-inv-b"),
            {"label": "scope-b"},
        )
        cache.set("synthetic-engine", SYNTHETIC_QUERY, {"label": "updated"}, inv_id="synthetic-inv-a")

        rows = self._rows()
        keys = [row["query_key"] for row in rows]
        self.assertEqual(len(keys), 4)
        self.assertEqual(len(set(keys)), 4)
        for key in keys:
            self.assertRegex(key, r"^[0-9a-f]{64}$")

        persisted = b"\n".join(path.read_bytes() for path in self._cache_files())
        for query in (SYNTHETIC_QUERY, SYNTHETIC_QUERY_2):
            normalized = query.strip().lower().encode("utf-8")
            simple_sha256 = hashlib.sha256(normalized).hexdigest().encode("ascii")
            self.assertNotIn(normalized, persisted)
            self.assertNotIn(simple_sha256, persisted)

    def test_missing_scope_bypasses_cache_for_get_set_and_fetch(self):
        cache = self._cache()
        cache.set("synthetic-engine", SYNTHETIC_QUERY, {"label": "scoped"}, inv_id="synthetic-inv-a")
        before = len(self._rows())

        cache.set("synthetic-engine", SYNTHETIC_QUERY_2, {"label": "unscoped"})
        self.assertIsNone(cache.get("synthetic-engine", SYNTHETIC_QUERY_2))

        calls = []

        def fetcher():
            calls.append("called")
            return {"sequence": len(calls)}

        first = keyless_cache.fetch_with_cache(
            "synthetic-engine", SYNTHETIC_QUERY, fetcher, cache=cache
        )
        second = keyless_cache.fetch_with_cache(
            "synthetic-engine", SYNTHETIC_QUERY, fetcher, cache=cache, inv_id=""
        )

        self.assertEqual(first, {"cached": False, "payload": {"sequence": 1}})
        self.assertEqual(second, {"cached": False, "payload": {"sequence": 2}})
        self.assertEqual(len(calls), 2)
        self.assertEqual(len(self._rows()), before)
        self.assertEqual(
            cache.get("synthetic-engine", SYNTHETIC_QUERY, inv_id="synthetic-inv-a"),
            {"label": "scoped"},
        )

    def test_investigation_purge_is_scoped_and_can_retry_after_sqlite_failure(self):
        cache = self._cache()
        cache.set("synthetic-engine", SYNTHETIC_QUERY, {"label": "a"}, inv_id="synthetic-inv-a")
        cache.set("other-synthetic-engine", SYNTHETIC_QUERY_2, {"label": "a2"}, inv_id="synthetic-inv-a")
        cache.set("synthetic-engine", SYNTHETIC_QUERY, {"label": "b"}, inv_id="synthetic-inv-b")

        with keyless_cache._connect(self.db_path) as conn:
            conn.execute(
                """CREATE TRIGGER synthetic_purge_failure
                   BEFORE DELETE ON keyless_cache
                   WHEN OLD.inv_id = 'synthetic-inv-a'
                   BEGIN SELECT RAISE(ABORT, 'synthetic purge failure'); END"""
            )

        with self.assertRaises(sqlite3.IntegrityError):
            cache.purge_investigation("synthetic-inv-a")

        self.assertEqual(
            cache.get("synthetic-engine", SYNTHETIC_QUERY, inv_id="synthetic-inv-a"),
            {"label": "a"},
        )
        with keyless_cache._connect(self.db_path) as conn:
            conn.execute("DROP TRIGGER synthetic_purge_failure")

        self.assertEqual(cache.purge_investigation("synthetic-inv-a"), 2)
        self.assertEqual(cache.purge_investigation("synthetic-inv-a"), 0)
        self.assertEqual(cache.purge_investigation(""), 0)
        self.assertIsNone(cache.get("synthetic-engine", SYNTHETIC_QUERY, inv_id="synthetic-inv-a"))
        self.assertEqual(
            cache.get("synthetic-engine", SYNTHETIC_QUERY, inv_id="synthetic-inv-b"),
            {"label": "b"},
        )

    def test_expired_entries_are_removed_without_affecting_live_rows(self):
        cache = self._cache()
        cache.set("synthetic-engine", SYNTHETIC_QUERY, {"label": "expired"}, ttl=10, inv_id="synthetic-inv-a")
        cache.set("synthetic-engine", SYNTHETIC_QUERY, {"label": "live"}, ttl=100, inv_id="synthetic-inv-b")
        self.clock["now"] += 11

        self.assertEqual(cache.delete_expired(), 1)
        self.assertIsNone(cache.get("synthetic-engine", SYNTHETIC_QUERY, inv_id="synthetic-inv-a"))
        self.assertEqual(
            cache.get("synthetic-engine", SYNTHETIC_QUERY, inv_id="synthetic-inv-b"),
            {"label": "live"},
        )

    def test_legacy_v0_database_and_sidecars_are_invalidated_on_initialization(self):
        self.root.mkdir(mode=0o700)
        legacy_query = "legacy synthetic query aster.legacy@contact.invalid"
        conn = sqlite3.connect(str(self.db_path))
        conn.execute(
            """CREATE TABLE keyless_cache (
                source TEXT NOT NULL, query_norm TEXT NOT NULL, payload TEXT NOT NULL,
                created_at REAL NOT NULL, ttl REAL NOT NULL, hits INTEGER DEFAULT 0,
                PRIMARY KEY (source, query_norm)
            )"""
        )
        conn.execute(
            "INSERT INTO keyless_cache VALUES (?, ?, ?, ?, ?, ?)",
            ("synthetic-engine", legacy_query, '{"label":"legacy"}', 1, 100, 0),
        )
        conn.execute("PRAGMA user_version=0")
        conn.commit()
        conn.close()

        stale_sidecar = b"legacy sidecar sentinel; " + legacy_query.encode("utf-8")
        for suffix in ("-wal", "-shm", "-journal"):
            Path(f"{self.db_path}{suffix}").write_bytes(stale_sidecar)

        cache = self._cache()

        self.assertIsNone(cache.get("synthetic-engine", legacy_query, inv_id="synthetic-inv-a"))
        conn = sqlite3.connect(str(self.db_path))
        try:
            self.assertEqual(conn.execute("PRAGMA user_version").fetchone()[0], keyless_cache.CACHE_SCHEMA_VERSION)
            columns = {row[1] for row in conn.execute("PRAGMA table_info(keyless_cache)").fetchall()}
            self.assertNotIn("query_norm", columns)
            self.assertIn("query_key", columns)
        finally:
            conn.close()

        all_bytes = b"\n".join(path.read_bytes() for path in self._cache_files())
        self.assertNotIn(legacy_query.encode("utf-8"), all_bytes)
        self.assertNotIn(hashlib.sha256(legacy_query.strip().lower().encode("utf-8")).hexdigest().encode("ascii"), all_bytes)
        for suffix in ("-wal", "-shm", "-journal"):
            self.assertFalse(Path(f"{self.db_path}{suffix}").exists())

    def test_key_rotation_invalidates_cached_rows(self):
        cache = self._cache()
        cache.set("synthetic-engine", SYNTHETIC_QUERY, SYNTHETIC_PAYLOAD, inv_id="synthetic-inv-a")
        self.assertEqual(
            cache.get("synthetic-engine", SYNTHETIC_QUERY, inv_id="synthetic-inv-a"),
            SYNTHETIC_PAYLOAD,
        )

        key_path = self.root / "vault_secret.key"
        key_path.write_text("b" * 64 + "\n", encoding="ascii")
        os.chmod(key_path, 0o600)
        rotated = self._cache()

        self.assertIsNone(rotated.get("synthetic-engine", SYNTHETIC_QUERY, inv_id="synthetic-inv-a"))
        self.assertEqual(self._rows(), [])

    def test_cache_directory_database_and_wal_sidecars_are_private(self):
        cache = self._cache()
        cache.set("synthetic-engine", SYNTHETIC_QUERY, SYNTHETIC_PAYLOAD, inv_id="synthetic-inv-a")

        self.assertEqual(stat.S_IMODE(self.root.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(self.db_path.stat().st_mode), 0o600)
        key_path = self.root / "vault_secret.key"
        self.assertEqual(stat.S_IMODE(key_path.stat().st_mode), 0o600)

        with keyless_cache._connect(self.db_path) as conn:
            conn.execute(
                "INSERT INTO keyless_cache VALUES (?, ?, ?, ?, ?, ?, ?)",
                ("synthetic-inv-a", "synthetic-engine", "0" * 64, "{}", self.clock["now"], 10, 0),
            )
            for suffix in ("-wal", "-shm"):
                sidecar = Path(f"{self.db_path}{suffix}")
                self.assertTrue(sidecar.exists(), f"expected active SQLite sidecar {sidecar.name}")
                self.assertEqual(stat.S_IMODE(sidecar.stat().st_mode), 0o600)

    def test_database_parent_database_and_sidecar_symlinks_are_rejected(self):
        self._cache()

        outside = Path(self.temporary.name) / "outside"
        outside.mkdir()
        outside_db = outside / "outside.db"
        self._cache(outside_db)

        database_link = self.root / "database-link.db"
        database_link.symlink_to(outside_db)
        with self.assertRaises(ValueError):
            self._cache(database_link)

        linked_parent = Path(self.temporary.name) / "linked-parent"
        linked_parent.symlink_to(outside, target_is_directory=True)
        with self.assertRaises(ValueError):
            self._cache(linked_parent / "cache.db")

        sidecar_link = Path(f"{self.db_path}-wal")
        sidecar_link.symlink_to(outside_db)
        with self.assertRaises(ValueError):
            self._cache()


class EnsureColumnMigrationTests(unittest.TestCase):
    def setUp(self):
        self.conn = sqlite3.connect(":memory:")
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("CREATE TABLE synthetic_migration (id INTEGER PRIMARY KEY)")

    def tearDown(self):
        self.conn.close()

    def test_ensure_column_is_idempotent(self):
        vault_schema.ensure_column(self.conn, "synthetic_migration", "synthetic_label", "TEXT DEFAULT ''")
        vault_schema.ensure_column(self.conn, "synthetic_migration", "synthetic_label", "INTEGER")
        columns = {row["name"] for row in self.conn.execute("PRAGMA table_info(synthetic_migration)")}
        self.assertEqual(columns, {"id", "synthetic_label"})

    def test_malformed_add_column_error_is_not_silently_swallowed(self):
        with self.assertRaises(sqlite3.OperationalError):
            vault_schema.ensure_column(
                self.conn, "synthetic_migration", "synthetic_broken", "TEXT DEFAULT ("
            )
        columns = {row["name"] for row in self.conn.execute("PRAGMA table_info(synthetic_migration)")}
        self.assertNotIn("synthetic_broken", columns)


if __name__ == "__main__":
    unittest.main()
