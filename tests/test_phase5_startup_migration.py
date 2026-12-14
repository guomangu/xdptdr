"""Temporary-only Hub startup test for one-time keyless-cache migration."""

import hashlib
import importlib
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest
from unittest import mock


HUB_DIR = Path(__file__).resolve().parent.parent / "containers" / "hub"
if str(HUB_DIR) not in sys.path:
    sys.path.insert(0, str(HUB_DIR))


class HubStartupCacheMigrationTests(unittest.TestCase):
    def test_startup_discards_legacy_cache_before_opening_http_listener(self):
        import app
        import keyless_cache

        with tempfile.TemporaryDirectory(prefix="synthetic-hub-startup-") as temp_dir:
            data_dir = Path(temp_dir) / "hub-data"
            data_dir.mkdir(mode=0o700)
            db_path = data_dir / "keyless_cache.db"
            legacy_query = "synthetic legacy Aster Example lookup aster.legacy@contact.invalid"
            conn = sqlite3.connect(str(db_path))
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
            stale_sidecar = b"synthetic legacy sidecar; " + legacy_query.encode("utf-8")
            for suffix in ("-wal", "-shm", "-journal"):
                Path(f"{db_path}{suffix}").write_bytes(stale_sidecar)

            previous_cache_path = keyless_cache.CACHE_DB_PATH
            previous_cache = keyless_cache._CACHE
            previous_cache_path_key = keyless_cache._CACHE_PATH
            keyless_cache.CACHE_DB_PATH = db_path
            keyless_cache._CACHE = None
            keyless_cache._CACHE_PATH = None
            calls = []
            original_get_cache = keyless_cache.get_cache

            def tracked_get_cache(*args, **kwargs):
                calls.append("keyless_cache")
                return original_get_cache(*args, **kwargs)

            try:
                with mock.patch.object(
                    app.apikeys, "_secure_data_dir", side_effect=lambda: calls.append("secure_data_dir")
                ), mock.patch.object(
                    app.vault, "init_db", side_effect=lambda: calls.append("vault_db")
                ), mock.patch.object(
                    keyless_cache, "get_cache", side_effect=tracked_get_cache
                ):
                    app.initialize_runtime_storage()

                self.assertEqual(calls, ["secure_data_dir", "vault_db", "keyless_cache"])
                # Check immediately after startup, before probing the cache or
                # opening another SQLite connection can recreate fresh WAL files.
                for suffix in ("-wal", "-shm", "-journal"):
                    self.assertFalse(Path(f"{db_path}{suffix}").exists())
                persisted = b"\n".join(path.read_bytes() for path in data_dir.iterdir() if path.is_file())
                self.assertNotIn(legacy_query.encode("utf-8"), persisted)
                self.assertNotIn(
                    hashlib.sha256(legacy_query.lower().encode("utf-8")).hexdigest().encode("ascii"),
                    persisted,
                )

                self.assertIsNone(
                    keyless_cache._CACHE.get(
                        "synthetic-engine", legacy_query, inv_id="synthetic-startup-inv"
                    )
                )
                version_conn = sqlite3.connect(str(db_path))
                try:
                    version = version_conn.execute("PRAGMA user_version").fetchone()[0]
                finally:
                    version_conn.close()
                self.assertEqual(version, keyless_cache.CACHE_SCHEMA_VERSION)
                columns_conn = sqlite3.connect(str(db_path))
                try:
                    columns = {
                        row[1] for row in columns_conn.execute("PRAGMA table_info(keyless_cache)")
                    }
                finally:
                    columns_conn.close()
                self.assertNotIn("query_norm", columns)
                self.assertIn("query_key", columns)
            finally:
                keyless_cache.CACHE_DB_PATH = previous_cache_path
                keyless_cache._CACHE = previous_cache
                keyless_cache._CACHE_PATH = previous_cache_path_key

        app_source = Path(app.__file__).read_text(encoding="utf-8")
        run_server_block = app_source.split("def _run_hub_server(", 1)[1].split("\n\ndef ", 1)[0]
        proxy_start = run_server_block.index("proxy = _start_archivebox_filter_proxy()")
        storage_start = run_server_block.index("initialize_runtime_storage()")
        http_listener_start = run_server_block.index("http_server_factory((")
        self.assertLess(
            proxy_start,
            storage_start,
            "the egress filter must bind before Hub storage startup",
        )
        self.assertLess(
            storage_start,
            http_listener_start,
            "storage migration must complete before the Hub starts accepting /api/health",
        )
        main_block = app_source.split('if __name__ == "__main__":', 1)[1]
        self.assertIn("_run_hub_server()", main_block)


if __name__ == "__main__":
    unittest.main()
