#!/usr/bin/env python3
"""Synthetic storage/security regressions for Phase 4.

Every database, secret, and archive file is created under TemporaryDirectory.
No live services, external requests, or runtime data are used here.
"""

import hashlib
import gzip
import base64
import importlib
import io
import json
import os
import re
import sqlite3
import stat
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.parse
import urllib.error
import urllib.request
from email.message import Message
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

HUB_DIR = Path(__file__).resolve().parent.parent / "containers" / "hub"
CONTAINERS_DIR = Path(__file__).resolve().parent.parent / "containers"
RENDERER_DIR = CONTAINERS_DIR / "renderer"
FORENSICS_DIR = CONTAINERS_DIR / "forensics"
SOCMINT_DIR = CONTAINERS_DIR / "socmint"
REPO_ROOT = Path(__file__).resolve().parent.parent
for _module_path in (HUB_DIR, CONTAINERS_DIR, RENDERER_DIR, FORENSICS_DIR, SOCMINT_DIR):
    if str(_module_path) not in sys.path:
        sys.path.insert(0, str(_module_path))

SYNTHETIC_QUERY = "Aster Example contact directory"
SYNTHETIC_INV_A = "aaaaaaaaaaaa"
SYNTHETIC_INV_B = "bbbbbbbbbbbb"
SYNTHETIC_URL = "https://directory.example.invalid/aster-example"
SYNTHETIC_HTML = b"<html><title>Aster Example</title><body>synthetic archive</body></html>"


class Phase4VaultStorageTests(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.previous_data_dir = os.environ.get("HUB_DATA_DIR")
        self.data_dir = Path(self.tmpdir.name) / "isolated-hub-data"
        os.environ["HUB_DATA_DIR"] = str(self.data_dir)
        import vault
        import vault_timeline

        self.vault = importlib.reload(vault)
        self.timeline = vault_timeline
        self.vault.init_db()

    def tearDown(self):
        if self.previous_data_dir is None:
            os.environ.pop("HUB_DATA_DIR", None)
        else:
            os.environ["HUB_DATA_DIR"] = self.previous_data_dir
        self.tmpdir.cleanup()

    def _connect(self):
        return self.vault._connect()

    def _insert_finding(self, inv_id, finding_id):
        conn = self._connect()
        try:
            conn.execute(
                """INSERT INTO findings
                   (id, inv_id, target, source, title, url, created_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?)""",
                (
                    finding_id,
                    inv_id,
                    "Aster Example",
                    "synthetic-test",
                    "Synthetic directory record",
                    SYNTHETIC_URL,
                    "2026-01-02T03:04:05Z",
                ),
            )
            conn.commit()
        finally:
            conn.close()

    def _insert_archive(self, arch_id, inv_id, relative_path, archivebox_sent=0, text_path=""):
        conn = self._connect()
        try:
            conn.execute(
                """INSERT INTO archives
                   (id, inv_id, target, url, title, sha256, vpn_ip, captured_at,
                    html_path, text_path, text_excerpt, size_bytes, archivebox_sent,
                    hmac_seal, screenshot_path)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    arch_id,
                    inv_id,
                    "Aster Example",
                    SYNTHETIC_URL,
                    "Synthetic archive",
                    hashlib.sha256(SYNTHETIC_HTML).hexdigest(),
                    "synthetic-vpn",
                    "2026-01-02T03:04:05Z",
                    relative_path,
                    text_path,
                    "synthetic content",
                    len(SYNTHETIC_HTML),
                    int(archivebox_sent),
                    "",
                    "",
                ),
            )
            conn.commit()
        finally:
            conn.close()

    def _archive_file(self, relative_path, content=SYNTHETIC_HTML):
        path = self.vault.ARCHIVES_DIR / relative_path
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)
        return path

    def test_external_cache_migration_discards_unattributed_legacy_rows(self):
        """Old cache entries cannot be assigned safely to an investigation."""
        conn = self._connect()
        try:
            conn.execute("DROP TABLE external_call_cache")
            conn.execute(
                """CREATE TABLE external_call_cache (
                    call_key TEXT PRIMARY KEY,
                    engine TEXT NOT NULL,
                    query_norm TEXT NOT NULL,
                    response_json TEXT NOT NULL,
                    result_count INTEGER DEFAULT 0,
                    created_at TEXT NOT NULL,
                    hit_count INTEGER DEFAULT 0,
                    last_hit_at TEXT NOT NULL
                )"""
            )
            conn.execute(
                """INSERT INTO external_call_cache
                   (call_key, engine, query_norm, response_json, result_count,
                    created_at, hit_count, last_hit_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    "legacy-key-without-investigation",
                    "synthetic-engine",
                    SYNTHETIC_QUERY.lower(),
                    json.dumps({"ok": True, "count": 1}),
                    1,
                    "2026-01-02T03:04:05Z",
                    0,
                    "2026-01-02T03:04:05Z",
                ),
            )
            conn.commit()
        finally:
            conn.close()

        self.vault.init_db()
        conn = self._connect()
        try:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM external_call_cache").fetchone()[0], 0)
            columns = {row[1] for row in conn.execute("PRAGMA table_info(external_call_cache)")}
            self.assertTrue({"inv_id", "call_key", "query_norm"}.issubset(columns))
        finally:
            conn.close()

    def test_external_cache_is_scoped_and_persists_only_keyed_fingerprints(self):
        self.assertIsNone(self.vault.get_cached_call("synthetic-engine", SYNTHETIC_QUERY))
        self.vault.put_cached_call(
            "synthetic-engine", {"ok": True, "marker": "from-a"}, 1,
            SYNTHETIC_QUERY, inv_id=SYNTHETIC_INV_A,
        )
        self.vault.put_cached_call(
            "synthetic-engine", {"ok": True, "marker": "from-b"}, 1,
            SYNTHETIC_QUERY, inv_id=SYNTHETIC_INV_B,
        )

        hit_a = self.vault.get_cached_call(
            "synthetic-engine", SYNTHETIC_QUERY, inv_id=SYNTHETIC_INV_A,
        )
        hit_b = self.vault.get_cached_call(
            "synthetic-engine", SYNTHETIC_QUERY, inv_id=SYNTHETIC_INV_B,
        )
        self.assertEqual(hit_a["marker"], "from-a")
        self.assertEqual(hit_b["marker"], "from-b")
        self.assertIsNone(self.vault.get_cached_call("synthetic-engine", SYNTHETIC_QUERY))

        conn = self._connect()
        try:
            rows = [dict(row) for row in conn.execute(
                "SELECT * FROM external_call_cache ORDER BY inv_id"
            )]
        finally:
            conn.close()
        self.assertEqual([row["inv_id"] for row in rows], [SYNTHETIC_INV_A, SYNTHETIC_INV_B])
        simple_sha = hashlib.sha256(SYNTHETIC_QUERY.lower().encode("utf-8")).hexdigest()
        for row in rows:
            self.assertRegex(row["call_key"], r"^[0-9a-f]{40}$")
            self.assertRegex(row["query_norm"], r"^[0-9a-f]{64}$")
            self.assertNotIn(SYNTHETIC_QUERY.lower(), row["query_norm"].lower())
            self.assertNotEqual(row["query_norm"], simple_sha)
            self.assertNotEqual(row["call_key"], simple_sha)

        # Missing investigation context fails closed: no row is written or read.
        self.vault.put_cached_call("synthetic-engine", {"marker": "unscoped"}, 1, SYNTHETIC_QUERY)
        self.assertIsNone(self.vault.get_cached_call("synthetic-engine", SYNTHETIC_QUERY))
        global_query = SYNTHETIC_QUERY + " explicit global"
        self.vault.put_cached_call(
            "synthetic-engine", {"marker": "global"}, 1, global_query, inv_id="",
        )
        self.assertEqual(
            self.vault.get_cached_call("synthetic-engine", global_query, inv_id="")["marker"],
            "global",
        )
        self.assertIsNone(self.vault.get_cached_call("synthetic-engine", global_query, inv_id=SYNTHETIC_INV_A))
        conn = self._connect()
        try:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM external_call_cache").fetchone()[0], 3)
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM external_call_cache WHERE inv_id = ''").fetchone()[0], 1)
        finally:
            conn.close()

    def test_cache_key_rotation_invalidates_existing_hits(self):
        self.vault.put_cached_call(
            "synthetic-engine", {"marker": "before-rotation"}, 1,
            SYNTHETIC_QUERY, inv_id=SYNTHETIC_INV_A,
        )
        self.assertIsNotNone(self.vault.get_cached_call(
            "synthetic-engine", SYNTHETIC_QUERY, inv_id=SYNTHETIC_INV_A,
        ))

        secret_path = self.data_dir / "vault_secret.key"
        secret_path.write_text(hashlib.sha256(b"synthetic rotated local key").hexdigest() + "\n", encoding="utf-8")
        os.chmod(secret_path, 0o600)
        self.assertIsNone(self.vault.get_cached_call(
            "synthetic-engine", SYNTHETIC_QUERY, inv_id=SYNTHETIC_INV_A,
        ))

    def test_term_index_uses_explicit_investigation_scopes(self):
        self.vault.learn_term(
            "shared synthetic term", kind="test", label="A only", inv_id=SYNTHETIC_INV_A,
        )
        self.vault.learn_term(
            "shared synthetic term", kind="test", label="B only", inv_id=SYNTHETIC_INV_B,
        )
        self.vault.learn_term("global synthetic term", kind="test", inv_id="")

        a = self.vault.get_term("shared synthetic term", inv_id=SYNTHETIC_INV_A)
        b = self.vault.get_term("shared synthetic term", inv_id=SYNTHETIC_INV_B)
        self.assertEqual(a["label"], "A only")
        self.assertEqual(b["label"], "B only")
        self.assertIsNone(self.vault.get_term("shared synthetic term", inv_id=""))
        self.assertIsNone(self.vault.get_term("global synthetic term", inv_id=SYNTHETIC_INV_A))

        results_a = self.vault.search_terms("shared synthetic", inv_id=SYNTHETIC_INV_A)
        results_b = self.vault.search_terms("shared synthetic", inv_id=SYNTHETIC_INV_B)
        results_global = self.vault.search_terms("shared synthetic", inv_id="")
        self.assertIn("shared synthetic term", {row["term"] for row in results_a})
        self.assertIn("shared synthetic term", {row["term"] for row in results_b})
        self.assertNotIn("shared synthetic term", {row["term"] for row in results_global})

        conn = self._connect()
        try:
            pk = [row["name"] for row in conn.execute("PRAGMA table_info(term_index)") if row["pk"]]
            self.assertEqual(set(pk), {"inv_id", "term_norm"})
        finally:
            conn.close()

    def test_purge_removes_only_the_selected_investigation_records_and_files(self):
        self._insert_finding(SYNTHETIC_INV_A, "finding_a")
        self._insert_finding(SYNTHETIC_INV_B, "finding_b")
        self.vault.learn_term("Aster Example", kind="name", inv_id=SYNTHETIC_INV_A)
        self.vault.learn_term("Aster Example", kind="name", inv_id=SYNTHETIC_INV_B)
        self.vault.put_cached_call(
            "synthetic-engine", {"marker": "a"}, 1, SYNTHETIC_QUERY, inv_id=SYNTHETIC_INV_A,
        )
        self.vault.put_cached_call(
            "synthetic-engine", {"marker": "b"}, 1, SYNTHETIC_QUERY, inv_id=SYNTHETIC_INV_B,
        )

        file_a = self._archive_file("aster_example/a.html")
        file_b = self._archive_file("aster_example/b.html")
        dossier_file = self.data_dir / "dossiers" / SYNTHETIC_INV_A / "synthetic-note.json"
        dossier_file.parent.mkdir(parents=True, exist_ok=True)
        dossier_file.write_text('{"note":"synthetic"}', encoding="utf-8")
        self._insert_archive("arch_a", SYNTHETIC_INV_A, "aster_example/a.html")
        self._insert_archive("arch_b", SYNTHETIC_INV_B, "aster_example/b.html")

        now = "2026-01-02T03:04:05Z"
        conn = self._connect()
        try:
            conn.execute(
                "INSERT INTO relations (inv_id, src_finding_id, relation_type, dst_finding_id, created_at) VALUES (?, ?, ?, ?, ?)",
                (SYNTHETIC_INV_A, "finding_a", "CORROBORATES", "finding_a", now),
            )
            conn.execute(
                "INSERT INTO autopivot_history (inv_id, entity_norm, entity_raw, entity_type, created_at) VALUES (?, ?, ?, ?, ?)",
                (SYNTHETIC_INV_A, "aster example", "Aster Example", "type:name", now),
            )
            conn.execute(
                """INSERT INTO extracted_entities
                   (inv_id, finding_id, entity_type, value_raw, value_norm, created_at)
                   VALUES (?, ?, ?, ?, ?, ?)""",
                (SYNTHETIC_INV_A, "finding_a", "type:email", "contact@contact.invalid", "contact@contact.invalid", now),
            )
            conn.execute(
                """INSERT INTO identity_contact_reviews
                   (inv_id, finding_id, entity_type, value_raw, value_norm, source_url, created_at, updated_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                (SYNTHETIC_INV_A, "finding_a", "type:email", "contact@contact.invalid", "contact@contact.invalid", SYNTHETIC_URL, now, now),
            )
            conn.execute(
                """INSERT INTO identity_contact_reviews
                   (inv_id, finding_id, entity_type, value_raw, value_norm, source_url, created_at, updated_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                (SYNTHETIC_INV_A, "finding_a", "type:phone", "202-555-0147", "+12025550147", SYNTHETIC_URL, now, now),
            )
            conn.execute(
                """INSERT INTO pivot_queue
                   (inv_id, entity_type, entity_raw, entity_norm, created_at, updated_at)
                   VALUES (?, ?, ?, ?, ?, ?)""",
                (SYNTHETIC_INV_A, "type:name", "Aster Example", "aster example", now, now),
            )
            conn.execute(
                "INSERT INTO executed_queries (inv_id, engine, query_norm, query_raw, executed_at) VALUES (?, ?, ?, ?, ?)",
                (SYNTHETIC_INV_A, "synthetic-engine", "aster example", SYNTHETIC_QUERY, now),
            )
            conn.execute(
                "INSERT INTO rejected_items (inv_id, item_type, value_norm, value_raw, created_at) VALUES (?, ?, ?, ?, ?)",
                (SYNTHETIC_INV_A, "term", "aster example", "Aster Example", now),
            )
            conn.execute(
                "INSERT INTO vault_fts (ref_type, ref_id, target, category, title, content) VALUES (?, ?, ?, ?, ?, ?)",
                ("finding", "finding_a", "Aster Example", "synthetic", "Synthetic record", "synthetic content"),
            )
            conn.execute(
                "INSERT INTO vault_fts (ref_type, ref_id, target, category, title, content) VALUES (?, ?, ?, ?, ?, ?)",
                ("archive", "arch_a", "Aster Example", "archive", "Synthetic archive", "synthetic archive content"),
            )
            conn.commit()
        finally:
            conn.close()

        result = self.vault.purge_investigation_data(SYNTHETIC_INV_A)
        self.assertTrue(result["ok"], result)
        self.assertTrue(result["complete"], result)
        self.assertFalse(file_a.exists())
        self.assertTrue(file_b.exists())
        self.assertFalse(dossier_file.exists())
        self.assertIsNone(self.vault.get_cached_call(
            "synthetic-engine", SYNTHETIC_QUERY, inv_id=SYNTHETIC_INV_A,
        ))
        self.assertIsNotNone(self.vault.get_cached_call(
            "synthetic-engine", SYNTHETIC_QUERY, inv_id=SYNTHETIC_INV_B,
        ))
        self.assertIsNone(self.vault.get_term("Aster Example", inv_id=SYNTHETIC_INV_A))
        self.assertIsNotNone(self.vault.get_term("Aster Example", inv_id=SYNTHETIC_INV_B))

        conn = self._connect()
        try:
            for table in (
                "findings", "archives", "relations", "autopivot_history", "external_call_cache",
                "term_index", "extracted_entities", "identity_contact_reviews", "pivot_queue",
                "executed_queries", "rejected_items",
            ):
                self.assertEqual(
                    conn.execute(f"SELECT COUNT(*) FROM {table} WHERE inv_id = ?", (SYNTHETIC_INV_A,)).fetchone()[0],
                    0,
                    table,
                )
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM vault_fts WHERE ref_id = 'finding_a'").fetchone()[0], 0)
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM vault_fts WHERE ref_id = 'arch_a'").fetchone()[0], 0)
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM findings WHERE inv_id = ?", (SYNTHETIC_INV_A,)).fetchone()[0], 0)
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM findings WHERE inv_id = ?", (SYNTHETIC_INV_B,)).fetchone()[0], 1)
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM archives WHERE inv_id = ?", (SYNTHETIC_INV_A,)).fetchone()[0], 0)
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM archives WHERE inv_id = ?", (SYNTHETIC_INV_B,)).fetchone()[0], 1)
        finally:
            conn.close()

    def test_purge_reports_retained_archivebox_archive_without_remote_access_or_url(self):
        local_file = self._archive_file("aster_example/locally-owned.html")
        self._insert_archive(
            "arch_archivebox", SYNTHETIC_INV_A, "aster_example/locally-owned.html", archivebox_sent=1,
        )
        with mock.patch.object(self.vault, "_send_to_archivebox", side_effect=AssertionError("purge must not call ArchiveBox"), create=True):
            result = self.vault.purge_investigation_data(SYNTHETIC_INV_A)

        self.assertTrue(result["ok"], result)
        self.assertFalse(result["complete"], result)
        self.assertEqual(result["retained_external_archives"], 1)
        self.assertIn("archivebox_external_retained", result["partial_reasons"])
        self.assertFalse(local_file.exists())
        self.assertNotIn(SYNTHETIC_URL, json.dumps(result, sort_keys=True))

    def test_purge_rejects_traversal_and_preserves_outside_file(self):
        outside = Path(self.tmpdir.name) / "outside-marker.txt"
        outside.write_text("synthetic outside sentinel", encoding="utf-8")
        self._insert_archive("arch_traversal", SYNTHETIC_INV_A, "../../outside-marker.txt")

        result = self.vault.purge_investigation_data(SYNTHETIC_INV_A)
        self.assertFalse(result["ok"], result)
        self.assertTrue(result["errors"], result)
        self.assertEqual(outside.read_text(encoding="utf-8"), "synthetic outside sentinel")
        conn = self._connect()
        try:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM archives WHERE inv_id = ?", (SYNTHETIC_INV_A,)).fetchone()[0], 1)
        finally:
            conn.close()

    def test_post_commit_dossier_cleanup_failure_can_be_retried_without_database_rows(self):
        import vault_storage

        self._insert_finding(SYNTHETIC_INV_A, "finding_retry")
        dossier = self.data_dir / "dossiers" / SYNTHETIC_INV_A
        export_dir = dossier / "exports"
        export_dir.mkdir(parents=True, exist_ok=True)
        export_file = export_dir / "synthetic-export.json"
        export_file.write_text('{"target":"Aster Example","source":"synthetic"}', encoding="utf-8")
        custody = dossier / "custody_chain.jsonl"
        custody.write_text(json.dumps({"inv_id": SYNTHETIC_INV_A, "snapshot_path": "synthetic"}) + "\n", encoding="utf-8")

        with mock.patch.object(
            vault_storage,
            "_remove_dossier_tree",
            side_effect=OSError("synthetic filesystem error"),
        ):
            failed = self.vault.purge_investigation_data(SYNTHETIC_INV_A)

        self.assertFalse(failed["ok"], failed)
        self.assertFalse(failed["complete"], failed)
        self.assertTrue(failed["retryable"], failed)
        self.assertIn("local_dossier_cleanup_failed", failed["partial_reasons"])
        self.assertIn("local_dossier_cleanup_failed", failed["errors"])
        self.assertTrue(export_file.exists())
        self.assertTrue(custody.exists())
        conn = self._connect()
        try:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM findings WHERE inv_id = ?", (SYNTHETIC_INV_A,)).fetchone()[0], 0)
        finally:
            conn.close()

        retried = self.vault.purge_investigation_data(SYNTHETIC_INV_A)
        self.assertTrue(retried["ok"], retried)
        self.assertTrue(retried["complete"], retried)
        self.assertFalse(dossier.exists())

    def test_purge_does_not_follow_archive_root_or_child_symlinks(self):
        outside_dir = Path(self.tmpdir.name) / "outside-archive-target"
        outside_dir.mkdir()
        outside_file = outside_dir / "preserve.txt"
        outside_file.write_text("synthetic root sentinel", encoding="utf-8")

        archive_root = self.vault.ARCHIVES_DIR
        self._insert_archive("arch_root_link", SYNTHETIC_INV_A, "preserve.txt")
        archive_root.rmdir()
        archive_root.symlink_to(outside_dir, target_is_directory=True)
        result = self.vault.purge_investigation_data(SYNTHETIC_INV_A)
        self.assertFalse(result["ok"], result)
        self.assertTrue(outside_file.exists())

        # Restore a real, temporary archive root to test a symlink below it.
        if archive_root.is_symlink():
            archive_root.unlink()
        if not archive_root.exists():
            archive_root.mkdir(mode=0o700)
        child_target = Path(self.tmpdir.name) / "outside-child-sentinel.txt"
        child_target.write_text("synthetic child sentinel", encoding="utf-8")
        link = archive_root / "aster_example" / "linked.html"
        link.parent.mkdir(parents=True)
        link.symlink_to(child_target)
        self._insert_archive("arch_child_link", SYNTHETIC_INV_A, "aster_example/linked.html")

        self.vault.purge_investigation_data(SYNTHETIC_INV_A)
        self.assertTrue(child_target.exists())
        self.assertEqual(child_target.read_text(encoding="utf-8"), "synthetic child sentinel")

    def test_temporary_vault_files_have_restricted_modes(self):
        self.vault.init_db()
        self.assertEqual(stat.S_IMODE(self.data_dir.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(self.vault.ARCHIVES_DIR.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(self.vault.DB_PATH.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE((self.data_dir / "vault_secret.key").stat().st_mode), 0o600)


class _FakeResponse:
    headers = {"Content-Type": "text/html; charset=utf-8"}

    def __init__(self, content):
        self.content = content

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False

    def read(self, limit=-1):
        return self.content if limit < 0 else self.content[:limit]


class _FakeOpener:
    def __init__(self, content):
        self.content = content
        self.calls = []

    def open(self, request, timeout=0):
        self.calls.append((request, timeout))
        return _FakeResponse(self.content)


class Phase4ArchiveSealTests(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.previous_data_dir = os.environ.get("HUB_DATA_DIR")
        self.data_dir = Path(self.tmpdir.name) / "isolated-hub-data"
        os.environ["HUB_DATA_DIR"] = str(self.data_dir)
        import vault
        import vault_timeline

        self.vault = importlib.reload(vault)
        self.timeline = vault_timeline
        self.vault.init_db()

    def tearDown(self):
        if self.previous_data_dir is None:
            os.environ.pop("HUB_DATA_DIR", None)
        else:
            os.environ["HUB_DATA_DIR"] = self.previous_data_dir
        self.tmpdir.cleanup()

    def _create_synthetic_archive(self, include_screenshot=False):
        opener = _FakeOpener(SYNTHETIC_HTML)
        render_result = (
            {"screenshot_png_b64": base64.b64encode(b"synthetic screenshot bytes").decode("ascii")}
            if include_screenshot
            else None
        )
        patches = [
            mock.patch.object(self.vault, "_DIRECT_OPENER", opener),
            mock.patch.object(self.vault.url_security, "resolve_public_host", return_value=("93.184.216.34",)),
            mock.patch.object(self.timeline, "_render_via_headless", return_value=render_result),
            mock.patch.object(self.timeline, "_send_to_archivebox", return_value=False),
            mock.patch.object(self.timeline, "_run_webcheck_async", return_value=None),
        ]
        for patcher in patches:
            patcher.start()
            self.addCleanup(patcher.stop)
        result = self.vault.archive_url(
            SYNTHETIC_URL,
            title="Aster Example synthetic archive",
            inv_id=SYNTHETIC_INV_A,
            target="Aster Example",
            vpn_ip="synthetic-vpn",
            send_archivebox=False,
            run_webcheck_audit=False,
        )
        self.assertTrue(result["ok"], result)
        self.assertGreaterEqual(len(opener.calls), 1)
        return {**result, "archive_id": result["archive"]["id"]}

    def _write_snapshot_source(self, relative_path="capture.html.gz", content=SYNTHETIC_HTML):
        source_root = self.data_dir / "snapshots"
        source_root.mkdir(parents=True, exist_ok=True, mode=0o700)
        source = source_root / relative_path
        source.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        source.write_bytes(gzip.compress(content, mtime=0))
        os.chmod(source, 0o600)
        return source

    def test_renderer_snapshot_is_validated_copied_sealed_and_source_cleaned(self):
        source = self._write_snapshot_source()
        result = self.vault.store_snapshot_archive(
            SYNTHETIC_INV_A,
            "Aster Example",
            SYNTHETIC_URL,
            hashlib.sha256(SYNTHETIC_HTML).hexdigest(),
            str(source),
            title="Aster Example renderer snapshot",
            vpn_ip="synthetic-vpn",
            size_bytes=source.stat().st_size,
        )
        self.assertTrue(result["ok"], result)
        self.assertFalse(result["source_snapshot_retained"], result)
        self.assertEqual(result["source_snapshot_path"], "snapshots/capture.html.gz")
        self.assertTrue(result["archive_path"])
        archived_path = self.vault.ARCHIVES_DIR / result["archive_path"]
        self.assertTrue(archived_path.is_file())
        self.assertEqual(gzip.decompress(archived_path.read_bytes()), SYNTHETIC_HTML)
        self.assertEqual(stat.S_IMODE(archived_path.stat().st_mode), 0o600)
        self.assertFalse(source.exists())

        conn = self.vault._connect()
        try:
            row = conn.execute("SELECT * FROM archives WHERE id = ?", (result["archive_id"],)).fetchone()
            self.assertEqual(row["source_snapshot_path"], "snapshots/capture.html.gz")
            self.assertEqual(row["seal_version"], 2)
        finally:
            conn.close()

    def test_renderer_snapshot_rejects_traversal_symlink_and_bad_gzip_without_deleting_source(self):
        outside = self._write_snapshot_source("../outside-capture.html.gz")
        # A path resolving outside DATA_DIR/snapshots must be rejected and left untouched.
        outside_result = self.vault.store_snapshot_archive(
            SYNTHETIC_INV_A, "Aster Example", SYNTHETIC_URL,
            hashlib.sha256(SYNTHETIC_HTML).hexdigest(), str(outside),
        )
        self.assertFalse(outside_result["ok"], outside_result)
        self.assertTrue(outside.exists())

        outside.unlink()
        real_source = self._write_snapshot_source("linked-source.html.gz")
        link = self.data_dir / "snapshots" / "linked.html.gz"
        link.symlink_to(real_source)
        symlink_result = self.vault.store_snapshot_archive(
            SYNTHETIC_INV_A, "Aster Example", SYNTHETIC_URL,
            hashlib.sha256(SYNTHETIC_HTML).hexdigest(), str(link),
        )
        self.assertFalse(symlink_result["ok"], symlink_result)
        self.assertTrue(real_source.exists())

        bad_gzip = self.data_dir / "snapshots" / "bad.html.gz"
        bad_gzip.write_bytes(b"not a gzip stream")
        bad_result = self.vault.store_snapshot_archive(
            SYNTHETIC_INV_A, "Aster Example", SYNTHETIC_URL,
            hashlib.sha256(SYNTHETIC_HTML).hexdigest(), str(bad_gzip),
        )
        self.assertFalse(bad_result["ok"], bad_result)
        self.assertTrue(bad_gzip.exists())
        self.assertIsNone(self.vault.get_archive_content("missing-synthetic-archive"))

    def test_renderer_snapshot_rejects_a_symlinked_snapshots_root(self):
        root = self.data_dir / "snapshots"
        root.mkdir(parents=True, exist_ok=True)
        root.rmdir()
        outside_root = Path(self.tmpdir.name) / "outside-snapshots-root"
        outside_root.mkdir()
        source = outside_root / "capture.html.gz"
        source.write_bytes(gzip.compress(SYNTHETIC_HTML, mtime=0))
        root.symlink_to(outside_root, target_is_directory=True)

        result = self.vault.store_snapshot_archive(
            SYNTHETIC_INV_A,
            "Aster Example",
            SYNTHETIC_URL,
            hashlib.sha256(SYNTHETIC_HTML).hexdigest(),
            str(root / "capture.html.gz"),
        )
        self.assertFalse(result["ok"], result)
        self.assertTrue(source.exists())
        self.assertTrue(root.is_symlink())

    def test_renderer_snapshot_refuses_symlinked_content_addressed_destination(self):
        import renderer

        source_root = self.data_dir / "snapshots"
        source_root.mkdir(parents=True, mode=0o700)
        destination = source_root / "synthetic-content-addressed.html.gz"
        sentinel = Path(self.tmpdir.name) / "outside-renderer-sentinel"
        sentinel.write_bytes(b"outside sentinel must remain unchanged")
        destination.symlink_to(sentinel)

        class FakeProxy:
            port = 12345

            def __enter__(self):
                return self

            def __exit__(self, *_args):
                return False

        validated = SimpleNamespace(url=SYNTHETIC_URL)
        with mock.patch.object(renderer.url_security, "validate_url", return_value=validated), \
             mock.patch.object(renderer.url_security, "FilteringProxy", return_value=FakeProxy()), \
             mock.patch.object(renderer.singlefile, "detect_onion", return_value=False), \
             mock.patch.object(renderer.singlefile, "build_singlefile_html", return_value=SYNTHETIC_HTML.decode("utf-8")), \
             mock.patch.object(renderer.singlefile, "snapshot_filename", return_value=destination.name), \
             mock.patch.object(renderer.subprocess, "run", return_value=SimpleNamespace(stdout=b"<html>synthetic</html>")):
            result = renderer.snapshot_page(SYNTHETIC_URL, data_dir=self.data_dir)

        self.assertFalse(result["ok"], result)
        self.assertTrue(destination.is_symlink())
        self.assertEqual(sentinel.read_bytes(), b"outside sentinel must remain unchanged")

    def test_renderer_snapshot_database_failure_keeps_source_and_removes_private_copy(self):
        source = self._write_snapshot_source()
        real_connect = self.vault._connect
        with mock.patch.object(self.vault, "_connect", side_effect=sqlite3.OperationalError("synthetic commit failure")):
            result = self.vault.store_snapshot_archive(
                SYNTHETIC_INV_A, "Aster Example", SYNTHETIC_URL,
                hashlib.sha256(SYNTHETIC_HTML).hexdigest(), str(source),
                title="Synthetic failure snapshot",
            )
        self.assertFalse(result["ok"], result)
        self.assertTrue(source.exists())
        conn = real_connect()
        try:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM archives").fetchone()[0], 0)
        finally:
            conn.close()
        private_files = [path for path in self.vault.ARCHIVES_DIR.rglob("*") if path.is_file()]
        self.assertEqual(private_files, [])

    def test_purge_keeps_a_renderer_source_shared_by_another_investigation(self):
        source = self._write_snapshot_source("shared.html.gz")
        relative_source = "snapshots/shared.html.gz"
        archive_root = self.vault.ARCHIVES_DIR
        local_a = archive_root / "aster_example" / "archive-a.html.gz"
        local_b = archive_root / "aster_example" / "archive-b.html.gz"
        local_a.parent.mkdir(parents=True, exist_ok=True)
        local_a.write_bytes(source.read_bytes())
        local_b.write_bytes(source.read_bytes())
        file_sha = hashlib.sha256(source.read_bytes()).hexdigest()
        conn = self.vault._connect()
        try:
            columns = {row["name"] for row in conn.execute("PRAGMA table_info(archives)")}
            self.assertIn("source_snapshot_path", columns)
            for arch_id, inv_id, rel in (
                ("shared_a", SYNTHETIC_INV_A, "aster_example/archive-a.html.gz"),
                ("shared_b", SYNTHETIC_INV_B, "aster_example/archive-b.html.gz"),
            ):
                conn.execute(
                    """INSERT INTO archives
                       (id, inv_id, target, url, title, sha256, vpn_ip, captured_at,
                        html_path, text_path, text_excerpt, size_bytes, archivebox_sent,
                        hmac_seal, screenshot_path, source_snapshot_path)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?)""",
                    (arch_id, inv_id, "Aster Example", SYNTHETIC_URL, "Synthetic shared snapshot",
                     file_sha, "synthetic-vpn", "2026-01-02T03:04:05Z", rel, "", "synthetic",
                     len(source.read_bytes()), "", "", relative_source),
                )
            conn.commit()
        finally:
            conn.close()

        result = self.vault.purge_investigation_data(SYNTHETIC_INV_A)
        self.assertTrue(result["ok"], result)
        self.assertFalse(result["complete"], result)
        self.assertGreaterEqual(result["retained_shared_snapshots"], 1)
        self.assertIn("renderer_snapshot_shared_retained", result["partial_reasons"])
        self.assertTrue(source.exists())
        self.assertFalse(local_a.exists())
        self.assertTrue(local_b.exists())
        conn = self.vault._connect()
        try:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM archives WHERE id = 'shared_b'").fetchone()[0], 1)
        finally:
            conn.close()

    def test_v2_archive_seal_covers_content_and_identity_metadata(self):
        archived = self._create_synthetic_archive()
        arch_id = archived["archive_id"]
        conn = self.vault._connect()
        try:
            row = conn.execute("SELECT * FROM archives WHERE id = ?", (arch_id,)).fetchone()
            self.assertEqual(row["seal_version"], 2)
            txt_path = self.vault.ARCHIVES_DIR / row["text_path"]
            html_path = self.vault.ARCHIVES_DIR / row["html_path"]
            self.assertIn("SEAL-VERSION   : 2", txt_path.read_text(encoding="utf-8"))
            original = dict(row)
        finally:
            conn.close()

        self.assertEqual(stat.S_IMODE(html_path.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(txt_path.stat().st_mode), 0o600)

        valid = self.vault.verify_archive(arch_id)
        self.assertTrue(valid["valid"], valid)

        # Each independent metadata edit must invalidate the archive seal.
        for column, replacement in (
            ("url", "https://other.example.invalid/changed"),
            ("title", "Changed synthetic title"),
            ("inv_id", SYNTHETIC_INV_B),
            ("target", "Different Synthetic Target"),
            ("vpn_ip", "synthetic-other-vpn"),
            ("captured_at", "2026-12-01T00:00:00Z"),
        ):
            with self.subTest(column=column):
                conn = self.vault._connect()
                try:
                    conn.execute(f"UPDATE archives SET {column} = ? WHERE id = ?", (replacement, arch_id))
                    conn.commit()
                finally:
                    conn.close()
                self.assertFalse(self.vault.verify_archive(arch_id)["valid"], column)
                conn = self.vault._connect()
                try:
                    conn.execute(f"UPDATE archives SET {column} = ? WHERE id = ?", (original[column], arch_id))
                    conn.commit()
                finally:
                    conn.close()

        html_path.write_bytes(SYNTHETIC_HTML + b" synthetic tampering")
        self.assertFalse(self.vault.verify_archive(arch_id)["valid"])

        conn = self.vault._connect()
        try:
            conn.execute("UPDATE archives SET id = ? WHERE id = ?", ("changed-archive-id", arch_id))
            conn.commit()
        finally:
            conn.close()
        self.assertFalse(self.vault.verify_archive(arch_id)["valid"])

    def test_v2_archive_seal_covers_sidecar_and_optional_screenshot_bytes(self):
        archived = self._create_synthetic_archive(include_screenshot=True)
        arch_id = archived["archive_id"]
        conn = self.vault._connect()
        try:
            row = conn.execute("SELECT text_path, screenshot_path FROM archives WHERE id = ?", (arch_id,)).fetchone()
            self.assertTrue(row["screenshot_path"])
            sidecar = self.vault.ARCHIVES_DIR / row["text_path"]
            screenshot = self.vault.ARCHIVES_DIR / row["screenshot_path"]
        finally:
            conn.close()

        self.assertEqual(stat.S_IMODE(screenshot.stat().st_mode), 0o600)

        self.assertTrue(self.vault.verify_archive(arch_id)["valid"])
        original_sidecar = sidecar.read_bytes()
        sidecar.write_bytes(original_sidecar + b"synthetic sidecar edit")
        self.assertFalse(self.vault.verify_archive(arch_id)["valid"])

        # Restore the signed sidecar, then alter the optional screenshot independently.
        sidecar.write_bytes(original_sidecar)
        screenshot.write_bytes(b"altered synthetic screenshot")
        self.assertFalse(self.vault.verify_archive(arch_id)["valid"])

    def test_v1_archive_seal_remains_verifiable_after_schema_migration(self):
        content = b"<html><title>Legacy synthetic archive</title></html>"
        html_rel = "legacy/legacy-v1.html"
        text_rel = "legacy/legacy-v1.txt"
        html_path = self.vault.ARCHIVES_DIR / html_rel
        text_path = self.vault.ARCHIVES_DIR / text_rel
        html_path.parent.mkdir(parents=True, exist_ok=True)
        html_path.write_bytes(content)
        text_path.write_text("legacy synthetic sidecar", encoding="utf-8")
        sha = hashlib.sha256(content).hexdigest()
        captured_at = "2025-01-02T03:04:05Z"
        vpn_ip = "synthetic-vpn"
        target = "Aster Example"
        legacy_seal = self.vault.compute_hmac_seal(sha, captured_at, vpn_ip, target)

        # Recreate an old archive table before the Phase 4 migration.
        conn = self.vault._connect()
        try:
            conn.execute("DROP TABLE archives")
            conn.execute(
                """CREATE TABLE archives (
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
                    screenshot_path TEXT DEFAULT ''
                )"""
            )
            conn.execute(
                """INSERT INTO archives
                   (id, inv_id, target, url, title, sha256, vpn_ip, captured_at,
                    html_path, text_path, text_excerpt, size_bytes, archivebox_sent,
                    hmac_seal, screenshot_path)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    "legacy-v1",
                    SYNTHETIC_INV_A,
                    target,
                    SYNTHETIC_URL,
                    "Legacy synthetic archive",
                    sha,
                    vpn_ip,
                    captured_at,
                    html_rel,
                    text_rel,
                    "legacy synthetic content",
                    len(content),
                    0,
                    legacy_seal,
                    "",
                ),
            )
            conn.commit()
        finally:
            conn.close()

        self.vault.init_db()
        result = self.vault.verify_archive("legacy-v1")
        self.assertEqual(result.get("verification_status"), "legacy_content_only", result)
        self.assertFalse(result["valid"], result)
        self.assertFalse(result.get("tampered"), result)
        self.assertFalse(result.get("metadata_sealed"), result)
        self.assertEqual(result.get("verification_scope"), "v1_content_and_legacy_fields")
        conn = self.vault._connect()
        try:
            row = conn.execute("SELECT seal_version FROM archives WHERE id = 'legacy-v1'").fetchone()
            self.assertEqual(row["seal_version"], 1)
        finally:
            conn.close()


class _RouteCaptureHandler:
    def __init__(self, headers=None):
        self.headers = headers or {}
        self.payload = None
        self.status = None

    def _send_json(self, payload, status=200):
        self.payload = payload
        self.status = status


class Phase4InvestigationDeletionRouteTests(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.previous_data_dir = os.environ.get("HUB_DATA_DIR")
        self.data_dir = Path(self.tmpdir.name) / "isolated-hub-data"
        os.environ["HUB_DATA_DIR"] = str(self.data_dir)

        import vault
        import apikeys
        import agent_audit
        import control_service
        import app
        from routes import control_api_routes, investigations_routes

        self.vault = importlib.reload(vault)
        self.apikeys = importlib.reload(apikeys)
        importlib.reload(agent_audit)
        self.control = importlib.reload(control_service)
        self.app = importlib.reload(app)
        self.legacy_routes = importlib.reload(investigations_routes)
        self.control_routes = importlib.reload(control_api_routes)
        self.vault.init_db()
        self.app.INVESTIGATIONS_FILE = self.data_dir / "investigations.json"
        self.app.save_investigations([
            {"id": SYNTHETIC_INV_A, "target": "Aster Example", "title": "Synthetic investigation"},
            {"id": SYNTHETIC_INV_B, "target": "Aster Example", "title": "Other synthetic investigation"},
        ])

    def tearDown(self):
        if self.previous_data_dir is None:
            os.environ.pop("HUB_DATA_DIR", None)
        else:
            os.environ["HUB_DATA_DIR"] = self.previous_data_dir
        self.tmpdir.cleanup()

    def _legacy_delete(self, body):
        handler = _RouteCaptureHandler()
        handled = self.legacy_routes.handle_post(
            handler,
            urllib.parse.urlparse("/api/investigations/delete"),
            body,
            self.app,
        )
        self.assertTrue(handled)
        return handler

    def _control_delete(self, token, inv_id, body):
        handler = _RouteCaptureHandler(headers={"X-Agent-Token": token})
        handled = self.control_routes.handle_post(
            handler,
            urllib.parse.urlparse(f"/api/v1/control/investigations/{inv_id}/delete"),
            body,
            self.app,
        )
        self.assertTrue(handled)
        return handler

    def test_legacy_delete_requires_confirmation_and_known_investigation(self):
        with mock.patch.object(self.vault, "purge_investigation_data") as purge:
            not_confirmed = self._legacy_delete({"id": SYNTHETIC_INV_A, "human_confirmed": False})
            self.assertEqual(not_confirmed.status, 400)
            self.assertEqual(len(self.app.load_investigations()), 2)
            purge.assert_not_called()

            unknown = self._legacy_delete({"id": "ffffffffffff", "human_confirmed": True})
            self.assertEqual(unknown.status, 404)
            self.assertEqual(len(self.app.load_investigations()), 2)
            purge.assert_not_called()

    def test_legacy_delete_failure_keeps_json_for_retry_then_success_returns_purge_details(self):
        failed_purge = {
            "ok": False,
            "complete": False,
            "deleted_rows": {"findings": 1},
            "deleted_files": 0,
            "retained_external_archives": 0,
            "retryable": True,
            "partial_reasons": [],
            "errors": ["synthetic local purge failure"],
        }
        call_order = []

        def fail_after_observing_list(inv_id):
            call_order.append(("purge", inv_id, [item["id"] for item in self.app.load_investigations()]))
            return failed_purge

        with mock.patch.object(self.vault, "purge_investigation_data", side_effect=fail_after_observing_list) as purge:
            failed = self._legacy_delete({"id": SYNTHETIC_INV_A, "human_confirmed": True})
        self.assertEqual(failed.status, 500)
        self.assertEqual(failed.payload.get("error_kind"), "purge_incomplete")
        correlation_id = failed.payload.get("correlation_id", "")
        self.assertRegex(correlation_id, r"^[0-9a-f]{16}$")
        self.assertNotIn("synthetic local purge failure", json.dumps(failed.payload))
        self.assertTrue(failed.payload.get("purge", {}).get("partial"))
        self.assertTrue(failed.payload.get("purge", {}).get("retryable"))
        self.assertEqual(call_order, [("purge", SYNTHETIC_INV_A, [SYNTHETIC_INV_A, SYNTHETIC_INV_B])])
        self.assertEqual([item["id"] for item in self.app.load_investigations()], [SYNTHETIC_INV_A, SYNTHETIC_INV_B])
        purge.assert_called_once_with(SYNTHETIC_INV_A)

        successful_purge = {
            "ok": True,
            "complete": False,
            "deleted_rows": {"archives": 1},
            "deleted_files": 2,
            "retained_external_archives": 1,
            "partial_reasons": ["archivebox_external_retained"],
            "errors": [],
        }
        with mock.patch.object(self.vault, "purge_investigation_data", return_value=successful_purge) as purge:
            retried = self._legacy_delete({"id": SYNTHETIC_INV_A, "human_confirmed": True})
        self.assertEqual(retried.status, 200)
        self.assertIn("archivebox_external_retained", json.dumps(retried.payload))
        self.assertEqual([item["id"] for item in self.app.load_investigations()], [SYNTHETIC_INV_B])
        purge.assert_called_once_with(SYNTHETIC_INV_A)


class Phase4CustodySnapshotPathTests(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.previous_data_dir = os.environ.get("HUB_DATA_DIR")
        self.data_dir = Path(self.tmpdir.name) / "isolated-hub-data"
        os.environ["HUB_DATA_DIR"] = str(self.data_dir)
        import vault
        import evidence_sealer

        self.vault = importlib.reload(vault)
        self.sealer = importlib.reload(evidence_sealer)
        self.vault.init_db()
        (self.data_dir / "snapshots").mkdir(parents=True, exist_ok=True, mode=0o700)

    def tearDown(self):
        if self.previous_data_dir is None:
            os.environ.pop("HUB_DATA_DIR", None)
        else:
            os.environ["HUB_DATA_DIR"] = self.previous_data_dir
        self.tmpdir.cleanup()

    def _entry_for(self, path, include_file_sha=True):
        raw_html = SYNTHETIC_HTML
        compressed = path.read_bytes() if path.exists() else gzip.compress(raw_html, mtime=0)
        timestamp = "2026-01-02T03:04:05Z"
        raw_digest = hashlib.sha256(raw_html).hexdigest()
        entry = {
            "seq": 1,
            "prev_hash": self.sealer.GENESIS_HASH,
            "ts": timestamp,
            "type": "page_snapshot",
            "inv_id": SYNTHETIC_INV_A,
            "url": SYNTHETIC_URL,
            "target": "Aster Example",
            "sha256": raw_digest,
            "snapshot_path": str(path),
            "size_bytes": len(compressed),
            "seal": self.vault.compute_hmac_seal(raw_digest, timestamp, "Inconnue", "Aster Example"),
            "seal_algo": "HMAC-SHA256",
        }
        if include_file_sha:
            entry["file_sha256"] = hashlib.sha256(compressed).hexdigest()
        entry["hash"] = self.sealer.compute_entry_hash(entry)
        return entry

    def test_custody_entry_checks_compressed_and_raw_hashes_and_supports_legacy(self):
        source = self.data_dir / "snapshots" / "custody.html.gz"
        source.write_bytes(gzip.compress(SYNTHETIC_HTML, mtime=0))
        current = self._entry_for(source, include_file_sha=True)
        self.assertEqual(self.sealer.verify_custody_entry(SYNTHETIC_INV_A, current, self.sealer.GENESIS_HASH), [])

        legacy = self._entry_for(source, include_file_sha=False)
        self.assertEqual(self.sealer.verify_custody_entry(SYNTHETIC_INV_A, legacy, self.sealer.GENESIS_HASH), [])

        altered = dict(current)
        altered["file_sha256"] = "0" * 64
        altered["hash"] = self.sealer.compute_entry_hash(altered)
        errors = self.sealer.verify_custody_entry(SYNTHETIC_INV_A, altered, self.sealer.GENESIS_HASH)
        self.assertTrue(errors)

    def test_custody_entry_rejects_missing_external_and_symlink_paths_without_reading_outside(self):
        missing = self.data_dir / "snapshots" / "missing.html.gz"
        missing_errors = self.sealer.verify_custody_entry(
            SYNTHETIC_INV_A, self._entry_for(missing), self.sealer.GENESIS_HASH,
        )
        self.assertTrue(missing_errors)

        outside = Path(self.tmpdir.name) / "outside-custody.html.gz"
        outside.write_bytes(gzip.compress(SYNTHETIC_HTML, mtime=0))
        outside_errors_expected = self._entry_for(outside)
        attempts = []
        real_read_bytes = Path.read_bytes

        def guarded_read(path):
            if path.resolve() == outside.resolve():
                attempts.append(path)
                raise AssertionError("must not read a custody path outside DATA_DIR/snapshots")
            return real_read_bytes(path)

        with mock.patch.object(Path, "read_bytes", guarded_read):
            outside_errors = self.sealer.verify_custody_entry(
                SYNTHETIC_INV_A, outside_errors_expected, self.sealer.GENESIS_HASH,
            )
        self.assertTrue(outside_errors)
        self.assertEqual(attempts, [])

        linked_path = self.data_dir / "snapshots" / "linked-outside.html.gz"
        linked_path.symlink_to(outside)
        symlink_entry = self._entry_for(linked_path)
        with mock.patch.object(Path, "read_bytes", guarded_read):
            symlink_errors = self.sealer.verify_custody_entry(
                SYNTHETIC_INV_A, symlink_entry, self.sealer.GENESIS_HASH,
            )
        self.assertTrue(symlink_errors)
        self.assertEqual(attempts, [])
        self.assertTrue(outside.exists())


class Phase4ControlApiBootstrapTests(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.previous_data_dir = os.environ.get("HUB_DATA_DIR")
        self.data_dir = Path(self.tmpdir.name) / "isolated-hub-data"
        os.environ["HUB_DATA_DIR"] = str(self.data_dir)

        import apikeys
        import agent_audit
        import control_service
        import vault
        import http_router
        import app
        from routes import control_api_routes

        self.apikeys = importlib.reload(apikeys)
        importlib.reload(agent_audit)
        self.control = importlib.reload(control_service)
        self.vault = importlib.reload(vault)
        self.router = importlib.reload(http_router)
        self.app = importlib.reload(app)
        self.control_routes = importlib.reload(control_api_routes)
        self.vault.init_db()
        self.app.INVESTIGATIONS_FILE = self.data_dir / "investigations.json"
        self.app.save_investigations([
            {"id": SYNTHETIC_INV_A, "target": "Aster Example", "title": "Synthetic investigation"},
            {"id": SYNTHETIC_INV_B, "target": "Aster Example", "title": "Other synthetic investigation"},
        ])

    def tearDown(self):
        if self.previous_data_dir is None:
            os.environ.pop("HUB_DATA_DIR", None)
        else:
            os.environ["HUB_DATA_DIR"] = self.previous_data_dir
        self.tmpdir.cleanup()

    def _get_health(self, headers):
        captured = {}
        handler = self.app.HubHandler.__new__(self.app.HubHandler)
        handler.path = "/api/v1/control/system/health"
        handler.headers = headers
        handler.client_address = ("127.0.0.1", 49152)
        handler.connection = mock.Mock()
        handler.connection.getpeername.return_value = handler.client_address
        handler._send_json = lambda payload, status=200: captured.update(payload=payload, status=status)
        with mock.patch.object(self.control, "system_health", return_value={"ok": True, "containers": []}):
            handler.do_GET()
        return captured

    def _control_delete(self, token, inv_id, body):
        handler = _RouteCaptureHandler(headers={"X-Agent-Token": token})
        handled = self.control_routes.handle_post(
            handler,
            urllib.parse.urlparse(f"/api/v1/control/investigations/{inv_id}/delete"),
            body,
            self.app,
        )
        self.assertTrue(handled)
        return handler

    def test_control_health_never_bootstraps_anonymous_local_operator(self):
        local_host = f"localhost:{self.app.HUB_PORT}"
        anonymous = self._get_health({"Host": local_host})
        self.assertEqual(anonymous["status"], 403)
        host_only = self._get_health({"Host": "attacker.invalid"})
        self.assertEqual(host_only["status"], 403)

        invalid = self._get_health({"Host": local_host, "X-Agent-Token": "synthetic-invalid-token"})
        self.assertEqual(invalid["status"], 403)

        insufficient_token = self.apikeys.issue_agent_token("synthetic-analyst", ["analyst"])
        self.assertTrue(insufficient_token["ok"])
        insufficient = self._get_health({"Host": local_host, "X-Agent-Token": insufficient_token["token"]})
        self.assertEqual(insufficient["status"], 403)

        valid_token = self.apikeys.issue_agent_token("synthetic-reader", ["read_only"])
        self.assertTrue(valid_token["ok"])
        accepted = self._get_health({"Host": local_host, "X-Agent-Token": valid_token["token"]})
        self.assertEqual(accepted["status"], 200)
        self.assertTrue(accepted["payload"]["ok"])

    def test_control_delete_requires_admin_scope_and_human_confirmation(self):
        analyst = self.apikeys.issue_agent_token("synthetic-analyst", ["analyst"])
        admin = self.apikeys.issue_agent_token("synthetic-admin", ["admin_opsec"])
        self.assertTrue(analyst["ok"])
        self.assertTrue(admin["ok"])

        with mock.patch.object(self.vault, "purge_investigation_data") as purge:
            denied = self._control_delete(analyst["token"], SYNTHETIC_INV_A, {"human_confirmed": True})
            self.assertEqual(denied.status, 403)
            self.assertEqual(len(self.app.load_investigations()), 2)
            purge.assert_not_called()

            pending = self._control_delete(admin["token"], SYNTHETIC_INV_A, {"human_confirmed": False})
            self.assertIn(pending.status, (400, 403))
            self.assertTrue(pending.payload.get("pending_approval") or pending.payload.get("human_confirmation_required"))
            self.assertEqual(len(self.app.load_investigations()), 2)
            purge.assert_not_called()

        with mock.patch.object(
            self.vault,
            "purge_investigation_data",
            return_value={"ok": True, "complete": True, "deleted_rows": {}, "deleted_files": 0, "errors": []},
        ) as purge:
            deleted = self._control_delete(admin["token"], SYNTHETIC_INV_A, {"human_confirmed": True})
        self.assertEqual(deleted.status, 200)
        self.assertEqual([item["id"] for item in self.app.load_investigations()], [SYNTHETIC_INV_B])
        purge.assert_called_once_with(SYNTHETIC_INV_A)


class Phase4HttpRequestSecurityTests(unittest.TestCase):
    class Handler:
        def __init__(self, headers, path="/api/vault/tree", client_address=("127.0.0.1", 49152)):
            self.headers = headers
            self.path = path
            self.client_address = client_address

    def setUp(self):
        import http_router

        self.router = importlib.reload(http_router)
        self.env = mock.patch.dict(os.environ, {"HUB_PORT": "8090"}, clear=False)
        self.env.start()
        self.allowed_origin = "http://localhost:8090"

    def tearDown(self):
        self.env.stop()

    def test_sensitive_get_requires_allowed_origin_or_referer_and_matching_host(self):
        accepted = self.Handler({"Host": "localhost:8090", "Origin": self.allowed_origin})
        self.router.validate_read_request(accepted, "/api/vault/tree")

        referer_only = self.Handler({"Host": "localhost:8090", "Referer": self.allowed_origin + "/ui"})
        self.router.validate_read_request(referer_only, "/api/contact-reviews")

        cases = (
            self.Handler({"Host": "localhost:8090"}),
            self.Handler({"Host": "localhost:8090", "Origin": "https://attacker.invalid"}),
            self.Handler({"Host": "attacker.invalid", "Origin": self.allowed_origin}),
            self.Handler({"Host": "attacker.invalid", "Origin": "http://attacker.invalid"}),
            self.Handler({"Host": "localhost:8090", "Referer": "https://attacker.invalid/path"}),
        )
        for handler in cases:
            with self.subTest(headers=handler.headers), self.assertRaises(self.router.RequestBodyError) as raised:
                self.router.validate_read_request(handler, "/api/vault/tree")
            self.assertEqual(raised.exception.status, 403)

    def test_post_rejects_missing_or_mismatched_origin_host_and_invalid_json_envelope(self):
        valid_headers = {
            "Host": "localhost:8090",
            "Origin": self.allowed_origin,
            "Content-Type": "application/json; charset=utf-8",
            "Content-Length": "2",
        }
        self.assertEqual(self.router.validate_post_request(self.Handler(valid_headers, path="/api/contact-reviews")), 2)

        invalid_cases = (
            ({k: v for k, v in valid_headers.items() if k != "Origin"}, 403),
            ({**valid_headers, "Origin": "http://attacker.invalid"}, 403),
            ({**valid_headers, "Host": "attacker.invalid"}, 403),
            ({**valid_headers, "Content-Type": "text/plain"}, 415),
            ({**valid_headers, "Content-Length": "not-a-length"}, 400),
            ({**valid_headers, "Content-Length": str(self.router.MAX_JSON_BODY_BYTES + 1)}, 413),
        )
        for headers, status in invalid_cases:
            with self.subTest(headers=headers), self.assertRaises(self.router.RequestBodyError) as raised:
                self.router.validate_post_request(self.Handler(headers, path="/api/contact-reviews"))
            self.assertEqual(raised.exception.status, status)

    def test_socmint_callback_requires_loopback_capability_and_no_redirects(self):
        import app
        import worker as socmint_worker

        token = "synthetic-callback-capability"
        previous = app.SOCMINT_CALLBACK_TOKEN
        app.SOCMINT_CALLBACK_TOKEN = token
        try:
            callback_headers = {
                "Host": "localhost:8090",
                "Content-Type": "application/json",
                "Content-Length": "2",
                "X-SOCMINT-Callback-Token": token,
            }
            handler = self.Handler(callback_headers, path="/api/socmint/callback")
            self.assertEqual(self.router.validate_post_request(handler, allow_socmint_callback=True), 2)

            invalid_headers = {**callback_headers, "X-SOCMINT-Callback-Token": "wrong"}
            with self.assertRaises(self.router.RequestBodyError) as raised:
                self.router.validate_post_request(
                    self.Handler(invalid_headers, path="/api/socmint/callback"),
                    allow_socmint_callback=True,
                )
            self.assertEqual(raised.exception.status, 403)

            remote_peer = self.Handler(callback_headers, path="/api/socmint/callback", client_address=("203.0.113.9", 49152))
            with self.assertRaises(self.router.RequestBodyError) as raised:
                self.router.validate_post_request(remote_peer, allow_socmint_callback=True)
            self.assertEqual(raised.exception.status, 403)
        finally:
            app.SOCMINT_CALLBACK_TOKEN = previous

        callback_url = "http://127.0.0.1:8090/api/socmint/callback"
        callback = socmint_worker._make_http_callback(callback_url, token)
        self.assertIsNotNone(callback)
        self.assertIsNone(socmint_worker._make_http_callback("http://callback.example.invalid/api/socmint/callback", token))

        redirect_handler = next(
            handler for handler in socmint_worker._CALLBACK_OPENER.handlers
            if isinstance(handler, socmint_worker._NoRedirectHandler)
        )
        request = urllib.request.Request(callback_url, data=b"{}", method="POST")
        redirect = redirect_handler.redirect_request(
            request,
            None,
            302,
            "Found",
            {"Location": "http://attacker.invalid/collect"},
            "http://attacker.invalid/collect",
        )
        self.assertIsNone(redirect)

        opened = []
        redirect_errors = []

        def redirect_response(req, timeout=0):
            opened.append(req)
            error = urllib.error.HTTPError(
                callback_url,
                302,
                "Found",
                {"Location": "http://attacker.invalid/collect"},
                None,
            )
            redirect_errors.append(error)
            raise error

        with mock.patch.object(socmint_worker._CALLBACK_OPENER, "open", side_effect=redirect_response):
            callback({"synthetic": True})
        for error in redirect_errors:
            error.close()
        self.assertEqual(len(opened), 1)
        self.assertEqual(opened[0].full_url, callback_url)
        self.assertEqual(opened[0].get_header("X-socmint-callback-token"), token)


class Phase4OutboundUrlSecurityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from common import url_security

        cls.url_security = url_security

    @staticmethod
    def _dns_record(ip):
        return (2, 1, 6, "", (ip, 80))

    def test_private_reserved_and_userinfo_urls_are_rejected_without_transport(self):
        invalid_urls = [
            "http://127.0.0.1/private",
            "http://10.2.3.4/private",
            "http://[::1]/private",
            "http://[fc00::1]/private",
            "http://user:pass@directory.example.invalid/profile",
            "http://service.internal/",
        ]
        with tempfile.TemporaryDirectory(prefix="synthetic-url-schemes-") as temp_dir:
            sentinel = Path(temp_dir) / "synthetic-marker.txt"
            sentinel.write_text("synthetic scheme sentinel", encoding="utf-8")
            invalid_urls.extend((
                sentinel.as_uri(),
                "data:text/html,synthetic-scheme-marker",
                "chrome://settings/",
            ))
        for url in invalid_urls:
            with self.subTest(url=url), self.assertRaises(self.url_security.UnsafeURL):
                self.url_security.validate_url(url)

    def test_dns_results_fail_closed_if_any_answer_is_private(self):
        private_answers = [self._dns_record("93.184.216.34"), self._dns_record("192.168.1.10")]
        with mock.patch.object(self.url_security.socket, "getaddrinfo", return_value=private_answers) as resolver:
            with self.assertRaises(self.url_security.UnsafeURL):
                self.url_security.validate_url("https://directory.example.invalid/record")
        resolver.assert_called_once()

    def test_safe_http_handler_revalidates_redirect_destination_before_transport(self):
        opener = self.url_security.build_safe_opener()
        safe_http = next(handler for handler in opener.handlers if isinstance(handler, self.url_security._SafeHTTPHandler))
        redirect_handler = next(handler for handler in opener.handlers if isinstance(handler, urllib.request.HTTPRedirectHandler))
        addresses = {
            "public.example.invalid": [self._dns_record("93.184.216.34")],
            "redirect.internal.example.invalid": [self._dns_record("10.0.0.8")],
        }

        def resolve(host, port, **kwargs):
            return addresses[host]

        first_request = urllib.request.Request("http://public.example.invalid/start")
        with mock.patch.object(self.url_security.socket, "getaddrinfo", side_effect=resolve), \
             mock.patch.object(safe_http, "do_open", return_value=object()) as transport:
            self.assertIsNotNone(safe_http.http_open(first_request))
            unsafe_redirect_url = "http://redirect.internal.example.invalid/private"
            with self.assertRaises(urllib.error.URLError):
                redirect_handler.redirect_request(
                    first_request,
                    None,
                    302,
                    "Found",
                    {"Location": unsafe_redirect_url},
                    unsafe_redirect_url,
                )
            with self.assertRaises(self.url_security.UnsafeURL):
                safe_http.http_open(urllib.request.Request(unsafe_redirect_url))
        self.assertEqual(transport.call_count, 1)

    def test_renderer_and_forensics_reject_private_urls_before_fetch_or_proxy(self):
        import renderer
        import forensics

        with mock.patch.object(renderer.url_security, "FilteringProxy", side_effect=AssertionError("proxy must not start")):
            result = renderer.render_page("http://127.0.0.1/private")
        self.assertFalse(result["ok"])

        with mock.patch.object(forensics, "_DIRECT_OPENER") as opener:
            document_result = forensics.inspect_document("http://127.0.0.1/private")
            avatar_result = forensics.compute_avatar_dhash("http://127.0.0.1/private")
        self.assertFalse(document_result["ok"])
        self.assertFalse(avatar_result["ok"])
        opener.open.assert_not_called()

    def test_filtering_proxy_removes_connection_nominated_headers(self):
        url_security = self.url_security

        class Upstream:
            def __init__(self):
                self.sent = bytearray()
                self.responses = [b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", b""]

            def sendall(self, data):
                self.sent.extend(data)

            def recv(self, _size):
                return self.responses.pop(0)

            def close(self):
                pass

        class Client:
            def sendall(self, _data):
                pass

        handler = object.__new__(url_security._FilteredProxyHandler)
        handler.server = SimpleNamespace(allow_onion=False, tor_host="127.0.0.1", tor_port=9050)
        handler.path = "http://directory.example.invalid/synthetic"
        handler.command = "GET"
        handler.headers = Message()
        handler.headers["Host"] = "directory.example.invalid"
        handler.headers["Connection"] = "Foo"
        handler.headers["Foo"] = "synthetic secret header"
        handler.headers["Content-Length"] = "0"
        handler.rfile = io.BytesIO(b"")
        handler.connection = Client()
        handler.close_connection = False
        upstream = Upstream()
        handler._target_socket = lambda _target: upstream

        with mock.patch.object(url_security.socket, "getaddrinfo", return_value=[self._dns_record("93.184.216.34")]):
            handler._forward_http()

        self.assertIn(b"GET /synthetic HTTP/1.1\r\n", upstream.sent)
        self.assertNotIn(b"Connection: Foo", upstream.sent)
        self.assertNotIn(b"Foo: synthetic secret header", upstream.sent)


class Phase4RendererRedirectSchemeTests(unittest.TestCase):
    def test_renderer_rejects_non_http_initial_targets_and_resource_redirect_schemes(self):
        import renderer
        import singlefile

        with tempfile.TemporaryDirectory(prefix="synthetic-render-redirect-") as temp_dir:
            sentinel = Path(temp_dir) / "synthetic-marker.html"
            sentinel.write_text("SYNTHETIC_FILE_REDIRECT_MARKER", encoding="utf-8")
            unsafe_targets = (
                sentinel.as_uri(),
                "data:text/html,SYNTHETIC_DATA_REDIRECT_MARKER",
                "chrome://settings/",
            )
            for url in unsafe_targets:
                with self.subTest(url=url):
                    with mock.patch.object(renderer.subprocess, "run") as chromium:
                        rendered = renderer.render_page(url, take_screenshot=False)
                        captured = renderer.snapshot_page(url, data_dir=temp_dir)
                    self.assertFalse(rendered["ok"], rendered)
                    self.assertFalse(captured["ok"], captured)
                    chromium.assert_not_called()
            self.assertEqual(sentinel.read_text(encoding="utf-8"), "SYNTHETIC_FILE_REDIRECT_MARKER")

            from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

            data_url = "data:text/html;base64," + base64.b64encode(
                b"SYNTHETIC_DATA_REDIRECT_MARKER"
            ).decode("ascii")
            targets = {
                "/redirect/file": sentinel.as_uri(),
                "/redirect/data": data_url,
                "/redirect/chrome": "chrome://settings/",
                "/redirect/ftp": "ftp://127.0.0.1:1/synthetic-marker",
            }

            class RedirectHandler(BaseHTTPRequestHandler):
                def do_GET(self):
                    location = targets.get(self.path)
                    self.send_response(302)
                    if location:
                        self.send_header("Location", location)
                    self.end_headers()

                def log_message(self, _fmt, *_args):
                    pass

            local_server = ThreadingHTTPServer(("127.0.0.1", 0), RedirectHandler)
            local_server.daemon_threads = True
            thread = threading.Thread(target=local_server.serve_forever, daemon=True)
            thread.start()
            import socket

            try:
                port = local_server.server_address[1]
                real_create_connection = socket.create_connection
                unexpected_connections = []

                def loopback_http_only(address, timeout=None, source_address=None):
                    if tuple(address) != ("127.0.0.1", port):
                        unexpected_connections.append(address)
                        raise AssertionError(f"blocked non-fixture transport: {address}")
                    return real_create_connection(address, timeout=timeout, source_address=source_address)

                def loopback_only_resolver(host, _port, **_kwargs):
                    if host != "127.0.0.1":
                        raise AssertionError(f"unexpected outbound host: {host}")
                    return ("127.0.0.1",)

                with mock.patch.object(singlefile.url_security, "resolve_public_host", side_effect=loopback_only_resolver), \
                     mock.patch.object(socket, "create_connection", side_effect=loopback_http_only):
                    for path in ("file", "data", "chrome", "ftp"):
                        start_url = f"http://127.0.0.1:{port}/redirect/{path}"
                        with self.subTest(redirect_scheme=path):
                            opener = singlefile.url_security.build_safe_opener()
                            rejected_responses = []

                            class TrackingOpener:
                                def open(self, request, timeout=0):
                                    try:
                                        return opener.open(request, timeout=timeout)
                                    except urllib.error.HTTPError as exc:
                                        rejected_responses.append(exc)
                                        raise

                            with mock.patch.object(
                                singlefile.url_security,
                                "build_safe_opener",
                                return_value=TrackingOpener(),
                            ):
                                fetched = singlefile._default_fetcher(start_url, 4096)
                            for response in rejected_responses:
                                response.close()
                            self.assertIsNone(
                                fetched,
                                f"safe resource fetch followed a {path} scheme redirect: {fetched!r}",
                            )
            finally:
                local_server.shutdown()
                local_server.server_close()
                thread.join(timeout=2)

            self.assertEqual(sentinel.read_text(encoding="utf-8"), "SYNTHETIC_FILE_REDIRECT_MARKER")

            import socket

            direct_targets = {
                "file": sentinel.as_uri(),
                "data": data_url,
                "chrome": "chrome://settings/",
                "ftp": "ftp://127.0.0.1:1/synthetic-marker",
            }
            direct_connections = []

            def block_direct_transport(address, *_args, **_kwargs):
                direct_connections.append(address)
                raise AssertionError(f"direct unsafe scheme attempted transport: {address}")

            with mock.patch.object(socket, "create_connection", side_effect=block_direct_transport):
                for scheme, target_url in direct_targets.items():
                    with self.subTest(direct_scheme=scheme):
                        fetched = singlefile._default_fetcher(target_url, 4096)
                        self.assertIsNone(
                            fetched,
                            f"resource fetcher accepted a direct {scheme} URL: {fetched!r}",
                        )
            self.assertEqual(
                direct_connections,
                [],
                f"resource fetcher attempted non-HTTP transport: {direct_connections!r}",
            )
            self.assertEqual(
                unexpected_connections,
                [],
                f"redirect attempted non-HTTP transport: {unexpected_connections!r}",
            )
            self.assertEqual(sentinel.read_text(encoding="utf-8"), "SYNTHETIC_FILE_REDIRECT_MARKER")


@unittest.skipUnless(shutil.which("podman"), "Podman is required for the isolated Chromium scheme check")
class Phase4ChromiumRedirectSchemeTests(unittest.TestCase):
    IMAGE = "localhost/osint-renderer:local"

    CONTAINER_HARNESS = r'''
import base64
import json
import os
import shutil
import subprocess
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

class RedirectHandler(BaseHTTPRequestHandler):
    targets = {}
    def do_GET(self):
        location = self.targets.get(self.path)
        self.send_response(302)
        if location:
            self.send_header("Location", location)
        self.end_headers()
    def log_message(self, _fmt, *_args):
        pass

class LocalProxyStub(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(403)
        self.end_headers()
    def log_message(self, _fmt, *_args):
        pass

with tempfile.TemporaryDirectory(prefix="synthetic-chromium-schemes-") as temp_dir:
    sentinel = Path(temp_dir) / "synthetic-marker.html"
    sentinel.write_text("<html><body>SYNTHETIC_FILE_REDIRECT_MARKER</body></html>", encoding="utf-8")
    data_url = "data:text/html;base64," + base64.b64encode(
        b"<html><body>SYNTHETIC_DATA_REDIRECT_MARKER</body></html>"
    ).decode("ascii")
    RedirectHandler.targets = {
        "/redirect/file": sentinel.as_uri(),
        "/redirect/data": data_url,
        "/redirect/chrome": "chrome://settings/",
    }
    server = ThreadingHTTPServer(("127.0.0.1", 0), RedirectHandler)
    server.daemon_threads = True
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    proxy_server = ThreadingHTTPServer(("127.0.0.1", 0), LocalProxyStub)
    proxy_server.daemon_threads = True
    proxy_thread = threading.Thread(target=proxy_server.serve_forever, daemon=True)
    proxy_thread.start()
    results = {}
    try:
        port = server.server_address[1]
        chrome = shutil.which("chromium") or shutil.which("chromium-browser") or "/usr/bin/chromium"
        for scheme in ("file", "data", "chrome"):
            profile = str(Path(temp_dir) / ("profile-" + scheme))
            command = [
                chrome,
                "--headless=new", "--no-sandbox", "--disable-gpu", "--disable-dev-shm-usage",
                "--disable-extensions", "--disable-background-networking", "--disable-quic",
                "--force-webrtc-ip-handling-policy=disable_non_proxied_udp", "--disable-sync",
                "--no-first-run", "--window-size=1280,900", "--virtual-time-budget=8000",
                f"--user-data-dir={profile}",
                f"--proxy-server=http://127.0.0.1:{proxy_server.server_address[1]}",
                "--proxy-bypass-list=<-loopback>", "--dump-dom",
                f"http://127.0.0.1:{port}/redirect/{scheme}",
            ]
            try:
                completed = subprocess.run(command, capture_output=True, timeout=20, check=False)
                results[scheme] = {
                    "returncode": completed.returncode,
                    "stdout": completed.stdout.decode("utf-8", errors="replace")[:200000],
                    "stderr": completed.stderr.decode("utf-8", errors="replace")[-4000:],
                }
            except subprocess.TimeoutExpired as exc:
                results[scheme] = {
                    "timeout": True,
                    "stdout": (exc.stdout or b"").decode("utf-8", errors="replace")[:200000],
                    "stderr": (exc.stderr or b"").decode("utf-8", errors="replace")[-4000:],
                }
    finally:
        proxy_server.shutdown()
        proxy_server.server_close()
        proxy_thread.join(timeout=2)
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)
    print(json.dumps({"results": results, "sentinel": sentinel.read_text(encoding="utf-8")}))
'''

    def test_isolated_chromium_cannot_follow_file_data_or_chrome_redirects(self):
        image = subprocess.run(
            ["podman", "image", "exists", self.IMAGE], capture_output=True, text=True, timeout=10, check=False,
        )
        if image.returncode != 0:
            self.skipTest(f"cached renderer image unavailable: {image.stderr.strip()}")
        completed = subprocess.run(
            [
                "podman", "run", "--rm", "--network=none", "--entrypoint", "python3",
                self.IMAGE, "-c", self.CONTAINER_HARNESS,
            ],
            capture_output=True,
            text=True,
            timeout=90,
            check=False,
        )
        self.assertEqual(
            completed.returncode,
            0,
            f"stdout:\n{completed.stdout}\nstderr:\n{completed.stderr}",
        )
        report = json.loads(completed.stdout.strip().splitlines()[-1])
        self.assertEqual(report["sentinel"], "<html><body>SYNTHETIC_FILE_REDIRECT_MARKER</body></html>")
        file_result = report["results"]["file"]
        data_result = report["results"]["data"]
        chrome_result = report["results"]["chrome"]
        self.assertFalse(file_result.get("timeout"), file_result)
        self.assertFalse(data_result.get("timeout"), data_result)
        self.assertFalse(chrome_result.get("timeout"), chrome_result)
        self.assertNotIn("SYNTHETIC_FILE_REDIRECT_MARKER", file_result["stdout"])
        self.assertNotIn("SYNTHETIC_DATA_REDIRECT_MARKER", data_result["stdout"])
        self.assertNotRegex(chrome_result["stdout"].lower(), r"<settings-ui(?:\s|>)")


class Phase4SearxngSecretHelperTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.script_path = REPO_ROOT / "osint-stack.sh"
        cls.script_text = cls.script_path.read_text(encoding="utf-8")
        cls.compose_helper_path = REPO_ROOT / "compose_compat.sh"
        cls.prepare_function = re.search(
            r"(?ms)^prepare_searxng_secret\(\) \{\n.*?^\}", cls.script_text,
        )
        cls.compose_function = re.search(
            r"(?ms)^get_compose_cmd\(\) \{\n.*?^\}", cls.script_text,
        )
        if not cls.prepare_function or not cls.compose_function or not cls.compose_helper_path.is_file():
            raise AssertionError("SearXNG secret helper or compose guard is missing")

    def _invoke(self, project_dir, *, use_compose_guard=True):
        prelude = r'''
SCRIPT_DIR="$1"
COMPOSE_FILE="$SCRIPT_DIR/compose.yml"
source "$COMPAT_HELPER_PATH"
info() { printf '%s\n' "$*"; }
ok() { printf '%s\n' "$*"; }
warn() { printf '%s\n' "$*"; }
err() { printf '%s\n' "$*" >&2; }
'''
        snippets = [self.prepare_function.group(0)]
        if use_compose_guard:
            snippets.append(self.compose_function.group(0))
            snippets.append('get_compose_cmd\nprintf "COMPOSE_READY\\n"')
        else:
            snippets.append('prepare_searxng_secret "$1/.secrets"')
        script = prelude + "\n".join(snippets)
        with tempfile.TemporaryDirectory(prefix="synthetic-podman-bin-") as fake_bin_dir:
            fake_bin = Path(fake_bin_dir)
            podman = fake_bin / "podman"
            podman.write_text(
                "#!/bin/sh\n"
                "case \"$*\" in\n"
                "  '--version') printf '%s\\n' 'podman version 5.8.0' ;;\n"
                "  'compose version') printf '%s\\n' 'Docker Compose version v2.4.0' ;;\n"
                "  *) printf '%s\\n' 'unexpected synthetic podman command' >&2; exit 97 ;;\n"
                "esac\n",
                encoding="utf-8",
            )
            podman.chmod(0o700)
            podman_compose = fake_bin / "podman-compose"
            podman_compose.write_text(
                "#!/bin/sh\n"
                "if [ \"$1\" = '--version' ]; then printf '%s\\n' 'podman-compose version 1.6.0'; exit 0; fi\n"
                "printf '%s\\n' 'unexpected synthetic podman-compose command' >&2; exit 97\n",
                encoding="utf-8",
            )
            podman_compose.chmod(0o700)
            env = {
                "PATH": f"{fake_bin}:{os.environ.get('PATH', '')}",
                "COMPAT_HELPER_PATH": str(self.compose_helper_path),
            }
            return subprocess.run(
                ["bash", "-c", script, "synthetic-shell", str(project_dir)],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
                env=env,
            )

    def test_missing_secret_is_generated_private_and_never_printed(self):
        with tempfile.TemporaryDirectory(prefix="synthetic-secrets-") as temp_dir:
            project_dir = Path(temp_dir) / "synthetic-project"
            project_dir.mkdir(mode=0o700)
            result = self._invoke(project_dir)
            self.assertEqual(result.returncode, 0, result.stderr)
            secrets_dir = project_dir / ".secrets"
            secret_file = secrets_dir / "searxng.env"
            content = secret_file.read_text(encoding="ascii")
            match = re.fullmatch(r"SEARXNG_SECRET=([a-fA-F0-9]{64})\n", content)
            self.assertIsNotNone(match)
            self.assertEqual(stat.S_IMODE(secrets_dir.stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(secret_file.stat().st_mode), 0o600)
            self.assertIn("COMPOSE_READY", result.stdout)
            self.assertNotIn(match.group(1), result.stdout + result.stderr)

    def test_corrupt_secret_blocks_compose_and_is_preserved_without_disclosure(self):
        with tempfile.TemporaryDirectory(prefix="synthetic-secrets-") as temp_dir:
            project_dir = Path(temp_dir) / "synthetic-project"
            secrets_dir = project_dir / ".secrets"
            secrets_dir.mkdir(mode=0o700, parents=True)
            secret_file = secrets_dir / "searxng.env"
            secret_file.write_text("SEARXNG_SECRET=synthetic-corrupt\n", encoding="ascii")
            original = secret_file.read_text(encoding="ascii")
            result = self._invoke(project_dir)
            self.assertNotEqual(result.returncode, 0)
            self.assertNotIn("COMPOSE_READY", result.stdout)
            self.assertEqual(secret_file.read_text(encoding="ascii"), original)
            self.assertNotIn("synthetic-corrupt", result.stdout + result.stderr)

    def test_secret_directory_and_file_symlinks_fail_closed(self):
        with tempfile.TemporaryDirectory(prefix="synthetic-secrets-") as temp_dir:
            root = Path(temp_dir)
            real_dir = root / "real-secrets"
            real_dir.mkdir(mode=0o700)
            project_dir = root / "linked-project"
            project_dir.mkdir(mode=0o700)
            (project_dir / ".secrets").symlink_to(real_dir, target_is_directory=True)
            rejected_dir = self._invoke(project_dir)
            self.assertNotEqual(rejected_dir.returncode, 0)
            self.assertFalse((real_dir / "searxng.env").exists())
            self.assertNotIn("COMPOSE_READY", rejected_dir.stdout)

            project_dir = root / "another-project"
            secrets_dir = project_dir / ".secrets"
            secrets_dir.mkdir(mode=0o700, parents=True)
            target = root / "outside-secret-target"
            target.write_text("synthetic-target-preserved\n", encoding="ascii")
            (secrets_dir / "searxng.env").symlink_to(target)
            rejected_file = self._invoke(project_dir)
            self.assertNotEqual(rejected_file.returncode, 0)
            self.assertEqual(target.read_text(encoding="ascii"), "synthetic-target-preserved\n")
            self.assertNotIn("COMPOSE_READY", rejected_file.stdout)
            self.assertNotIn("synthetic-target-preserved", rejected_file.stdout + rejected_file.stderr)


if __name__ == "__main__":
    unittest.main()
