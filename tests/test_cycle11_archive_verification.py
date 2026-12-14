#!/usr/bin/env python3
"""Synthetic regression tests for explicit legacy archive verification states.

All archive files, database rows, and secrets are isolated in TemporaryDirectory.
No live services, providers, or external requests are used.
"""

import hashlib
import importlib
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock


HUB_DIR = Path(__file__).resolve().parent.parent / "containers" / "hub"
for _module_path in (HUB_DIR, HUB_DIR / "routes"):
    if str(_module_path) not in sys.path:
        sys.path.insert(0, str(_module_path))

SYNTHETIC_HTML = b"<html><title>Aster archive fixture</title><body>synthetic</body></html>"
SYNTHETIC_TEXT = b"Synthetic archive sidecar."
SYNTHETIC_URL = "https://directory.example.invalid/aster"
SYNTHETIC_INV = "cycle11synthetic"
SYNTHETIC_TARGET = "Aster Example"
SYNTHETIC_CAPTURED = "2026-01-02T03:04:05Z"


class _FakeResponse:
    status = 200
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


class Cycle11ArchiveVerificationTests(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory(prefix="xdptdr-cycle11-archive-")
        self.previous_data_dir = os.environ.get("HUB_DATA_DIR")
        self.data_dir = Path(self.tmpdir.name) / "hub-data"
        os.environ["HUB_DATA_DIR"] = str(self.data_dir)

        import vault
        import vault_timeline

        self.vault = importlib.reload(vault)
        self.timeline = importlib.reload(vault_timeline)
        self.vault.init_db()

    def tearDown(self):
        if self.previous_data_dir is None:
            os.environ.pop("HUB_DATA_DIR", None)
        else:
            os.environ["HUB_DATA_DIR"] = self.previous_data_dir
        self.tmpdir.cleanup()

    def _insert_archive(self, archive_id, *, content=SYNTHETIC_HTML, version=1, seal=""):
        relative_html = f"cycle11/{archive_id}.html"
        relative_text = f"cycle11/{archive_id}.txt"
        html_path = self.vault.ARCHIVES_DIR / relative_html
        text_path = self.vault.ARCHIVES_DIR / relative_text
        html_path.parent.mkdir(parents=True, exist_ok=True)
        html_path.write_bytes(content)
        text_path.write_bytes(SYNTHETIC_TEXT)
        digest = hashlib.sha256(content).hexdigest()
        conn = self.vault._connect()
        try:
            conn.execute(
                """INSERT INTO archives
                   (id, inv_id, target, url, title, sha256, vpn_ip, captured_at,
                    html_path, text_path, text_excerpt, size_bytes, archivebox_sent,
                    hmac_seal, screenshot_path, seal_version, text_sha256,
                    screenshot_sha256, source_snapshot_path)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, '', ?, '', '', '')""",
                (
                    archive_id, SYNTHETIC_INV, SYNTHETIC_TARGET, SYNTHETIC_URL,
                    f"Synthetic {archive_id}", digest, "synthetic-vpn", SYNTHETIC_CAPTURED,
                    relative_html, relative_text, "synthetic excerpt", len(content), seal, version,
                ),
            )
            conn.commit()
        finally:
            conn.close()
        return html_path, text_path

    def _insert_v1_signed_archive(self, archive_id):
        digest = hashlib.sha256(SYNTHETIC_HTML).hexdigest()
        seal = self.vault.compute_hmac_seal(digest, SYNTHETIC_CAPTURED, "synthetic-vpn", SYNTHETIC_TARGET)
        return self._insert_archive(archive_id, version=1, seal=seal)

    def _create_v2_archive(self):
        opener = _FakeOpener(SYNTHETIC_HTML)
        patchers = (
            mock.patch.object(self.vault, "_DIRECT_OPENER", opener),
            mock.patch.object(self.vault.url_security, "resolve_public_host", return_value=("93.184.216.34",)),
            mock.patch.object(self.timeline, "_render_via_headless", return_value=None),
            mock.patch.object(self.timeline, "_send_to_archivebox", return_value=False),
            mock.patch.object(self.timeline, "_run_webcheck_async", return_value=None),
        )
        for patcher in patchers:
            patcher.start()
            self.addCleanup(patcher.stop)
        result = self.vault.archive_url(
            SYNTHETIC_URL,
            title="Aster synthetic archive",
            inv_id=SYNTHETIC_INV,
            target=SYNTHETIC_TARGET,
            vpn_ip="synthetic-vpn",
            send_archivebox=False,
            run_webcheck_audit=False,
        )
        self.assertTrue(result.get("ok"), result)
        self.assertTrue(opener.calls)
        return result["archive"]["id"]

    def _row(self, archive_id):
        conn = self.vault._connect()
        try:
            row = conn.execute("SELECT * FROM archives WHERE id = ?", (archive_id,)).fetchone()
            self.assertIsNotNone(row, archive_id)
            return dict(row)
        finally:
            conn.close()

    def _update(self, archive_id, column, value):
        conn = self.vault._connect()
        try:
            conn.execute(f"UPDATE archives SET {column} = ? WHERE id = ?", (value, archive_id))
            conn.commit()
        finally:
            conn.close()

    def _assert_status(self, result, status, *, valid=False, tampered=False):
        self.assertEqual(result.get("verification_status"), status, result)
        self.assertIs(result.get("valid"), valid, result)
        self.assertIs(result.get("tampered"), tampered, result)

    def test_unsigned_v1_is_explicitly_unverified_and_verification_is_read_only(self):
        archive_id = "unsigned-v1"
        html_path, text_path = self._insert_archive(archive_id)
        before_row = self._row(archive_id)
        before_html = html_path.read_bytes()
        before_text = text_path.read_bytes()

        result = self.vault.verify_archive(archive_id)

        self._assert_status(result, "unsigned_legacy")
        self.assertTrue(result.get("sha256_match"))
        self.assertFalse(result.get("hmac_sealed"))
        self.assertFalse(result.get("metadata_sealed"))
        self.assertEqual(self._row(archive_id), before_row)
        self.assertEqual(html_path.read_bytes(), before_html)
        self.assertEqual(text_path.read_bytes(), before_text)

    def test_signed_v1_is_limited_to_its_legacy_content_scope(self):
        archive_id = "signed-v1"
        self._insert_v1_signed_archive(archive_id)
        result = self.vault.verify_archive(archive_id)

        self._assert_status(result, "legacy_content_only")
        self.assertTrue(result.get("hmac_match"))
        self.assertTrue(result.get("hmac_sealed"))
        self.assertFalse(result.get("metadata_sealed"))
        self.assertEqual(result.get("verification_scope"), "v1_content_and_legacy_fields")

        # v1 did not bind the archive URL/title/dossier/path/sidecar. Preserve its
        # scope and do not claim these metadata have been authenticated.
        self._update(archive_id, "title", "Changed after v1 seal")
        changed_metadata = self.vault.verify_archive(archive_id)
        self._assert_status(changed_metadata, "legacy_content_only")
        self.assertFalse(changed_metadata.get("metadata_sealed"))

    def test_signed_v1_content_or_hmac_mismatch_is_tampered(self):
        for change in ("content", "hmac"):
            with self.subTest(change=change):
                archive_id = f"signed-v1-{change}-tampered"
                html_path, _ = self._insert_v1_signed_archive(archive_id)
                if change == "content":
                    html_path.write_bytes(html_path.read_bytes() + b"tampered")
                else:
                    self._update(archive_id, "hmac_seal", "0" * 64)

                result = self.vault.verify_archive(archive_id)
                self._assert_status(result, "tampered", tampered=True)

    def test_valid_v2_archive_is_the_only_verified_state(self):
        archive_id = self._create_v2_archive()
        result = self.vault.verify_archive(archive_id)

        self._assert_status(result, "verified", valid=True)
        self.assertTrue(result.get("metadata_sealed"))
        self.assertTrue(result.get("hmac_match"))

    def test_v2_without_hmac_is_unverifiable_not_tampered(self):
        archive_id = self._create_v2_archive()
        self._update(archive_id, "hmac_seal", "")

        result = self.vault.verify_archive(archive_id)

        self._assert_status(result, "invalid")
        self.assertTrue(result.get("sha256_match"))
        self.assertTrue(result.get("text_sha256_match"))
        self.assertTrue(result.get("screenshot_sha256_match"))
        self.assertFalse(result.get("hmac_sealed"))

    def test_v2_content_hmac_sidecar_and_metadata_tampering_are_reported(self):
        for change in ("content", "hmac", "sidecar", "metadata"):
            with self.subTest(change=change):
                archive_id = self._create_v2_archive()
                row = self._row(archive_id)
                html_path = self.vault.ARCHIVES_DIR / row["html_path"]
                text_path = self.vault.ARCHIVES_DIR / row["text_path"]
                if change == "content":
                    html_path.write_bytes(html_path.read_bytes() + b"tampered")
                elif change == "hmac":
                    self._update(archive_id, "hmac_seal", "0" * 64)
                elif change == "sidecar":
                    text_path.write_bytes(text_path.read_bytes() + b"tampered")
                else:
                    self._update(archive_id, "title", "Changed after v2 seal")

                result = self.vault.verify_archive(archive_id)
                self._assert_status(result, "tampered", tampered=True)
                self.assertFalse(result.get("valid"))

    def test_unknown_and_malformed_seal_versions_fail_closed_without_exception(self):
        unknown_id = "unknown-version"
        self._insert_archive(unknown_id, version=47)
        unknown = self.vault.verify_archive(unknown_id)
        self._assert_status(unknown, "unsupported_version")

        malformed_id = "malformed-version"
        self._insert_archive(malformed_id, version="not-an-integer")
        malformed = self.vault.verify_archive(malformed_id)
        self._assert_status(malformed, "unsupported_version")

    def test_verify_all_exposes_separate_counts_for_each_verification_state(self):
        ids = {
            "verified": self._create_v2_archive(),
            "legacy_content_only": "batch-signed-v1",
            "unsigned_legacy": "batch-unsigned-v1",
            "tampered": self._create_v2_archive(),
            "unsupported_version": "batch-unsupported",
            "invalid": "batch-invalid",
        }
        self._insert_v1_signed_archive(ids["legacy_content_only"])
        self._insert_archive(ids["unsigned_legacy"])
        tampered_id = ids["tampered"]
        self._update(tampered_id, "hmac_seal", "f" * 64)
        self._insert_archive(ids["unsupported_version"], version=47)
        invalid_html_path, _ = self._insert_archive(ids["invalid"])
        invalid_html_path.unlink()

        result = self.vault.verify_all_archives(inv_id=SYNTHETIC_INV)

        self.assertTrue(result.get("ok"), result)
        self.assertEqual(result.get("total"), len(ids), result)
        by_id = {entry.get("archive_id"): entry for entry in result.get("results", [])}
        self.assertEqual(set(by_id), set(ids.values()))
        for expected_status, archive_id in ids.items():
            self.assertEqual(by_id[archive_id].get("verification_status"), expected_status, by_id[archive_id])
        for counter, expected in (
            ("verified", 1),
            ("legacy_content_only", 1),
            ("unsigned_legacy", 1),
            ("tampered", 1),
            ("unsupported_version", 1),
            ("invalid", 1),
        ):
            self.assertEqual(result.get(counter), expected, result)
        self.assertEqual(result.get("valid"), 1, result)

    def test_archive_verification_api_preserves_explicit_legacy_status(self):
        archive_id = "api-unsigned-v1"
        self._insert_archive(archive_id)
        import vault_routes

        captured = {}

        class Handler:
            def _send_json(self, payload, status=200):
                captured["payload"] = payload
                captured["status"] = status

        with mock.patch.object(vault_routes.A, "log_activity"):
            handled = vault_routes.handle_post(
                Handler(), SimpleNamespace(path=f"/api/archives/{archive_id}/verify"), {}, vault_routes.A
            )

        self.assertTrue(handled)
        self.assertEqual(captured["status"], 200)
        self._assert_status(captured["payload"], "unsigned_legacy")


class Cycle11ArchiveVerificationUITests(unittest.TestCase):
    def test_archive_status_presentation_and_batch_counts_in_javascript_vm(self):
        node = shutil.which("node")
        if not node:
            self.skipTest("Node.js is not installed")
        js_path = HUB_DIR / "static" / "js" / "03b-quick-tools.js"
        harness = r"""
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const source = fs.readFileSync(process.env.QUICK_TOOLS_JS, 'utf8');
const start = source.indexOf('const ARCHIVE_VERIFICATION_LABELS');
const end = source.indexOf('\nfunction runQuickWebCheck()', start);
assert.ok(start >= 0 && end > start, 'archive verification helpers and batch renderer must be present');
const fixtures = [
  [{verification_status:'verified', valid:true, hmac_sealed:true, title:'Verified fixture'}, 'verified', 'Vérifiée (v2)'],
  [{verification_status:'legacy_content_only', valid:false, hmac_sealed:true, verification_scope:'v1_content_and_legacy_fields', title:'Signed legacy fixture'}, 'legacy_content_only', 'Legacy v1 · portée limitée'],
  [{verification_status:'unsigned_legacy', valid:false, hmac_sealed:false, title:'Unsigned legacy fixture'}, 'unsigned_legacy', 'Legacy non scellée'],
  [{verification_status:'tampered', tampered:true, title:'Tampered fixture'}, 'tampered', 'Altération détectée'],
  [{verification_status:'unsupported_version', title:'Unsupported fixture'}, 'unsupported_version', 'Version non prise en charge'],
  [{verification_status:'invalid', title:'Invalid fixture'}, 'invalid', 'Vérification impossible'],
];
const modals = [];
const context = {
  document: {getElementById: () => ({value: 'synthetic-investigation'})},
  openInspectModal: (title, html) => modals.push({title, html}),
  api: async path => {
    assert.equal(path, '/api/archives/verify-all');
    return {ok:true, total:fixtures.length, results:fixtures.map(fixture => fixture[0])};
  },
  esc: value => String(value == null ? '' : value).replace(/&/g, '&amp;').replace(/</g, '&lt;'),
};
vm.runInNewContext(source.slice(start, end) +
  '\n;globalThis.helpers = {archiveVerificationStatus, archiveVerificationPresentation, archiveVerificationCounts, verifyAllArchives};', context);
const h = context.helpers;
for (const [result, status, label] of fixtures) {
  assert.equal(h.archiveVerificationStatus(result), status);
  assert.equal(h.archiveVerificationPresentation(result).label, label);
}
const counts = h.archiveVerificationCounts(fixtures.map(x => x[0]));
for (const status of ['verified','legacy_content_only','unsigned_legacy','tampered','unsupported_version','invalid']) {
  assert.equal(counts[status], 1, status);
}
assert.equal(h.archiveVerificationStatus({seal_version:1, sha256_match:true, hmac_sealed:false}), 'unsigned_legacy');
assert.equal(h.archiveVerificationStatus({seal_version:47}), 'unsupported_version');
h.verifyAllArchives().then(() => {
  const modal = modals.at(-1);
  assert.ok(modal, 'batch verification should render a results modal');
  const cards = [...modal.html.matchAll(/class="result-item archive-verification-card"/g)];
  assert.equal(cards.length, 6, 'all verification states should render as stacked result cards');
  assert.doesNotMatch(modal.html, /<table\b/, 'batch results should not use the cramped table layout');
  for (const [, , label] of fixtures) assert.ok(modal.html.includes(label), `missing card label: ${label}`);
  for (const [result] of fixtures) assert.ok(modal.html.includes(result.title), `missing archive title: ${result.title}`);
  assert.ok(modal.html.includes('HMAC v1 valide sur SHA-256'), 'signed legacy card should explain its limited proof');
  for (const counterText of [
    'Vérifiées v2 : 1',
    'HMAC v1, portée limitée : 1',
    'Legacy sans HMAC : 1',
    'Altérations constatées : 1',
    'Versions inconnues : 1',
    'Vérification impossible : 1',
  ]) assert.ok(modal.html.includes(counterText), `missing batch counter: ${counterText}`);
}).catch(error => { console.error(error); process.exitCode = 1; });
"""
        env = dict(os.environ, QUICK_TOOLS_JS=str(js_path))
        completed = subprocess.run(
            [node, "-e", harness], capture_output=True, text=True, env=env, check=False
        )
        self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)


if __name__ == "__main__":
    unittest.main()
