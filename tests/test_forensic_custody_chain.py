#!/usr/bin/env python3
"""
Plan d'amélioration §5/§6 — Sprint 6 : pipeline de preuve forensique scellée
(evidence_sealer.py, chaîne de garde append-only custody_chain.jsonl) et
routeur OPSEC (opsec_router.py).
"""

import hashlib
import importlib
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "containers", "hub")))


class TestForensicCustodyChain(unittest.TestCase):
    def setUp(self):
        self._tmpdir = tempfile.TemporaryDirectory()
        os.environ["HUB_DATA_DIR"] = self._tmpdir.name
        import vault
        import evidence_sealer
        import opsec_router
        importlib.reload(vault)
        importlib.reload(evidence_sealer)
        importlib.reload(opsec_router)
        self.vault = vault
        self.sealer = evidence_sealer
        self.opsec = opsec_router
        self.vault.init_db()
        self.tmp = Path(self._tmpdir.name)

    def tearDown(self):
        self._tmpdir.cleanup()

    def _fake_snapshot(self, url, content: bytes):
        snap_dir = self.tmp / "snapshots"
        snap_dir.mkdir(parents=True, exist_ok=True)
        import gzip
        path = snap_dir / (hashlib.sha256(url.encode()).hexdigest()[:16] + ".html.gz")
        path.write_bytes(gzip.compress(content))
        return {"ok": True, "json": {
            "ok": True, "path": str(path), "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
            "size_bytes": path.stat().st_size, "title": "Page test", "url": url,
        }}

    def test_seal_and_verify_chain(self):
        calls = []

        def fake_http(url, method="GET", data=None, timeout=30):
            calls.append(url)
            if url.endswith("/snapshot"):
                return self._fake_snapshot(data["url"], b"<html>preuve</html>")
            if url.endswith("/inspect-local"):
                return {"ok": True, "json": {"ok": True, "title": "Page test", "meta": {"author": "auteur"}}}
            return {"ok": False, "error": "inattendu"}

        r1 = self.sealer.seal_page_evidence("inv_f1", "https://example.org/a", target="example.org", vpn_ip="10.8.0.2", http_json_fn=fake_http)
        self.assertTrue(r1["ok"])
        self.assertEqual(r1["custody_entry"]["seq"], 1)
        self.assertEqual(r1["custody_entry"]["prev_hash"], self.sealer.GENESIS_HASH)
        self.assertIn("seal", r1["custody_entry"])
        self.assertEqual(len(r1["custody_entry"]["seal"]), 64)

        r2 = self.sealer.seal_page_evidence("inv_f1", "https://example.org/b", target="example.org", vpn_ip="10.8.0.2", http_json_fn=fake_http)
        self.assertTrue(r2["ok"])
        self.assertEqual(r2["custody_entry"]["seq"], 2)
        self.assertEqual(r2["custody_entry"]["prev_hash"], r1["custody_entry"]["hash"])

        chain_file = self.sealer.custody_chain_path("inv_f1")
        self.assertTrue(chain_file.exists())
        lines = chain_file.read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(lines), 2)

        verif = self.sealer.verify_custody_chain("inv_f1")
        self.assertTrue(verif["ok"], verif["errors"])
        self.assertEqual(verif["entries"], 2)
        self.assertEqual(verif["head_hash"], r2["custody_entry"]["hash"])

        # altération d'une entrée -> détection
        tampered = json.loads(lines[0])
        tampered["url"] = "https://evil.example/"
        chain_file.write_text(json.dumps(tampered) + "\n" + lines[1] + "\n", encoding="utf-8")
        verif2 = self.sealer.verify_custody_chain("inv_f1")
        self.assertFalse(verif2["ok"])
        self.assertTrue(verif2["errors"])

    def test_custody_entry_hash_and_genesis(self):
        entry = {"seq": 1, "prev_hash": self.sealer.GENESIS_HASH, "url": "https://x.fr", "sha256": "ab" * 32}
        h = self.sealer.compute_entry_hash(entry)
        entry["hash"] = h
        self.assertEqual(self.sealer.compute_entry_hash(entry), h)
        self.assertNotEqual(self.sealer.compute_entry_hash({**entry, "url": "https://y.fr"}), h)
        self.assertEqual(self.sealer.last_entry_hash("inv_inexistant"), self.sealer.GENESIS_HASH)

    def test_verifiable_export_embeds_manifest(self):
        import app
        importlib.reload(app)
        app.DATA_DIR = self.tmp
        app.INVESTIGATIONS_FILE = self.tmp / "investigations.json"
        app.save_investigations([{"id": "inv_f2", "target": "cible.fr", "created_at": "2026-01-01T00:00:00Z", "notes": ""}])
        self.sealer.seal_page_evidence(
            "inv_f2", "https://cible.fr/", target="cible.fr", vpn_ip="10.8.0.2",
            http_json_fn=lambda url, method="GET", data=None, timeout=30: self._fake_snapshot(data["url"], b"<html>x</html>") if url.endswith("/snapshot") else {"ok": True, "json": {"ok": True}},
        )
        out = self.sealer.build_verifiable_export("inv_f2", "json")
        self.assertTrue(out["ok"])
        payload = json.loads(Path(out["path"]).read_text(encoding="utf-8"))
        self.assertIn("custody_manifest", payload)
        self.assertEqual(payload["custody_manifest"]["custody_entries"], 1)
        self.assertTrue(payload["custody_manifest"]["custody_valid"])
        self.assertTrue(out["sha256"])

    def test_opsec_router_policy_and_fail_closed(self):
        self.assertEqual(self.opsec.classify_traffic("xyz.onion"), self.opsec.LEVEL_3_DARKWEB)
        r = self.opsec.ensure_route("xyz.onion", connector="darkweb_search")
        self.assertEqual(r["route"], "tor_socks5")
        self.assertTrue(r["fail_closed"])
        # fail-closed : si Tor est indisponible (sandbox sans Tor), la cible .onion est bloquée
        if not r["tor_available"]:
            self.assertFalse(r["ok"])
            self.assertTrue(r["blocked"])
        ok = self.opsec.set_policy("strict_tor")
        self.assertTrue(ok["ok"])
        self.assertEqual(self.opsec.get_policy(), "strict_tor")
        ok2 = self.opsec.set_policy("sentinel_dvpn", connector="socmint")
        self.assertTrue(ok2["ok"])
        self.assertEqual(self.opsec.get_policy("socmint"), "sentinel_dvpn")
        self.assertEqual(self.opsec.get_policy(), "strict_tor")
        bad = self.opsec.set_policy("nimpportequoi")
        self.assertFalse(bad["ok"])
        self.opsec.set_policy("hybrid")


if __name__ == "__main__":
    unittest.main()
