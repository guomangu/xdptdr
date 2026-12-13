#!/usr/bin/env python3
"""Tests d'intégration Coffre SQLite, dHash Hamming & HMAC-SHA256 — containers/hub/vault.py."""

import importlib
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "containers", "hub")))


class TestVaultIntegrity(unittest.TestCase):
    def setUp(self):
        self._tmpdir = tempfile.TemporaryDirectory()
        os.environ["HUB_DATA_DIR"] = self._tmpdir.name
        import vault
        importlib.reload(vault)
        self.vault = vault
        self.vault.init_db()

    def tearDown(self):
        self._tmpdir.cleanup()

    def test_idempotent_migrations_and_fts_tags(self):
        self.vault.init_db()  # 2e appel idempotent
        n = self.vault.store_findings("inv_t1", "exemple.fr", [
            {"source": "searxng", "title": "Rapport annuel", "url": "https://exemple.fr/docs/rapport.pdf", "value": "https://exemple.fr/docs/rapport.pdf", "snippet": "Bilan 2026"},
            {"source": "searxng", "title": "Contact", "url": "https://exemple.fr/contact", "value": "contact@exemple.fr", "snippet": "E-mail officiel"},
        ])
        self.assertEqual(n, 2)
        sr = self.vault.search_vault(query="rapport", inv_id="inv_t1", tags="type:document_pdf")
        self.assertEqual(len(sr["findings"]), 1)

    def test_dhash_hamming_and_shares_avatar_relation(self):
        self.assertEqual(self.vault.hamming_distance_hex("a4f19c083b72e105", "a4f19c083b72e105"), 0)
        self.assertEqual(self.vault.hamming_distance_hex("a4f19c083b72e105", "a4f19c083b72e104"), 1)
        self.vault.store_findings("inv_av", "exemple.fr", [
            {"source": "gravatar", "title": "Avatar 1", "url": "https://exemple.fr/a1.png", "value": "a1", "avatar_dhash": "a4f19c083b72e105"},
            {"source": "socmint-maigret", "title": "Avatar 2", "url": "https://github.com/u1", "value": "u1", "avatar_dhash": "a4f19c083b72e104"},
        ])
        graph = self.vault.get_graph_data(inv_id="inv_av")
        rel_types = [e["relation_type"] for e in graph["edges"]]
        self.assertIn("SHARES_AVATAR", rel_types)

    def test_call_cache_and_hmac_seal(self):
        # Cache global explicite; un scope omis reste en échec fermé.
        self.assertIsNone(self.vault.get_cached_call("searxng", "hello", "general", ""))
        self.vault.put_cached_call("searxng", {"ok": True, "count": 1, "results": [{"title": "Hi"}]}, 1, "hello", "general", "", inv_id="")
        self.assertIsNone(self.vault.get_cached_call("searxng", "HELLO", "general", ""))
        hit = self.vault.get_cached_call("searxng", "HELLO", "general", "", inv_id="")
        self.assertTrue(hit and hit["cached"])

        seal = self.vault.seal_export_content(b"rapport osint test", vpn_ip="192.0.2.8", target="directory.example.invalid")
        self.assertEqual(len(seal["sha256"]), 64)
        self.assertEqual(len(seal["hmac_seal"]), 64)
        self.assertIn("HMAC-SEAL", seal["block"])


if __name__ == "__main__":
    unittest.main()
