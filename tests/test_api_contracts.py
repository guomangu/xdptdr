#!/usr/bin/env python3
"""Tests de contrats API & Passerelle MCP — containers/hub/app.py & mcp_server.py."""

import importlib
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "containers", "hub")))


class TestApiContracts(unittest.TestCase):
    def setUp(self):
        self._tmpdir = tempfile.TemporaryDirectory()
        os.environ["HUB_DATA_DIR"] = self._tmpdir.name
        import vault
        import app
        import mcp_server
        importlib.reload(vault)
        importlib.reload(app)
        self.vault = vault
        self.app = app
        self.mcp = mcp_server
        self.vault.init_db()

    def tearDown(self):
        self._tmpdir.cleanup()

    def test_identity_centric_pivot_extraction_never_searches_generic_site_alone(self):
        nodes = [
            {"id": "1", "family": "family:direct", "confidence": 0.95, "source": "searxng",
             "title": "Guillaume Anguenot (@ganguenot) — chez AgenceWeb68",
             "url": "https://site-tiers.fr/u/12345", "value": "https://site-tiers.fr/u/12345",
             "snippet": "Contact g.anguenot@agenceweb68.fr"},
            {"id": "2", "family": "family:direct", "confidence": 0.92, "source": "searxng",
             "title": "Guillaume Anguenot - LinkedIn",
             "url": "https://fr.linkedin.com/in/guillaume-anguenot-378737176", "value": "https://fr.linkedin.com/in/guillaume-anguenot-378737176",
             "snippet": "Développeur Web Colmar"},
        ]
        cands = self.app.extract_pivot_candidates(nodes, "guillaume anguenot 1998 developpeur web colmar", set())
        pairs = {(c["type"], c["entity"]) for c in cands}
        self.assertIn(("email", "g.anguenot@agenceweb68.fr"), pairs)
        self.assertIn(("username", "ganguenot"), pairs)
        self.assertIn(("org_context", "AgenceWeb68"), pairs)
        self.assertIn(("site_scoped", "site-tiers.fr"), pairs)
        self.assertFalse(any(c["entity"] == "linkedin.com" for c in cands))

    def test_mcp_gateway_tools_list_and_get_tree(self):
        res_list = self.app.dispatch_mcp({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        tools = [t["name"] for t in res_list["result"]["tools"]]
        for expected in ("osint_search_vault", "osint_get_tree", "osint_investigate", "osint_archive_url", "osint_get_correlations", "osint_vpn_rotate"):
            self.assertIn(expected, tools)

        self.vault.store_findings("inv_mcp", "exemple.fr", [
            {"source": "searxng", "title": "Site officiel", "url": "https://exemple.fr/", "value": "https://exemple.fr/"},
        ])
        res_tree = self.app.dispatch_mcp({
            "jsonrpc": "2.0", "id": 2, "method": "tools/call",
            "params": {"name": "osint_get_tree", "arguments": {"inv_id": "inv_mcp"}},
        })
        self.assertFalse(res_tree["result"]["isError"])
        payload = json.loads(res_tree["result"]["content"][0]["text"])
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["stats"]["total_findings"], 1)


if __name__ == "__main__":
    unittest.main()
