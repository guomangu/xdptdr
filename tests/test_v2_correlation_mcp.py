#!/usr/bin/env python3
"""
Spec V2 §10 — Tests : corrélation déterministe par artefact
(CORRELATED_BY_ARTIFACT, vault_correlator §10.1) et propagation MCP
"validated-only" par défaut (app.dispatch_mcp §10.2, bypass include_unvalidated).
"""

import importlib
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "containers", "hub")))

PGP_FP = "0123456789ABCDEF0123456789ABCDEF01234567"
ETH_ADDR = "0x742d35Cc6634C0532925a3b844Bc454e4438f44e"


class V2CorrelationTestBase(unittest.TestCase):
    def setUp(self):
        self._tmpdir = tempfile.TemporaryDirectory()
        os.environ["HUB_DATA_DIR"] = self._tmpdir.name
        import keyless_cache
        import sse_bus
        import warning_matcher
        import vault
        import vault_correlator
        import triage_service
        import app
        for mod in (keyless_cache, sse_bus, warning_matcher, vault, vault_correlator, triage_service, app):
            importlib.reload(mod)
        self.sse_bus = sse_bus
        self.vault = vault
        self.correlator = vault_correlator
        self.triage = triage_service
        self.app = app
        self.vault.init_db()
        self.triage._archive_source_async = lambda *a, **k: None
        self.triage._network_pipeline_async = lambda *a, **k: None

    def tearDown(self):
        self._tmpdir.cleanup()

    def mcp_call(self, name, arguments, req_id=1):
        return self.app.dispatch_mcp({
            "jsonrpc": "2.0", "id": req_id, "method": "tools/call",
            "params": {"name": name, "arguments": arguments},
        })

    @staticmethod
    def mcp_payload(res):
        return json.loads(res["result"]["content"][0]["text"])

    @staticmethod
    def collect_leaves(nodes):
        leaves = []
        for nd in nodes or []:
            leaves.extend(nd.get("leaves") or [])
            leaves.extend(V2CorrelationTestBase.collect_leaves(nd.get("children")))
        return leaves


class TestArtifactKeys(V2CorrelationTestBase):
    def test_extract_artifact_keys(self):
        f = {
            "value": ETH_ADDR,
            "url": "https://a.example/p1",
            "title": f"PGP {PGP_FP}",
            "snippet": '<link rel="me" href="https://b.example/p2">',
            "favicon_mmh3": "123456789",
            "avatar_dhash": "00ff00ff00ff00ff",
        }
        keys = self.correlator.extract_artifact_keys(f)
        self.assertIn(PGP_FP, keys["pgp_fps"])
        self.assertIn(ETH_ADDR, keys["crypto"])
        self.assertIn("https://b.example/p2", keys["rel_me"])
        self.assertEqual(keys["favicon_mmh3"], "123456789")
        self.assertEqual(keys["dhash"], "00ff00ff00ff00ff")

    def test_artifact_match_rules(self):
        am = self.correlator._artifact_match
        k1 = {"pgp_fps": {PGP_FP}, "crypto": set(), "dhash": "", "favicon_mmh3": "", "rel_me": set()}
        k2 = {"pgp_fps": {PGP_FP}, "crypto": set(), "dhash": "", "favicon_mmh3": "", "rel_me": set()}
        rule, ev, conf = am(k1, k2)
        self.assertEqual(rule, "pgp_fingerprint")
        self.assertEqual(conf, 0.99)
        # adresse crypto identique
        c1 = {"pgp_fps": set(), "crypto": {ETH_ADDR}, "dhash": "", "favicon_mmh3": "", "rel_me": set()}
        rule, _, conf = am(c1, dict(c1))
        self.assertEqual((rule, conf), ("crypto_address", 0.99))
        # favicon non générique -> corrélation ; favicon par défaut -> aucune
        f1 = {"pgp_fps": set(), "crypto": set(), "dhash": "", "favicon_mmh3": "998877", "rel_me": set()}
        rule, _, conf = am(f1, dict(f1))
        self.assertEqual((rule, conf), ("favicon_mmh3", 0.90))
        d1 = {"pgp_fps": set(), "crypto": set(), "dhash": "", "favicon_mmh3": "-247388890", "rel_me": set()}
        rule, _, conf = am(d1, dict(d1))
        self.assertIsNone(rule)
        # dhash proche (dH=1 <= 4)
        h1 = {"pgp_fps": set(), "crypto": set(), "dhash": "0000000000000000", "favicon_mmh3": "", "rel_me": set()}
        h2 = {"pgp_fps": set(), "crypto": set(), "dhash": "0000000000000001", "favicon_mmh3": "", "rel_me": set()}
        rule, _, conf = am(h1, h2)
        self.assertEqual((rule, conf), ("avatar_dhash", 0.95))
        # rel=me bidirectionnel
        r1 = {"pgp_fps": set(), "crypto": set(), "dhash": "", "favicon_mmh3": "", "rel_me": {"https://a.example/p1"}}
        r2 = {"pgp_fps": set(), "crypto": set(), "dhash": "", "favicon_mmh3": "", "rel_me": {"https://b.example/p2"}}
        rule, _, conf = am(r1, r2, other_url="https://a.example/p1", new_url="https://b.example/p2")
        self.assertEqual((rule, conf), ("rel_me_bidirectional", 0.92))
        # rien en commun
        empty = {"pgp_fps": set(), "crypto": set(), "dhash": "", "favicon_mmh3": "", "rel_me": set()}
        rule, _, conf = am(empty, empty)
        self.assertIsNone(rule)

    def test_find_artifact_correlations_cree_aretes_bidirectionnelles(self):
        inv = "inv_corr"
        self.vault.store_findings(inv, "alice", [
            {"source": "searxng", "title": "Clé PGP publiée", "value": "https://keys.example/alice",
             "url": "https://keys.example/alice", "snippet": f"fingerprint {PGP_FP}"},
        ])
        existing = self.vault.search_vault(query="", inv_id=inv, limit=50)["findings"]
        fid_a = existing[0]["id"]
        new_finding = {"id": "fnew", "value": "https://autre.example/key", "snippet": f"meme empreinte {PGP_FP}"}
        corr = self.correlator.find_artifact_correlations(inv, new_finding)
        self.assertEqual(len(corr), 1)
        self.assertEqual(corr[0]["finding_id"], fid_a)
        self.assertEqual(corr[0]["rule"], "pgp_fingerprint")
        self.assertEqual(corr[0]["edge"], self.correlator.CORRELATED_BY_ARTIFACT)
        self.assertGreaterEqual(corr[0]["confidence"], 0.99)
        with self.vault._DB_LOCK:
            conn = self.vault._connect()
            try:
                rows = conn.execute(
                    "SELECT src_finding_id, dst_finding_id, relation_type, confidence FROM relations WHERE inv_id = ?",
                    (inv,),
                ).fetchall()
            finally:
                conn.close()
        types = {r["relation_type"] for r in rows}
        self.assertIn(self.correlator.CORRELATED_BY_ARTIFACT, types)
        pairs = {(r["src_finding_id"], r["dst_finding_id"]) for r in rows if r["relation_type"] == self.correlator.CORRELATED_BY_ARTIFACT}
        self.assertIn(("fnew", fid_a), pairs)
        self.assertIn((fid_a, "fnew"), pairs)  # bidirectionnel

    def test_find_artifact_correlations_sans_artefact_retourne_vide(self):
        inv = "inv_corr2"
        self.vault.store_findings(inv, "bob", [
            {"source": "searxng", "title": "Page", "value": "https://exemple.fr/bob", "url": "https://exemple.fr/bob"},
        ])
        corr = self.correlator.find_artifact_correlations(inv, {"id": "x", "value": "https://exemple.fr/autre"})
        self.assertEqual(corr, [])
        self.assertEqual(self.correlator.find_artifact_correlations("", {"value": "x"}), [])


class TestMcpValidatedOnly(V2CorrelationTestBase):
    def _store_one(self, inv):
        self.vault.store_findings(inv, "exemple.fr", [
            {"source": "searxng", "title": "Site officiel", "url": "https://exemple.fr/", "value": "https://exemple.fr/"},
        ])
        return self.vault.search_vault(query="", inv_id=inv, limit=50)["findings"][0]["id"]

    def test_search_vault_filtre_par_defaut_et_garde_stats(self):
        inv = "inv_mcp1"
        fid = self._store_one(inv)
        res = self.mcp_call("osint_search_vault", {"query": ""})
        payload = self.mcp_payload(res)
        self.assertTrue(payload["validated_only"])
        self.assertEqual(payload["findings"], [])          # non validé -> filtré
        self.assertEqual(payload["total_findings"], 1)      # stats globales conservées
        # bypass explicite
        res2 = self.mcp_call("osint_search_vault", {"query": "", "include_unvalidated": True}, req_id=2)
        payload2 = self.mcp_payload(res2)
        self.assertEqual(len(payload2["findings"]), 1)
        # après validation -> visible par défaut
        self.assertTrue(self.triage.set_triage(inv, fid, "validated")["ok"])
        res3 = self.mcp_call("osint_search_vault", {"query": ""}, req_id=3)
        payload3 = self.mcp_payload(res3)
        self.assertEqual(len(payload3["findings"]), 1)
        self.assertEqual(payload3["findings"][0]["id"], fid)

    def test_get_tree_filtre_feuilles_mais_garde_stats(self):
        inv = "inv_mcp2"
        fid = self._store_one(inv)
        res = self.mcp_call("osint_get_tree", {"inv_id": inv})
        payload = self.mcp_payload(res)
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["stats"]["total_findings"], 1)   # contrat historique conservé
        self.assertTrue(payload["validated_only"])
        self.assertEqual(self.collect_leaves(payload["tree"]), [])  # feuille non validée masquée
        # validation -> la feuille réapparaît
        self.assertTrue(self.triage.set_triage(inv, fid, "validated")["ok"])
        res2 = self.mcp_call("osint_get_tree", {"inv_id": inv}, req_id=2)
        payload2 = self.mcp_payload(res2)
        leaves = self.collect_leaves(payload2["tree"])
        self.assertEqual(len(leaves), 1)
        self.assertEqual(leaves[0]["id"], fid)
        # bypass include_unvalidated
        self.vault.store_findings(inv, "exemple.fr", [
            {"source": "searxng", "title": "Autre page", "url": "https://exemple.fr/autre", "value": "https://exemple.fr/autre"},
        ])
        res3 = self.mcp_call("osint_get_tree", {"inv_id": inv}, req_id=3)
        p3 = self.mcp_payload(res3)
        self.assertEqual(self.collect_leaves(p3["tree"]) and len(self.collect_leaves(p3["tree"])), 1)
        res4 = self.mcp_call("osint_get_tree", {"inv_id": inv, "include_unvalidated": True}, req_id=4)
        p4 = self.mcp_payload(res4)
        self.assertEqual(len(self.collect_leaves(p4["tree"])), 2)


if __name__ == "__main__":
    unittest.main()
