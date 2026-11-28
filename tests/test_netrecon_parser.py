#!/usr/bin/env python3
"""
LOT 8 — Tests : parsing du flux JSONL `httpx -json` (netrecon/jsonl.py),
normalisation en ConnectorResult et intégration hub (connectors/netrecon.py,
ingestion Coffre via connector_result.py + raw_extractor.py).
"""

import asyncio
import importlib
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
HUB_DIR = ROOT / "containers" / "hub"
NETRECON_DIR = ROOT / "containers" / "netrecon"
for p in (str(HUB_DIR), str(NETRECON_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)

import jsonl  # noqa: E402  (containers/netrecon, stdlib pur)

SAMPLE_JSONL = "\n".join([
    json.dumps({"url": "https://www.exemple.fr", "host": "www.exemple.fr", "status_code": 200, "title": "Accueil Exemple", "tech": ["Nginx", "WordPress"], "webserver": "nginx"}),
    json.dumps({"url": "https://api.exemple.fr/v1", "host": "api.exemple.fr", "status_code": 401, "title": "API", "tech": ["Express"], "content_length": 512, "body": "contact api@exemple.fr 8.8.8.8"}),
    "ligne-invalide{",
    json.dumps({"url": "https://www.exemple.fr/", "host": "www.exemple.fr", "status_code": 200, "title": "Accueil Exemple (doublon)"}),
    "",
])


class TestJsonlParser(unittest.TestCase):
    def test_parse_httpx_jsonl(self):
        objs = jsonl.parse_httpx_jsonl(SAMPLE_JSONL)
        self.assertEqual(len(objs), 3)  # la ligne invalide est ignorée
        self.assertEqual(objs[0]["host"], "www.exemple.fr")

    def test_to_connector_result(self):
        objs = jsonl.parse_httpx_jsonl(SAMPLE_JSONL)
        r = jsonl.to_connector_result(objs[0], domain="exemple.fr")
        self.assertEqual(r["connector"], "netrecon_httpx")
        self.assertFalse(r["requires_api_key"])
        self.assertEqual(r["observable_type"], "url")
        self.assertEqual(r["value"], "https://www.exemple.fr")
        self.assertIn("Nginx", r["snippet"])
        self.assertIn("HTTP 200", r["snippet"])
        self.assertEqual(r["confidence"], 0.9)
        self.assertEqual(r["provenance"]["source_name"], "subfinder+httpx (ProjectDiscovery, sources passives)")

    def test_normalize_dedup_and_entities(self):
        results = jsonl.normalize_jsonl_results(SAMPLE_JSONL, domain="exemple.fr")
        self.assertEqual(len(results), 2)  # doublon www.exemple.fr/ dédupliqué
        api = [r for r in results if "api.exemple.fr" in r["value"]][0]
        self.assertEqual(api["confidence"], 0.6)  # 401 -> confiance réduite
        ents = api["extracted_entities"]
        self.assertIn("api@exemple.fr", ents["emails"])
        self.assertIn("8.8.8.8", ents["ips"])


class TestNetreconHubIntegration(unittest.TestCase):
    def setUp(self):
        self._tmpdir = tempfile.TemporaryDirectory()
        os.environ["HUB_DATA_DIR"] = self._tmpdir.name
        import vault
        import connector_result
        import raw_extractor
        for mod in (vault, connector_result, raw_extractor):
            importlib.reload(mod)
        self.vault = vault
        self.connector_result = connector_result
        self.raw_extractor = raw_extractor
        self.vault.init_db()

    def tearDown(self):
        self._tmpdir.cleanup()

    def test_connector_result_valid_and_ingested(self):
        results = jsonl.normalize_jsonl_results(SAMPLE_JSONL, domain="exemple.fr")
        # chaque résultat netrecon est un ConnectorResult valide côté hub
        for r in results:
            norm = self.connector_result.normalize_connector_result(r)
            self.assertIsNotNone(norm, r)
            self.assertFalse(norm["requires_api_key"])
        ingest = self.connector_result.ingest_connector_results(results, inv_id="inv_nr", target="exemple.fr")
        self.assertEqual(ingest["ingested"], 2)
        self.assertEqual(ingest["stored"], 2)
        sr = self.vault.search_vault(query="api.exemple.fr", inv_id="inv_nr")
        self.assertGreaterEqual(len(sr["findings"]), 1)

    def test_raw_extractor_integration(self):
        # les résultats netrecon (URL + métadonnées + corps) nourrissent l'extracteur d'entités du hub
        results = jsonl.normalize_jsonl_results(SAMPLE_JSONL, domain="exemple.fr")
        api = [r for r in results if "api.exemple.fr" in r["value"]][0]
        objs = jsonl.parse_httpx_jsonl(SAMPLE_JSONL)
        body = next(o.get("body", "") for o in objs if o.get("host") == "api.exemple.fr")
        blob = f"{api['value']} {api['snippet']} {api['title']} {body}"
        ents = self.raw_extractor.extract_structured_entities(blob)
        types = {e["entity_type"] for e in ents}
        self.assertIn("type:email", types)
        values = {e["value_norm"] for e in ents}
        self.assertIn("api@exemple.fr", values)

    def test_netrecon_connector_plugin(self):
        import connectors.netrecon as nr
        importlib.reload(nr)
        fake_results = jsonl.normalize_jsonl_results(SAMPLE_JSONL, domain="exemple.fr")
        orig = nr._post_json
        nr._post_json = lambda url, payload, timeout=60.0: {"ok": True, "json": {"ok": True, "results": fake_results, "count": 2}}
        try:
            conn = nr.NetReconConnector()
            self.assertFalse(conn.requires_api_key)
            self.assertTrue(conn.supports("domain"))
            out = asyncio.run(conn.run("domain", "exemple.fr"))
            self.assertEqual(len(out), 2)
            self.assertEqual(out[0]["connector"], "netrecon_httpx")
        finally:
            nr._post_json = orig
        # service down -> liste vide, aucune exception
        nr._post_json = lambda url, payload, timeout=60.0: {"ok": False, "error": "down", "json": None}
        try:
            self.assertEqual(asyncio.run(nr.NetReconConnector().run("domain", "exemple.fr")), [])
        finally:
            nr._post_json = orig


if __name__ == "__main__":
    unittest.main()
