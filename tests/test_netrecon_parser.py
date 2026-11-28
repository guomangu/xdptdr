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


def _load_netrecon_worker():
    import importlib.util
    spec = importlib.util.spec_from_file_location("netrecon_worker", NETRECON_DIR / "worker.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestNetreconBuildAndCommands(unittest.TestCase):
    """Régression build LOT 8 : go install @latest exige Go >= 1.26 -> toolchain + versions épinglées."""

    def test_containerfile_pinned_modern_go_no_latest(self):
        cf = (NETRECON_DIR / "Containerfile").read_text(encoding="utf-8")
        self.assertRegex(cf, r"golang:1\.(2[7-9]|[3-9]\d)-alpine")  # toolchain récente (go.mod outils >= 1.26)
        self.assertIn("SUBFINDER_VERSION=v", cf)
        self.assertIn("HTTPX_VERSION=v", cf)
        self.assertIn("CGO_ENABLED=0", cf)  # binaires statiques
        self.assertNotIn("@latest", cf)     # build reproductible
        self.assertIn("go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@${SUBFINDER_VERSION}", cf)
        self.assertIn("go install github.com/projectdiscovery/httpx/cmd/httpx@${HTTPX_VERSION}", cf)

    def test_recon_domain_pipeline_uses_duc_and_json(self):
        nr_worker = _load_netrecon_worker()
        captured = []

        async def fake_run(cmd, timeout, stdin_data=None):
            captured.append(list(cmd))
            if "-o" in cmd:  # subfinder : écrit le fichier de sous-domaines
                Path(cmd[cmd.index("-o") + 1]).write_text("www.exemple.fr\napi.exemple.fr\n")
                return ""
            return SAMPLE_JSONL  # httpx : flux JSONL

        orig = nr_worker._run
        nr_worker._run = fake_run
        try:
            res = asyncio.run(nr_worker.recon_domain("exemple.fr", max_hosts=10))
        finally:
            nr_worker._run = orig
        self.assertTrue(res["ok"])
        self.assertEqual(res["subdomains"], 2)
        self.assertEqual(res["count"], 2)
        sub_cmd, httpx_cmd = captured[0], captured[1]
        self.assertIn("-duc", sub_cmd)          # pas de télémétrie ProjectDiscovery
        self.assertIn("exemple.fr", sub_cmd)
        self.assertIn("-duc", httpx_cmd)
        self.assertIn("-json", httpx_cmd)
        self.assertIn("-silent", sub_cmd)

    def test_recon_domain_invalid(self):
        nr_worker = _load_netrecon_worker()
        res = asyncio.run(nr_worker.recon_domain("pas un domaine!!"))
        self.assertFalse(res["ok"])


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
