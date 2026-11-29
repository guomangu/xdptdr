#!/usr/bin/env python3
"""
LOT 2 — Tests : micro-service darkweb zéro clé API.
- Extraction .onion v3 stricte, entités (e-mails, PGP, BTC/XMR), dédup URL+SHA-256
- Contrat ConnectorResult (schéma, snippet 500 car.)
- Résilience moteurs (asyncio.gather return_exceptions=True)
- Routage hub -> service darkweb (zéro clé API, aucun blocage apikeys.py),
  cache keyless et repli (None) si le service est down.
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
DARKWEB_DIR = ROOT / "containers" / "darkweb"
for p in (str(HUB_DIR), str(DARKWEB_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)

import extractor  # noqa: E402  (containers/darkweb, stdlib pur)
import schemas  # noqa: E402
import engine_runner  # noqa: E402

ONION_V3 = "juhanurmihxlp77nkq76byazcldy2hlmovfu2epvl5ankdibsot4csyd.onion"
ONION_V2_LEGACY = "abcdefghijklmnop.onion"  # 16 car. -> obsolète, ignoré


class TestExtractor(unittest.TestCase):
    def test_onion_v3_strict(self):
        self.assertTrue(extractor.is_valid_onion_v3(ONION_V3))
        self.assertTrue(extractor.is_valid_onion_v3(f"http://{ONION_V3}/path?q=1"))
        self.assertFalse(extractor.is_valid_onion_v3(ONION_V2_LEGACY))
        self.assertFalse(extractor.is_valid_onion_v3("exemple.fr"))

    def test_extract_entities_full(self):
        text = (
            f"Contact admin@{ONION_V3} ou admin@exemple.fr — miroir http://{ONION_V3}/x — 8.8.8.8 — www.exemple.fr\n"
            "-----BEGIN PGP PUBLIC KEY BLOCK-----\nABCD ABCD ...\n-----END PGP PUBLIC KEY BLOCK-----\n"
            "BTC bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh XMR " + "4A" + "1" * 93 + "\n"
        )
        ents = extractor.extract_entities_from_text(text)
        self.assertIn(ONION_V3, ents["onions"])
        self.assertIn("admin@exemple.fr", ents["emails"])
        self.assertIn("8.8.8.8", ents["ips"])
        self.assertIn("www.exemple.fr", ents["domains"])
        self.assertIn("PGP_PUBLIC_KEY_BLOCK", ents["pgp_fingerprints"])
        self.assertTrue(any(a.startswith("bc1") for a in ents["crypto_addresses"]))
        self.assertTrue(any(a.startswith("4") and len(a) == 95 for a in ents["crypto_addresses"]))
        # v2 obsolète ignoré
        self.assertNotIn(ONION_V2_LEGACY, ents["onions"])

    def test_parse_search_page_and_dedupe(self):
        html = (
            f'<li class="result"><a href="http://{ONION_V3}/page">Service Alpha</a></li>'
            f'<li class="result"><a href="https://ahmia.fi/redirect?redirect_url=http%3A%2F%2F{ONION_V3}%2Fpage2">Beta</a></li>'
            f'<li class="result"><a href="http://{ONION_V2_LEGACY}/old">Obsolète v2</a></li>'
        )
        items = extractor.parse_search_page(html)
        urls = [i["url"] for i in items]
        self.assertIn(f"http://{ONION_V3}/page", urls)
        self.assertIn(f"http://{ONION_V3}/page2", urls)
        self.assertFalse(any("abcdefghijklmnop" in u for u in urls))
        self.assertEqual(items[0]["title"], "Service Alpha")

        store = extractor.DedupeStore()
        self.assertFalse(store.seen_url(f"HTTP://{ONION_V3.upper()}/page#fragment"))
        self.assertTrue(store.seen_url(f"http://{ONION_V3}/page"))
        self.assertFalse(store.seen_content(b"contenu A"))
        self.assertTrue(store.seen_content(b"contenu A"))


class TestConnectorResultSchema(unittest.TestCase):
    def test_make_and_validate(self):
        r = schemas.make_connector_result(
            connector="darkweb_ahmia", observable_type="onion", value=f"http://{ONION_V3}/",
            query="test", title="Titre", snippet="x" * 600, confidence=0.85,
            source_name="Ahmia", source_url="https://ahmia.fi/search/?q=test", via_tor=True,
        )
        ok, errors = schemas.validate_connector_result(r)
        self.assertTrue(ok, errors)
        self.assertEqual(len(r["snippet"]), 500)
        self.assertFalse(r["requires_api_key"])
        self.assertEqual(r["provenance"]["source_name"], "Ahmia")
        self.assertTrue(r["provenance"]["via_tor"])
        self.assertIn("onions", r["extracted_entities"])

    def test_validate_rejects_bad(self):
        ok, errors = schemas.validate_connector_result({"connector": "x"})
        self.assertFalse(ok)
        self.assertIn("value", errors)
        self.assertIn("observable_type", errors)

    def test_normalize_results_dedup(self):
        r1 = schemas.make_connector_result("darkweb_ahmia", "onion", f"http://{ONION_V3}/", query="q")
        r2 = schemas.make_connector_result("darkweb_ahmia", "onion", f"http://{ONION_V3}/", query="q")
        r3 = schemas.make_connector_result("darkweb_torch", "onion", f"http://{ONION_V3}/", query="q")
        out = schemas.normalize_results([r1, r2, r3, {"bad": 1}])
        self.assertEqual(len(out), 2)


class TestEngineRunnerResilience(unittest.TestCase):
    def test_gather_return_exceptions(self):
        async def run():
            async def ok_engine():
                return [schemas.make_connector_result("darkweb_ahmia", "onion", f"http://{ONION_V3}/", query="q")]

            async def dead_engine():
                raise ConnectionError("moteur hors ligne")

            out = await engine_runner.run_engines({"ahmia": ok_engine(), "torch": dead_engine()})
            self.assertTrue(out["ahmia"]["ok"])
            self.assertEqual(len(out["ahmia"]["results"]), 1)
            self.assertFalse(out["torch"]["ok"])
            self.assertIn("hors ligne", out["torch"]["error"])

        asyncio.run(run())

    def test_per_engine_timeout_does_not_cancel_fast_engines(self):
        async def run():
            async def fast_engine():
                return [schemas.make_connector_result("darkweb_ahmia", "onion", f"http://{ONION_V3}/hit", query="q")]

            async def hung_engine():
                await asyncio.sleep(2.0)
                return []

            out = await engine_runner.run_engines({"ahmia": fast_engine(), "tor66": hung_engine()}, timeout=0.15)
            self.assertTrue(out["ahmia"]["ok"])
            self.assertEqual(len(out["ahmia"]["results"]), 1)
            self.assertFalse(out["tor66"]["ok"])
            self.assertIn("TimeoutError", out["tor66"]["error"])

        asyncio.run(run())

    def test_parse_search_page_filters_ahmia_self_mirror_root(self):
        html = f'<a href="http://{ONION_V3}/">Ahmia Mirror</a><a href="http://{"a" * 56}.onion/post">Real Hit</a>'
        items = extractor.parse_search_page(html, source_url="https://ahmia.fi/search/?q=test")
        urls = [i["url"] for i in items]
        self.assertEqual(urls, [f"http://{'a' * 56}.onion/post"])


class TestHubDarkwebRouting(unittest.TestCase):
    def setUp(self):
        self._tmpdir = tempfile.TemporaryDirectory()
        os.environ["HUB_DATA_DIR"] = self._tmpdir.name
        import vault
        import connector_result
        import keyless_cache
        import darkweb
        for mod in (vault, connector_result, keyless_cache, darkweb):
            importlib.reload(mod)
        self.vault = vault
        self.connector_result = connector_result
        self.keyless_cache = keyless_cache
        self.darkweb = darkweb
        self.vault.init_db()
        keyless_cache._CACHE = None
        keyless_cache.CACHE_DB_PATH = Path(self._tmpdir.name) / "keyless_cache.db"

    def tearDown(self):
        self._tmpdir.cleanup()

    def test_no_apikey_blocking_in_hub_darkweb(self):
        src = (HUB_DIR / "darkweb.py").read_text(encoding="utf-8")
        self.assertNotIn("apikeys", src)
        r = schemas.make_connector_result("darkweb_ahmia", "onion", f"http://{ONION_V3}/", query="q")
        self.assertFalse(r["requires_api_key"])

    def test_normalize_and_ingest_with_sse(self):
        events = []
        stored_items = []

        def fake_store(inv_id, target, items):
            stored_items.extend(items)
            return len(items)

        results = [
            schemas.make_connector_result("darkweb_ahmia", "onion", f"http://{ONION_V3}/", query="q", via_tor=True),
            {"bad": "entry"},
        ]
        res = self.connector_result.ingest_connector_results(
            results, inv_id="inv_dw", target="q",
            store_fn=fake_store,
            sse_publish=lambda i, e, d: events.append((i, e, d)),
            sse_event="darkweb_hit",
        )
        self.assertTrue(res["ok"])
        self.assertEqual(res["ingested"], 1)
        self.assertEqual(res["invalid"], 1)
        self.assertEqual(res["stored"], 1)
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0][1], "darkweb_hit")
        self.assertEqual(events[0][2]["observable_type"], "onion")
        self.assertIn("darkweb", stored_items[0]["tags"])

    def test_search_darkweb_service_ok_then_cached_then_fallback(self):
        calls = {"n": 0}
        payload = {
            "ok": True, "query": "test", "count": 1,
            "engines": {"ahmia": {"ok": True, "results": [], "error": None}},
            "results": [schemas.make_connector_result("darkweb_ahmia", "onion", f"http://{ONION_V3}/", query="test")],
        }

        def fake_post_ok(url, body, timeout=None):
            calls["n"] += 1
            self.assertTrue(url.endswith("/search"))
            return {"ok": True, "status": 200, "json": payload}

        def fake_post_down(url, body, timeout=None):
            calls["n"] += 1
            return {"ok": False, "status": 0, "error": "connection refused", "json": None}

        events = []
        sse = lambda i, e, d: events.append(e)
        r1 = self.darkweb.search_darkweb_service("test", inv_id="inv_dw2", target="test", post_json=fake_post_ok, sse_publish=sse)
        self.assertIsNotNone(r1)
        self.assertTrue(r1["ok"])
        self.assertEqual(r1["mode"], "service")
        self.assertEqual(r1["findings_added"], 1)
        self.assertIn("darkweb_hit", events)
        # 2e appel : servi par le cache keyless (pas d'appel HTTP)
        r2 = self.darkweb.search_darkweb_service("test", inv_id="inv_dw2", target="test", post_json=fake_post_ok, sse_publish=sse)
        self.assertTrue(r2["cached"])
        self.assertEqual(calls["n"], 1)
        # Service down -> None (repli sur le mode passif local)
        r3 = self.darkweb.search_darkweb_service("autre requête", inv_id="inv_dw2", target="x", post_json=fake_post_down, force_refresh=True)
        self.assertIsNone(r3)
        # Le résultat a bien été stocké dans le coffre
        sr = self.vault.search_vault(query=ONION_V3[:20], inv_id="inv_dw2")
        self.assertGreaterEqual(len(sr["findings"]), 1)


if __name__ == "__main__":
    unittest.main()
