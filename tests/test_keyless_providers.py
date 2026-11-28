#!/usr/bin/env python3
"""
LOT 3 — Tests : collecteurs Clearnet Zero-Key (keyless_providers.py).
HTTP entièrement mocké (réponses JSON InternetDB, crt.sh, Wayback CDX, RIPEstat,
DoH Cloudflare, OTX) : aucun appel réseau réel, aucune clé API requise.
"""

import importlib
import json
import os
import sys
import tempfile
import unittest
import urllib.parse
from pathlib import Path

HUB_DIR = Path(__file__).resolve().parent.parent / "containers" / "hub"
if str(HUB_DIR) not in sys.path:
    sys.path.insert(0, str(HUB_DIR))


FAKE_DB = {
    "internetdb.shodan.io": {"ip": "1.2.3.4", "ports": [22, 443], "hostnames": ["ptr.exemple.fr"], "cpes": ["cpe:/a:openbsd:openssh"], "tags": ["ssh"], "vulns": ["CVE-2024-0001"]},
    "crt.sh": [
        {"name_value": "*.api.exemple.fr\nmail.exemple.fr", "not_before": "2024-01-10T00:00:00", "not_after": "2025-01-10T00:00:00", "issuer_name": "Let's Encrypt"},
    ],
    "web.archive.org": [
        ["urlkey", "timestamp", "original", "mimetype", "statuscode", "digest"],
        ["fr,exemple)/admin", "20240101120000", "https://exemple.fr/admin", "text/html", "200", "AAAA"],
        ["fr,exemple)/old", "20200101120000", "https://exemple.fr/old.pdf", "application/pdf", "200", "BBBB"],
    ],
    "stat.ripe.net/data/network-info": {"data": {"asn": "AS15169", "prefix": "1.2.3.0/24", "country": "FR", "resource": "1.2.3.4"}},
    "abuse-contact-finder": {"data": {"parameters": {"resource": "1.2.3.4"}, "abuse_contacts": ["abuse@exemple.fr"]}},
    "otx.alienvault.com": {"pulse_info": {"count": 3}, "reputation": 0, "base_indicator": {"indicator": "1.2.3.4"}},
}


def make_fake_http_get(fail_status_for=None):
    calls = []

    def fake_http_get(url, headers=None, timeout=8.0, max_bytes=350_000):
        calls.append(url)
        if fail_status_for and fail_status_for in url:
            return {"ok": False, "status": 403, "error": "HTTP 403", "text": ""}
        parsed = urllib.parse.urlparse(url)
        host = parsed.netloc
        if host == "cloudflare-dns.com":
            q = urllib.parse.parse_qs(parsed.query)
            rtype = (q.get("type") or ["A"])[0]
            answers = []
            if rtype == "A":
                answers = [{"name": "exemple.fr", "type": 1, "data": "1.2.3.4"}]
            elif rtype == "MX":
                answers = [{"name": "exemple.fr", "type": 15, "data": "10 mail.exemple.fr"}]
            elif rtype == "TXT":
                answers = [{"name": "exemple.fr", "type": 16, "data": "v=spf1 include:_spf.exemple.fr ~all"}]
            elif rtype == "NS":
                answers = [{"name": "exemple.fr", "type": 2, "data": "ns1.exemple.fr"}]
            return {"ok": True, "status": 200, "url": url, "text": json.dumps({"Status": 0, "Answer": answers})}
        for key, payload in FAKE_DB.items():
            if key in url:
                return {"ok": True, "status": 200, "url": url, "text": json.dumps(payload)}
        return {"ok": True, "status": 200, "url": url, "text": "{}"}

    fake_http_get.calls = calls
    return fake_http_get


class TestKeylessProviders(unittest.TestCase):
    def setUp(self):
        self._tmpdir = tempfile.TemporaryDirectory()
        os.environ["HUB_DATA_DIR"] = self._tmpdir.name
        import vault
        import connector_result
        import keyless_cache
        import keyless_providers
        for mod in (vault, connector_result, keyless_cache, keyless_providers):
            importlib.reload(mod)
        self.vault = vault
        self.keyless_cache = keyless_cache
        self.kp = keyless_providers
        self.vault.init_db()
        keyless_cache._CACHE = None
        keyless_cache.CACHE_DB_PATH = Path(self._tmpdir.name) / "keyless_cache.db"
        self.cache = keyless_cache.KeylessCache(db_path=keyless_cache.CACHE_DB_PATH)

    def tearDown(self):
        self._tmpdir.cleanup()

    def test_detect_observable(self):
        self.assertEqual(self.kp.detect_observable("1.2.3.4"), "ip")
        self.assertEqual(self.kp.detect_observable("exemple.fr"), "domain")
        self.assertEqual(self.kp.detect_observable("https://exemple.fr/x"), "url")
        self.assertEqual(self.kp.detect_observable("a@b.fr"), "email")
        self.assertEqual(self.kp.detect_observable("a" * 64), "hash")
        self.assertEqual(self.kp.detect_observable("@handle"), "username")

    def test_no_apikey_dependency(self):
        src = (HUB_DIR / "keyless_providers.py").read_text(encoding="utf-8")
        self.assertNotIn("apikeys", src)
        self.assertEqual(os.environ.get("OTX_API_KEY", ""), "")

    def test_enrich_ip_internetdb_ripestat_otx(self):
        fake = make_fake_http_get()
        res = self.kp.enrich_observable(
            "ip", "1.2.3.4", inv_id="inv_k", target="1.2.3.4",
            http_get=fake, cache=self.cache,
        )
        self.assertTrue(res["ok"])
        self.assertEqual(res["by_source"]["internetdb"]["count"], 2)  # ip + hostname PTR
        self.assertEqual(res["by_source"]["ripestat"]["count"], 2)    # ip (ASN) + abuse email
        self.assertEqual(res["by_source"]["otx"]["count"], 1)
        types = {(r["observable_type"], r["value"]) for r in res["results"]}
        self.assertIn(("ip", "1.2.3.4"), types)
        self.assertIn(("domain", "ptr.exemple.fr"), types)
        self.assertIn(("email", "abuse@exemple.fr"), types)
        self.assertGreater(res["findings_added"], 0)
        # persistance coffre
        sr = self.vault.search_vault(query="CVE-2024-0001", inv_id="inv_k")
        self.assertGreaterEqual(len(sr["findings"]), 1)
        # tous les résultats sont des ConnectorResult valides, requires_api_key=False
        for r in res["results"]:
            self.assertFalse(r["requires_api_key"])
            self.assertIn(r["observable_type"], ("onion", "domain", "ip", "url", "email", "username", "hash", "pgp_key"))

    def test_enrich_domain_crtsh_wayback_doh_and_cache(self):
        fake = make_fake_http_get()
        res = self.kp.enrich_observable("domain", "exemple.fr", inv_id="inv_d", target="exemple.fr", http_get=fake, cache=self.cache)
        self.assertTrue(res["ok"])
        values = {(r["observable_type"], r["value"]) for r in res["results"]}
        self.assertIn(("domain", "api.exemple.fr"), values)   # crt.sh
        self.assertIn(("domain", "mail.exemple.fr"), values)   # crt.sh
        self.assertIn(("url", "https://exemple.fr/admin"), values)  # wayback
        self.assertIn(("ip", "1.2.3.4"), values)               # DoH A
        self.assertIn(("domain", "mail.exemple.fr"), values)   # DoH MX (dédup)
        n_calls = len(fake.calls)
        self.assertGreater(n_calls, 0)
        # 2e appel : servi par le cache keyless -> aucun nouvel appel HTTP
        res2 = self.kp.enrich_observable("domain", "exemple.fr", inv_id="inv_d", target="exemple.fr", http_get=fake, cache=self.cache)
        self.assertEqual(len(fake.calls), n_calls)
        self.assertGreater(res2["count"], 0)

    def test_rate_limit_403_triggers_backoff(self):
        fake = make_fake_http_get(fail_status_for="internetdb.shodan.io")
        res = self.kp.enrich_observable("ip", "1.2.3.4", inv_id="inv_rl", target="1.2.3.4", http_get=fake, cache=self.cache, sources=["internetdb"])
        self.assertTrue(res["ok"])
        self.assertEqual(res["by_source"]["internetdb"]["count"], 0)  # 403 -> pas de résultat, pas d'exception
        rl = self.kp._handle_rate_limit_sync(403, "internetdb", "1.2.3.4")
        self.assertIsNotNone(rl)
        self.assertTrue(rl["rate_limited"])
        self.assertGreaterEqual(rl["delay"], 1.0)
        self.assertIsNone(self.kp._handle_rate_limit_sync(200, "internetdb", "1.2.3.4"))

    def test_otx_without_key_does_not_block(self):
        def fake_otx_401(url, headers=None, timeout=8.0, max_bytes=350_000):
            if "otx.alienvault.com" in url:
                self.assertNotIn("X-OTX-API-KEY", headers or {})
                return {"ok": False, "status": 401, "error": "HTTP 401", "text": ""}
            return {"ok": True, "status": 200, "url": url, "text": "{}"}

        res = self.kp.enrich_observable("ip", "9.9.9.9", inv_id="inv_otx", target="9.9.9.9", http_get=fake_otx_401, cache=self.cache, sources=["otx"])
        self.assertTrue(res["ok"])
        self.assertEqual(res["count"], 0)  # 401 sans clé -> aucun blocage

    def test_deep_sources_keyless_wrapper_contract(self):
        import deep_sources
        importlib.reload(deep_sources)
        fake = make_fake_http_get()
        import keyless_providers
        orig = keyless_providers.enrich_observable
        keyless_providers.enrich_observable = lambda *a, **k: orig(*a, http_get=fake, cache=self.cache, **{kk: vv for kk, vv in k.items() if kk != "http_get"})
        try:
            res = deep_sources.run_keyless_enrichment("domain", "exemple.fr", inv_id="inv_wrap", target="exemple.fr", sources=["doh"])
            self.assertTrue(res["ok"])
            self.assertGreater(res["count"], 0)
        finally:
            keyless_providers.enrich_observable = orig


if __name__ == "__main__":
    unittest.main()
