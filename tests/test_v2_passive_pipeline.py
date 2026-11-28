#!/usr/bin/env python3
"""
Spec V2 §3–§8 — Tests : collecte passive zero-key déterministe.
- Dorks SearXNG (§3.2), DoH TXT/SPF/jetons SaaS/MX (§5.2), circuit-breaker
  crt.sh -> certspotter (§5.1), RIPEstat prefix-overview + warning ASN (§5.4),
  RDAP (§5.5), registres légaux avec UA conforme (§8), Wayback CDX fichiers
  oubliés + diff institutionnelle (§4), pipeline keyless_net.passive_network_pipeline,
  socmint zero_touch + dhash/double hash/histogramme (§7), darkweb ETH/mmh3/PGP (§8).
HTTP entièrement mocké : aucun appel réseau réel.
"""

import importlib
import json
import os
import sys
import tempfile
import unittest
import urllib.parse
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
HUB_DIR = ROOT / "containers" / "hub"
SOCMINT_DIR = ROOT / "containers" / "socmint"
DARKWEB_DIR = ROOT / "containers" / "darkweb"
for p in (str(HUB_DIR), str(SOCMINT_DIR), str(DARKWEB_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)

PGP_FP = "0123456789ABCDEF0123456789ABCDEF01234567"
ETH_ADDR = "0x742d35Cc6634C0532925a3b844Bc454e4438f44e"
BTC_ADDR = "bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh"


def make_fake_http():
    """HTTP mocké déterministe couvrant toutes les sources V2 du pipeline."""
    calls = []

    def fake_http_get(url, headers=None, **kw):
        calls.append({"url": url, "headers": headers or {}})
        if "crt.sh" in url:
            return {"ok": False, "status": 503, "error": "HTTP 503", "text": ""}
        if "certspotter" in url:
            return {"ok": True, "status": 200, "url": url, "text": json.dumps([
                {"dns_names": ["api.exemple.fr", "mail.exemple.fr", "*.wild.exemple.fr"],
                 "not_before": "2024-01-01T00:00:00", "issuer": {"name": "Let's Encrypt R3"}},
            ])}
        if "cloudflare-dns.com" in url:
            q = urllib.parse.parse_qs(urllib.parse.urlparse(url).query)
            rtype = (q.get("type") or ["A"])[0]
            answers = []
            if rtype == "A":
                answers = [{"name": "exemple.fr", "type": 1, "data": "104.16.132.229"}]
            elif rtype == "AAAA":
                answers = [{"name": "exemple.fr", "type": 28, "data": "2606:4700::1"}]
            elif rtype == "TXT":
                answers = [{"name": "exemple.fr", "type": 16,
                            "data": "v=spf1 ip4:203.0.113.7 include:_spf.google.com ~all"},
                           {"name": "exemple.fr", "type": 16, "data": "google-site-verification=abc123XYZ"}]
            elif rtype == "MX":
                answers = [{"name": "exemple.fr", "type": 15, "data": "10 aspmx.l.google.com."}]
            return {"ok": True, "status": 200, "url": url, "text": json.dumps({"Status": 0, "Answer": answers})}
        if "web.archive.org" in url:
            lines = [
                ["urlkey", "timestamp", "original", "mimetype", "statuscode", "digest"],
                ["fr,exemple)/", "20240101120000", "https://exemple.fr/", "text/html", "200", "AA"],
                ["fr,exemple)/backup", "20230101120000", "https://exemple.fr/backup/dump.sql", "application/sql", "200", "BB"],
                ["fr,exemple)/old", "20200101120000", "https://exemple.fr/old/rapport-2020.pdf", "application/pdf", "200", "CC"],
                ["fr,exemple)/admin", "20220101120000", "https://exemple.fr/admin/login", "text/html", "200", "DD"],
            ]
            return {"ok": True, "status": 200, "url": url, "text": json.dumps(lines)}
        if "stat.ripe.net/data/prefix-overview" in url:
            return {"ok": True, "status": 200, "url": url, "text": json.dumps(
                {"data": {"asn": "AS13335", "holder": "CLOUDFLARENET, US", "prefix": "104.16.0.0/13",
                          "resource": "104.16.132.229"}})}
        if "rdap.org" in url:
            return {"ok": True, "status": 200, "url": url, "text": json.dumps({
                "entities": [{"roles": ["registrar"],
                              "vcardArray": ["vcard", [["fn", {}, "text", "Example Registrar SARL"]]]}],
                "events": [{"eventAction": "registration", "eventDate": "2010-05-05T00:00:00Z"},
                           {"eventAction": "expiration", "eventDate": "2030-05-05T00:00:00Z"}],
                "nameservers": [{"ldhName": "NS1.EXEMPLE.FR"}, {"ldhName": "NS2.EXEMPLE.FR"}],
            })}
        if "recherche-entreprises.api.gouv.fr" in url:
            return {"ok": True, "status": 200, "url": url, "text": json.dumps({"results": [{
                "nom_complet": "EXEMPLE SARL", "siren": "732829320",
                "siege": {"adresse": "1 rue de la Paix", "code_postal": "68000", "libelle_commune": "Colmar"},
                "dirigeants": [{"nom": "DUPONT", "prenoms": "Jean", "qualite": "President"}],
                "activite_principale": "62.01Z"}]})}
        if "127.0.0.1:8080" in url or "searxng" in url:
            return {"ok": True, "status": 200, "url": url, "text": json.dumps({"results": [
                {"url": "https://exemple.fr/rapport-2023.pdf", "title": "Rapport annuel 2023", "content": "bilan"},
                {"url": "https://exemple.fr/admin/config.php", "title": "Admin", "content": "portail"},
            ]})}
        return {"ok": True, "status": 200, "url": url, "text": "{}"}

    fake_http_get.calls = calls
    return fake_http_get


class V2PipelineTestBase(unittest.TestCase):
    def setUp(self):
        self._tmpdir = tempfile.TemporaryDirectory()
        os.environ["HUB_DATA_DIR"] = self._tmpdir.name
        import keyless_cache
        import keyless_providers
        import raw_extractor
        import warning_matcher
        import connector_result
        for mod in (keyless_cache, keyless_providers, raw_extractor, warning_matcher, connector_result):
            importlib.reload(mod)
        self.keyless_cache = keyless_cache
        self.kp = keyless_providers
        self.raw = raw_extractor
        self.cache = keyless_cache.KeylessCache(db_path=Path(self._tmpdir.name) / "keyless_cache.db")
        self.http = make_fake_http()

    def tearDown(self):
        self._tmpdir.cleanup()


class TestDorksAndSearXNG(V2PipelineTestBase):
    def test_build_dork_queries_par_type(self):
        qs = self.kp.build_dork_queries("domain", "exemple.fr")
        self.assertEqual(len(qs), 3)
        self.assertTrue(any("filetype:pdf" in q and "site:exemple.fr" in q for q in qs))
        qs_u = self.kp.build_dork_queries("username", "bob42")
        self.assertTrue(all('"bob42"' in q for q in qs_u))
        self.assertEqual(self.kp.build_dork_queries("person", ""), [])  # cible vide -> rien

    def test_query_searxng_dorks_via_json_local(self):
        res = self.kp.query_searxng_dorks("domain", "exemple.fr", searxng_url="http://127.0.0.1:8080",
                                          http_get=self.http, cache=self.cache)
        self.assertTrue(res)
        self.assertTrue(all(r["connector"] == "keyless_searxng_dorks" for r in res))
        values = {r["value"] for r in res}
        self.assertIn("https://exemple.fr/rapport-2023.pdf", values)
        self.assertTrue(any("format=json" in c["url"] for c in self.http.calls))


class TestDohTxtSpfTokens(V2PipelineTestBase):
    def test_parse_spf_record(self):
        p = self.kp.parse_spf_record("v=spf1 ip4:203.0.113.7 ip4:198.51.100.0/24 include:_spf.google.com -all")
        self.assertEqual(p["ips"], ["203.0.113.7", "198.51.100.0/24"])
        self.assertIn("_spf.google.com", p["includes"])
        self.assertIn("Google Workspace", p["providers"])
        self.assertEqual(p["all"], "-all")
        self.assertEqual(self.kp.parse_spf_record("pas un spf")["ips"], [])

    def test_extract_verification_tokens(self):
        toks = self.kp.extract_verification_tokens("x google-site-verification=abc123 y ms=ms98765 z")
        self.assertIn("google-site-verification=abc123", toks)
        self.assertIn("ms=ms98765", toks)

    def test_query_doh_txt_analysis_spf_tokens_mx(self):
        res = self.kp.query_doh_txt_analysis("exemple.fr", http_get=self.http, cache=self.cache)
        titles = " ".join(r["title"] for r in res)
        snippets = " ".join(r["snippet"] for r in res)
        self.assertIn("SPF", titles)
        self.assertIn("203.0.113.7", snippets)
        self.assertIn("Google Workspace", snippets)
        self.assertIn("Jetons", titles)
        self.assertIn("google-site-verification=abc123", snippets)
        mx = [r for r in res if r["value"].endswith("aspmx.l.google.com")]
        self.assertTrue(mx)
        self.assertIn("Google Workspace", mx[0]["snippet"])


class TestCtCircuitBreaker(V2PipelineTestBase):
    def test_crtsh_503_repli_certspotter(self):
        res = self.kp.query_crtsh("exemple.fr", http_get=self.http, cache=self.cache)
        self.assertTrue(res)
        self.assertTrue(all(r["connector"] == "keyless_certspotter" for r in res))
        values = {r["value"] for r in res}
        self.assertIn("api.exemple.fr", values)
        self.assertIn("mail.exemple.fr", values)
        self.assertNotIn("*.wild.exemple.fr", values)  # wildcard aplati
        self.assertIn("wild.exemple.fr", values)
        self.assertTrue(any("crt.sh" in c["url"] for c in self.http.calls))
        self.assertTrue(any("certspotter" in c["url"] for c in self.http.calls))

    def test_certspotter_direct(self):
        res = self.kp.query_certspotter("exemple.fr", http_get=self.http, cache=self.cache)
        self.assertTrue(any(r["value"] == "api.exemple.fr" for r in res))


class TestRipestatRdap(V2PipelineTestBase):
    def test_ripestat_prefix_warns_shared_asn(self):
        res = self.kp.query_ripestat_prefix("104.16.132.229", http_get=self.http, cache=self.cache)
        self.assertEqual(len(res), 1)
        r = res[0]
        self.assertEqual(r["value"], "AS13335")
        self.assertEqual(r["observable_type"], "asn")
        self.assertTrue(r["shared_infrastructure"])  # AS13335 dans warning_lists
        self.assertTrue(r["warning_reason"])
        self.assertEqual(self.kp.query_ripestat_prefix("pas-une-ip", http_get=self.http, cache=self.cache), [])

    def test_rdap_registrar_dates_ns(self):
        res = self.kp.query_rdap("exemple.fr", http_get=self.http, cache=self.cache)
        values = {r["value"] for r in res}
        self.assertIn("ns1.exemple.fr", values)
        reg = [r for r in res if "registrar" in r["title"].lower()]
        self.assertTrue(reg)
        self.assertEqual(reg[0]["value"], "example registrar sarl")
        main = next(r for r in res if r["value"] == "exemple.fr")
        self.assertIn("2010-05-05", main["snippet"])


class TestLegalRegistries(V2PipelineTestBase):
    def test_legal_ua_header_and_gouv_parse(self):
        res = self.kp.query_legal_registry("gouv_entreprises", "EXEMPLE SARL", http_get=self.http, cache=self.cache)
        self.assertTrue(res)
        r = res[0]
        self.assertEqual(r["observable_type"], "siren")
        self.assertEqual(r["value"], "732829320")
        self.assertIn("DUPONT", r["snippet"])
        legal_calls = [c for c in self.http.calls if "api.gouv.fr" in c["url"]]
        self.assertTrue(legal_calls)
        self.assertEqual(legal_calls[0]["headers"].get("User-Agent"), "xdptdr-osint-workbench/2.0")
        self.assertEqual(self.kp.LEGAL_UA, "xdptdr-osint-workbench/2.0")
        self.assertIn("gouv_entreprises", self.kp.LEGAL_REGISTRIES)

    def test_registre_inconnu_retourne_vide(self):
        self.assertEqual(self.kp.query_legal_registry("registre_inconnu", "X", http_get=self.http, cache=self.cache), [])
        self.assertEqual(self.kp.query_legal_registry("gleif", "", http_get=self.http, cache=self.cache), [])


class TestWaybackForgottenAndDiff(V2PipelineTestBase):
    def test_filter_forgotten_files(self):
        urls = [
            "https://exemple.fr/backup/dump.sql",
            "https://exemple.fr/old/rapport-2020.pdf",
            "https://exemple.fr/admin/login",
            "https://exemple.fr/.env",
            "https://exemple.fr/contact",
            "https://exemple.fr/",
        ]
        kept = self.raw.filter_forgotten_files(urls)
        self.assertIn("https://exemple.fr/backup/dump.sql", kept)
        self.assertIn("https://exemple.fr/old/rapport-2020.pdf", kept)
        self.assertIn("https://exemple.fr/admin/login", kept)
        self.assertIn("https://exemple.fr/.env", kept)
        self.assertNotIn("https://exemple.fr/contact", kept)
        self.assertNotIn("https://exemple.fr/", kept)

    def test_institutional_url(self):
        self.assertTrue(self.raw.is_institutional_url("https://exemple.fr/mentions-legales"))
        self.assertTrue(self.raw.is_institutional_url("https://exemple.fr/equipe"))
        self.assertFalse(self.raw.is_institutional_url("https://exemple.fr/blog/article-12"))

    def test_luhn_siren_siret(self):
        self.assertTrue(self.raw._luhn_ok("732829320"))   # SIREN valide
        self.assertFalse(self.raw._luhn_ok("123456789"))
        self.assertFalse(self.raw._luhn_ok("123"))         # trop court

    def test_diff_institutional_identity(self):
        old = "<html><body>Contact : contact@old.fr Tel 0612345678 SIREN 732829320 Dirigeant : Jean DUPONT</body></html>"
        new = "<html><body>Contact : info@new.fr SIREN 552100554 Dirigeant : Marie MARTIN</body></html>"
        d = self.raw.diff_institutional_identity(old, new)
        self.assertTrue(d["ok"])
        self.assertIn("info@new.fr", d["emails"]["added"])
        self.assertIn("contact@old.fr", d["emails"]["removed"])
        self.assertIn("552100554", d["siren"]["added"])
        self.assertIn("732829320", d["siren"]["removed"])
        self.assertTrue(d["owner_changed"])
        same = self.raw.diff_institutional_identity(old, old)
        self.assertFalse(same["owner_changed"])
        self.assertEqual(same["emails"]["added"], [])


class TestPassiveNetworkPipeline(V2PipelineTestBase):
    def test_pipeline_deterministe_complet(self):
        from connectors.keyless_net import passive_network_pipeline
        out = passive_network_pipeline("exemple.fr", http_get=self.http, cache=self.cache, inv_id="inv_p", target="exemple.fr")
        self.assertTrue(out["ok"])
        self.assertEqual(out["domain"], "exemple.fr")
        for step in ("ct_crtsh", "doh_records", "doh_txt_spf", "wayback_cdx", "rdap"):
            self.assertIn(step, out["steps"])
            self.assertTrue(out["steps"][step]["ok"], step)
        self.assertIn("ripestat_prefix:104.16.132.229", out["steps"])
        self.assertIn("wayback_forgotten_files", out["steps"])
        self.assertGreaterEqual(out["steps"]["wayback_forgotten_files"]["count"], 3)
        # dédup : count == len(results) et pas de doublon (type, value)
        self.assertEqual(out["count"], len(out["results"]))
        keys = [(r["observable_type"], str(r["value"]).lower()) for r in out["results"]]
        self.assertEqual(len(keys), len(set(keys)))
        values = {r["value"] for r in out["results"]}
        self.assertIn("api.exemple.fr", values)                    # CT via certspotter
        self.assertIn("104.16.132.229", values)                     # DoH A
        self.assertIn("AS13335", values)                            # RIPEstat prefix
        self.assertIn("https://exemple.fr/backup/dump.sql", values)  # fichier oublié
        # domaine invalide -> liste vide (pas d'exception)
        self.assertEqual(passive_network_pipeline("", http_get=self.http, cache=self.cache), [])


class TestSocmintZeroTouch(V2PipelineTestBase):
    def test_load_signatures_zero_touch_only(self):
        import signatures
        sites = signatures.load_signatures()
        self.assertGreater(len(sites), 20)
        for s in sites:
            self.assertTrue(signatures.is_zero_touch_safe(s))
        all_sites = signatures.load_signatures(zero_touch_only=False)
        self.assertGreaterEqual(len(all_sites), len(sites))

    def test_is_zero_touch_safe_filtre_urls_dangereuses(self):
        import signatures
        self.assertTrue(signatures.is_zero_touch_safe({"zero_touch": True, "url_template": "https://x.fr/u/{u}"}))
        self.assertFalse(signatures.is_zero_touch_safe({"zero_touch": True, "url_template": "https://x.fr/reset-password"}))
        self.assertFalse(signatures.is_zero_touch_safe({"zero_touch": True, "url_template": "https://x.fr/login/otp"}))
        self.assertFalse(signatures.is_zero_touch_safe({"url_template": "https://x.fr/u/{u}"}))  # flag absent
        self.assertFalse(signatures.is_zero_touch_safe("pas-un-dict"))

    def test_dhash_double_hash_histogramme(self):
        import signatures
        h1 = signatures.dhash64(b"\x01\x02\x03\x04" * 30)
        h2 = signatures.dhash64(b"\x01\x02\x03\x04" * 30)
        self.assertEqual(h1, h2)
        self.assertEqual(len(h1), 16)
        d = signatures.double_avatar_hash(b"avatar-bytes")
        self.assertEqual(len(d["sha256"]), 64)
        self.assertEqual(len(d["dhash64"]), 16)
        hist = signatures.hourly_histogram([f"2024-01-0{i}T09:15:00Z" for i in range(1, 7)])
        self.assertEqual(hist["total"], 6)
        self.assertEqual(hist["peak_hour_utc"], 9)
        self.assertIsNotNone(hist["estimated_tz_utc_offset"])
        empty = signatures.hourly_histogram([])
        self.assertEqual(empty["peak_hour_utc"], None)


class TestDarkwebArtifacts(V2PipelineTestBase):
    def test_extract_entities_eth_btc_pgp(self):
        import extractor
        onion56 = "a2" * 28 + ".onion"  # adresse v3 : 56 caractères base32
        text = (f"contact bob@onionmail.org PGP {PGP_FP} BTC {BTC_ADDR} ETH {ETH_ADDR} "
                f"site {onion56}")
        out = extractor.extract_entities_from_text(text)
        self.assertIn(ETH_ADDR, out["crypto_addresses"])
        self.assertIn(BTC_ADDR, out["crypto_addresses"])
        self.assertIn(PGP_FP, out["pgp_fingerprints"])
        self.assertTrue(out["onions"])
        self.assertIn("bob@onionmail.org", out["emails"])

    def test_favicon_mmh3_vecteur_connu(self):
        import extractor
        self.assertEqual(extractor.favicon_mmh3(b"test"), -1167338989)  # vecteur mmh3 signé
        self.assertEqual(extractor.murmur3_32(b"test"), extractor.murmur3_32(b"test"))  # déterministe
        # cohérence signe : version non signée = signé + 2^32 si >= 2^31
        h = extractor.murmur3_32(b"x" * 100)
        self.assertIn(extractor.favicon_mmh3(b"x" * 100), (h, h - 0x100000000))

    def test_verify_pgp_fingerprint_online_mock(self):
        import extractor
        fp = PGP_FP
        res = extractor.verify_pgp_fingerprint_online(fp, http_get=lambda url: {"ok": True, "status": 200, "text": "Search results"})
        self.assertTrue(res["ok"])
        self.assertTrue(res["found"])
        self.assertIn(fp, res["url"])
        bad = extractor.verify_pgp_fingerprint_online("ZZ-not-a-fp", http_get=lambda url: {"ok": True, "status": 200, "text": ""})
        self.assertFalse(bad["ok"])


if __name__ == "__main__":
    unittest.main()
