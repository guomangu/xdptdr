#!/usr/bin/env python3
"""
LOT 4 — Tests : moteur de signatures déclaratives socmint (signatures_lite.json).
- Correspondance exist/missing/ambiguous, extraction de champs de profil
- enum_username : concurrence limitée (Semaphore 10), option use_tor, callback streaming
- enum_email : passif sans envoi d'e-mail (Gravatar MD5, HKP PGP, DoH MX/TXT)
- ConnectorResult conforme, aucune clé API requise
"""

import asyncio
import json
import sys
import threading
import time
import unittest
from pathlib import Path

SOCMINT_DIR = Path(__file__).resolve().parent.parent / "containers" / "socmint"
if str(SOCMINT_DIR) not in sys.path:
    sys.path.insert(0, str(SOCMINT_DIR))

import signatures  # noqa: E402


class TestSignaturesLoading(unittest.TestCase):
    def test_load_signatures_lite(self):
        sites = signatures.load_signatures()
        self.assertGreater(len(sites), 20)
        self.assertLessEqual(len(sites), 300)
        for s in sites:
            self.assertIn("{account}", s.get("url_template", ""))
            self.assertIn(str(s.get("method", "GET")).upper(), ("GET", "HEAD"))
            self.assertFalse(s.get("requires_api_key", False))

    def test_match_signature(self):
        sig = {"exist_status": 200, "exist_regex": "og:title", "missing_regex": "Not Found"}
        self.assertTrue(signatures.match_signature(sig, 200, "<meta property='og:title' content='X'>"))
        self.assertFalse(signatures.match_signature(sig, 200, "404 Not Found page"))
        self.assertFalse(signatures.match_signature(sig, 404, ""))
        self.assertIsNone(signatures.match_signature(sig, 403, "captcha"))
        sig_head = {"exist_status": 200, "missing_status": 404}
        self.assertTrue(signatures.match_signature(sig_head, 200, ""))
        self.assertFalse(signatures.match_signature(sig_head, 404, ""))

    def test_extract_profile_fields(self):
        html = """
        <html><head>
          <title>Alice @ Dev</title>
          <meta property="og:description" content="Développeuse OSINT" />
          <meta property="og:image" content="https://cdn.exemple.fr/alice.png" />
        </head><body>
          <link rel="me" href="https://github.com/alice" />
          <link rel="me noopener" href="https://mastodon.social/@alice" />
        </body></html>
        """
        fields = signatures.extract_profile_fields(html, ["title", "description", "avatar", "links"])
        self.assertIn("Alice", fields["title"])
        self.assertEqual(fields["description"], "Développeuse OSINT")
        self.assertTrue(fields["avatar"].endswith("alice.png"))
        self.assertIn("https://github.com/alice", fields["links"])
        self.assertIn("https://mastodon.social/@alice", fields["links"])


def _fake_probe_factory(confirm_substrings=("github.com", "reddit.com"), use_tor_log=None, concurrency_tracker=None):
    def fake_probe(url, method="GET", use_tor=False):
        if use_tor_log is not None:
            use_tor_log.append(use_tor)
        if concurrency_tracker is not None:
            with concurrency_tracker["lock"]:
                concurrency_tracker["cur"] += 1
                concurrency_tracker["max"] = max(concurrency_tracker["max"], concurrency_tracker["cur"])
            time.sleep(0.03)
            with concurrency_tracker["lock"]:
                concurrency_tracker["cur"] -= 1
        if any(s in url for s in confirm_substrings):
            return {"status": 200, "body": "<html><head><title>Profil</title><meta property='og:title' content='Profil'>total_karma bio: alice@exemple.fr site perso alice.fr</head></html>"}
        return {"status": 404, "body": "Not Found"}
    return fake_probe


class TestEnumUsername(unittest.TestCase):
    def test_enum_username_confirmed_and_connector_result(self):
        seen_tor = []
        cb_hits = []

        async def run():
            return await signatures.enum_username(
                "@alice_dev", use_tor=True, max_concurrent=10,
                probe_fn=_fake_probe_factory(use_tor_log=seen_tor),
                callback=lambda r: cb_hits.append(r),
            )

        results = asyncio.run(run())
        self.assertEqual(len(results), 2)  # github.com + reddit.com confirmés
        for r in results:
            self.assertEqual(r["connector"], "socmint_signatures_lite")
            self.assertFalse(r["requires_api_key"])
            self.assertEqual(r["observable_type"], "url")
            self.assertIn("alice_dev", r["value"])
            self.assertIn("emails", r["extracted_entities"])
            self.assertIn("alice@exemple.fr", r["extracted_entities"]["emails"])
            self.assertTrue(r["provenance"]["via_tor"])
        self.assertEqual(len(cb_hits), 2)  # streaming callback
        self.assertTrue(all(seen_tor))     # option use_tor propagée à la sonde

    def test_enum_username_semaphore_limit(self):
        tracker = {"lock": threading.Lock(), "cur": 0, "max": 0}
        sites = [{"name": f"Site{i}", "url_template": f"https://site{i}.example/{{account}}", "method": "GET", "exist_status": 200, "exist_regex": "ok"} for i in range(12)]

        def probe(url, method="GET", use_tor=False):
            with tracker["lock"]:
                tracker["cur"] += 1
                tracker["max"] = max(tracker["max"], tracker["cur"])
            time.sleep(0.05)
            with tracker["lock"]:
                tracker["cur"] -= 1
            return {"status": 200, "body": "ok profile"}

        async def run():
            return await signatures.enum_username("alice", signatures=sites, max_concurrent=4, probe_fn=probe)

        results = asyncio.run(run())
        self.assertEqual(len(results), 12)
        self.assertLessEqual(tracker["max"], 4)
        self.assertGreaterEqual(tracker["max"], 2)  # bien parallélisé

    def test_enum_username_resilience_probe_down(self):
        def probe_down(url, method="GET", use_tor=False):
            return None  # site hors ligne

        async def run():
            return await signatures.enum_username("bob", signatures=signatures.load_signatures()[:5], probe_fn=probe_down)

        self.assertEqual(asyncio.run(run()), [])


class TestEnumEmail(unittest.TestCase):
    def test_enum_email_passive_no_key(self):
        def fake_probe(url, method="GET", use_tor=False):
            if "gravatar.com" in url and url.endswith(".json"):
                return {"status": 200, "body": json.dumps({"entry": [{"profileUrl": "https://gravatar.com/alice"}]})}
            if "keys.openpgp.org" in url:
                return {"status": 200, "body": "info:1:1\nuid:Alice <alice@exemple.fr>\n"}
            if "cloudflare-dns.com" in url and "type=MX" in url:
                return {"status": 200, "body": json.dumps({"Answer": [{"data": "10 mail.exemple.fr"}]})}
            if "cloudflare-dns.com" in url and "type=TXT" in url:
                return {"status": 200, "body": json.dumps({"Answer": [{"data": "v=spf1 -all"}]})}
            return {"status": 404, "body": ""}

        hits = []

        async def run():
            return await signatures.enum_email("alice@exemple.fr", probe_fn=fake_probe, callback=lambda r: hits.append(r))

        results = asyncio.run(run())
        types = {(r["observable_type"], r["value"]) for r in results}
        self.assertIn(("email", "alice@exemple.fr"), types)   # Gravatar + HKP
        self.assertIn(("domain", "exemple.fr"), types)          # DoH MX/TXT
        for r in results:
            self.assertFalse(r["requires_api_key"])
            self.assertEqual(r["connector"], "socmint_enum_email")
        self.assertGreaterEqual(len(hits), 3)

    def test_enum_email_invalid(self):
        async def run():
            return await signatures.enum_email("pas-un-email", probe_fn=lambda *a, **k: None)
        self.assertEqual(asyncio.run(run()), [])


if __name__ == "__main__":
    unittest.main()
