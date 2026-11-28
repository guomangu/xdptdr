#!/usr/bin/env python3
"""
Suite de tests unitaires V2 :
  - V2.1 : Parseurs Deep Web (SSH .keys, PGP HKP, crt.sh, Wayback CDX)
  - V2.2 : Dark Web (validation .onion v3, parseur Ahmia, garde-fou opt-in actif)
  - V2.3 : Chrono-OSINT (created/updated/closed, CO_CREATED_WITH, MIGRATED_TO, CONFLICTS_WITH, profil circadien)
  - V2.4 : Telegram Web (t.me/s/)
  - V2.5 : Normalisation téléphonique E.164, rel="me", external_uid
  - V2.6 : Arbitrage humain CONFLICTS_WITH (confirm_homonym & force_merge) & outil MCP osint_explain_investigation
"""

import base64
import importlib
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "containers", "hub")))

import darkweb
import deep_sources
import taxonomy
import tree_engine
import webcheck


class TestChronoAndDeepSources(unittest.TestCase):
    def setUp(self):
        self._tmpdir = tempfile.TemporaryDirectory()
        os.environ["HUB_DATA_DIR"] = self._tmpdir.name
        import vault
        import app
        importlib.reload(vault)
        importlib.reload(app)
        self.vault = vault
        self.app = app
        self.vault.init_db()

    def tearDown(self):
        self._tmpdir.cleanup()

    # --- V2.5 : Normalisation téléphonique E.164 & rel="me" / external_uid ---
    def test_phone_e164_normalization_and_target_spec(self):
        res = taxonomy.normalize_phone_e164("06 12 34 56 78", default_country="FR")
        self.assertTrue(res["ok"])
        self.assertEqual(res["e164"], "+33612345678")
        self.assertEqual(res["country_iso"], "FR")
        self.assertIn("06.12.34.56.78", res["search_variants"])
        self.assertIn('"+33612345678"', res["boolean_query"])

        spec = taxonomy.parse_target_spec("06 12 34 56 78")
        self.assertEqual(spec["kind"], "phone")
        self.assertEqual(spec["core_entity"], "+33612345678")
        queries = self.app.build_osint_queries("06 12 34 56 78")
        self.assertEqual(len(queries), 1)
        self.assertIn("+33612345678", queries[0])

    def test_webcheck_rel_me_and_external_uid(self):
        sample_html = """
        <html>
          <head>
            <meta name="twitter:creator:id" content="123456789" />
            <link rel="me" href="https://mastodon.social/@jdupont" />
          </head>
          <body>
            <a rel="noopener me" href="https://github.com/jdupont">GitHub</a>
            <div data-user-id="987654321">Profil</div>
          </body>
        </html>
        """
        links = webcheck.extract_rel_me_links(sample_html, base_url="https://jdupont.fr")
        self.assertIn("https://mastodon.social/@jdupont", links)
        self.assertIn("https://github.com/jdupont", links)

        uids = webcheck.extract_external_uids(sample_html, host="jdupont.fr")
        uid_vals = {u["uid"] for u in uids}
        self.assertIn("123456789", uid_vals)
        self.assertIn("987654321", uid_vals)

        findings = webcheck.webcheck_to_findings({
            "ok": True,
            "url": "https://jdupont.fr",
            "host": "jdupont.fr",
            "tls": {"ok": True, "san": ["blog.jdupont.fr"], "notBefore": "Mar 15 10:00:00 2024 GMT", "notAfter": "Jun 15 10:00:00 2024 GMT"},
            "http": {"headers": {}},
            "technologies": [],
            "analytics_ids": [],
            "rel_me_links": links,
            "external_uids": uids,
            "security_txt": {},
        })
        rel_types = {f["relation_type"] for f in findings}
        self.assertIn("VERIFIED_LINK", rel_types)
        self.assertIn("SAME_PLATFORM_UID", rel_types)

    # --- V2.1 & V2.4 : Parseurs Deep Web ---
    def test_deep_sources_parsers(self):
        # 1. SSH .keys
        blob = base64.b64encode(b"fake-ed25519-key-material-001").decode("ascii")
        ssh_keys = deep_sources.parse_ssh_keys_text(f"ssh-ed25519 {blob} user@host\n# comment\n")
        self.assertEqual(len(ssh_keys), 1)
        self.assertTrue(ssh_keys[0]["fingerprint"].startswith("SHA256:"))

        # 2. PGP HKP machine-readable
        hkp_raw = (
            "info:1:1\n"
            "pub:ABCDEF1234567890ABCDEF1234567890ABCDEF12:1:4096:1700000000:1800000000:\n"
            "uid:Jean%20Dupont%20%3Cjean.dupont%40exemple.fr%3E:1700000000::\n"
        )
        pgp_keys = deep_sources.parse_hkp_index(hkp_raw)
        self.assertEqual(len(pgp_keys), 1)
        self.assertEqual(pgp_keys[0]["emails"], ["jean.dupont@exemple.fr"])
        self.assertTrue(pgp_keys[0]["created_at_ext"].startswith("2023-11-14"))
        self.assertTrue(pgp_keys[0]["closed_at_ext"].startswith("2027-01-15"))

        # 3. crt.sh
        crt_subs = deep_sources.parse_crtsh_entries([
            {"name_value": "*.api.exemple.fr\nmail.exemple.fr", "not_before": "2024-01-10T00:00:00", "not_after": "2024-04-10T00:00:00"},
            {"name_value": "unrelated.other.org", "not_before": "2024-01-10T00:00:00", "not_after": "2024-04-10T00:00:00"},
        ], domain="exemple.fr")
        sub_names = {s["subdomain"] for s in crt_subs}
        self.assertEqual(sub_names, {"api.exemple.fr", "mail.exemple.fr"})

        # 4. Wayback CDX
        wb = deep_sources.parse_wayback_cdx([
            ["urlkey", "timestamp", "original", "mimetype", "statuscode", "digest", "length"],
            ["fr,exemple)/cv", "20200501120000", "https://exemple.fr/cv", "text/html", "200", "AAA", "1024"],
            ["fr,exemple)/cv", "20230915183000", "https://exemple.fr/cv", "text/html", "200", "BBB", "2048"],
        ], url="https://exemple.fr/cv", is_dead=True)
        self.assertEqual(wb["first_seen"], "2020-05-01T12:00:00Z")
        self.assertEqual(wb["last_seen"], "2023-09-15T18:30:00Z")
        self.assertEqual(wb["closed_at_ext"], "2023-09-15T18:30:00Z")

        # 5. Telegram t.me/s/
        tg_html = """
        <div class="tgme_channel_info_header_title"><span>Canal Tech Jean</span></div>
        <div class="tgme_channel_info_description">Veille dev &amp; OSINT</div>
        <time datetime="2023-02-10T09:15:00+00:00"></time>
        <time datetime="2025-11-20T14:40:00+00:00"></time>
        """
        tg = deep_sources.parse_telegram_html(tg_html, "jeandupont_dev")
        self.assertTrue(tg["exists"])
        self.assertEqual(tg["title"], "Canal Tech Jean")
        self.assertEqual(tg["created_at_ext"], "2023-02-10T09:15:00Z")
        self.assertEqual(tg["updated_at_ext"], "2025-11-20T14:40:00Z")

    # --- V2.2 : Dark Web (.onion v3, Ahmia parser & opt-in guardrail) ---
    def test_darkweb_onion_validation_ahmia_and_optin_guardrail(self):
        v3_host = "a" * 56 + ".onion"
        v3_url = f"http://{v3_host}/thread/42"
        self.assertTrue(darkweb.is_valid_onion_v3_url(v3_url))
        self.assertFalse(darkweb.is_valid_onion_v3_url("http://shortv2onion1234.onion/"))
        self.assertFalse(darkweb.is_valid_onion_v3_url("https://exemple.fr/"))

        ahmia_html = f"""
        <ul>
          <li class="result">
            <h4><a href="/search/redirect?redirect_url={v3_url}">Forum OSINT Archive</a></h4>
            <p>Discussion mentionnant exemple.fr</p>
            <cite>{v3_host}/thread/42</cite>
          </li>
          <li class="result">
            <h4><a href="http://invalid.onion">Invalide</a></h4>
            <p>Doit être filtré</p>
          </li>
        </ul>
        """
        parsed = darkweb.parse_ahmia_html(ahmia_html)
        self.assertEqual(len(parsed), 1)
        self.assertEqual(parsed[0]["url"], v3_url)

        # Garde-fou mode actif opt-in obligatoire
        blocked = darkweb.fetch_onion_active(v3_url, allow_onion_fetch=False)
        self.assertFalse(blocked["ok"])
        self.assertIn("allow_onion_fetch=true", blocked["error"])

    # --- V2.3 : Chrono-OSINT (CO_CREATED_WITH, MIGRATED_TO, CONFLICTS_WITH, Profil circadien) ---
    def test_chrono_osint_lifecycle_and_circadian_profile(self):
        self.assertEqual(tree_engine.normalize_timestamp_utc("20220315142210"), "2022-03-15T14:22:10Z")
        self.assertEqual(tree_engine.normalize_timestamp_utc("Mar 15 14:22:10 2024 GMT"), "2024-03-15T14:22:10Z")

        spec = taxonomy.parse_target_spec("Jean Dupont 1998 developpeur")
        findings = [
            {
                "id": "f_gh",
                "title": "GitHub Jean Dupont",
                "value": "jdupont",
                "url": "https://github.com/jdupont",
                "family": "family:direct",
                "anchor_score": 0.95,
                "created_at_ext": "2022-03-01T10:00:00Z",
                "updated_at_ext": "2024-05-10T14:00:00Z",
            },
            {
                "id": "f_dom",
                "title": "Domaine jdupont.fr Jean Dupont",
                "value": "jdupont.fr",
                "url": "https://jdupont.fr",
                "family": "family:direct",
                "anchor_score": 0.92,
                "created_at_ext": "2022-03-04T15:00:00Z",
                "updated_at_ext": "2024-05-12T16:00:00Z",
            },
            {
                "id": "f_old_blog",
                "title": "Ancien blog Jean Dupont",
                "value": "blog.jdupont.net",
                "url": "https://blog.jdupont.net",
                "family": "family:ecosystem",
                "anchor_score": 0.80,
                "created_at_ext": "2018-01-10T11:00:00Z",
                "closed_at_ext": "2022-02-15T09:00:00Z",
            },
            {
                "id": "f_anach",
                "title": "Directeur Jean Dupont (2006)",
                "value": "jean dupont",
                "url": "https://societe.com/jean-dupont",
                "family": "family:homonym",
                "anchor_score": 0.70,
                "created_at_ext": "2006-06-01T08:00:00Z",
            },
        ]
        rels = tree_engine.correlate_temporal_lifecycle(findings, target_spec=spec)
        rel_types = {r["relation_type"] for r in rels}
        self.assertIn("CO_CREATED_WITH", rel_types)
        self.assertIn("MIGRATED_TO", rel_types)
        self.assertIn("CONFLICTS_WITH", rel_types)

        prof = tree_engine.compute_temporal_profile(findings)
        self.assertGreaterEqual(prof["samples"], 4)
        self.assertIsNotNone(prof["sleep_window_utc"])
        self.assertIsNotNone(prof["estimated_utc_offset"])

    # --- V2.3 & V2.6 : Vault SSH/PGP/UID correlation, Conflict Arbitration & MCP Explain ---
    def test_vault_crypto_pivots_conflict_arbitration_and_mcp_explain(self):
        inv_id = "inv_v2_test"
        self.vault.store_findings(inv_id, "Jean Dupont 1998", [
            {
                "source": "git_keys",
                "title": "Clé SSH GitHub",
                "value": "SHA256:abcdef1234567890abcdef",
                "url": "https://github.com/jdupont.keys",
                "data_type": "type:ssh_key",
                "external_uid": "github:4242",
                "created_at_ext": "2022-03-01T10:00:00Z",
            },
            {
                "source": "git_keys",
                "title": "Clé SSH GitLab",
                "value": "SHA256:abcdef1234567890abcdef",
                "url": "https://gitlab.com/jdupont.keys",
                "data_type": "type:ssh_key",
                "created_at_ext": "2022-03-03T11:00:00Z",
            },
            {
                "source": "searxng",
                "title": "Jean Dupont 1998 developpeur",
                "value": "https://jdupont.fr",
                "url": "https://jdupont.fr",
                "snippet": "Jean Dupont né en 1998",
                "created_at_ext": "2022-03-02T12:00:00Z",
            },
            {
                "source": "searxng",
                "title": "Jean Dupont directeur 2006",
                "value": "https://societe.com/jd",
                "url": "https://societe.com/jd",
                "snippet": "Jean Dupont entreprise",
                "created_at_ext": "2006-05-01T09:00:00Z",
            },
        ])
        self.vault.reclassify_investigation(inv_id=inv_id)
        graph = self.vault.get_graph_data(inv_id=inv_id)
        rel_types = {e["relation_type"] for e in graph["edges"]}
        self.assertIn("SHARES_SSH_KEY", rel_types)
        self.assertIn("CONFLICTS_WITH", rel_types)

        conflicts = self.vault.get_conflicts(inv_id=inv_id)
        self.assertTrue(len(conflicts) >= 1)
        c0 = conflicts[0]

        # 1. Arbitrage confirm_homonym
        res_confirm = self.vault.resolve_conflict(inv_id, c0["src_id"], c0["dst_id"], action="confirm_homonym")
        self.assertTrue(res_confirm["ok"])
        conflicts_after = self.vault.get_conflicts(inv_id=inv_id)
        self.assertTrue(any(c["resolved"] for c in conflicts_after))

        # 2. Outil MCP osint_explain_investigation
        mcp_resp = self.app.dispatch_mcp({
            "jsonrpc": "2.0",
            "id": 42,
            "method": "tools/call",
            "params": {"name": "osint_explain_investigation", "arguments": {"inv_id": inv_id}},
        })
        self.assertIn("result", mcp_resp)
        self.assertFalse(mcp_resp["result"]["isError"])
        explained = json.loads(mcp_resp["result"]["content"][0]["text"])
        self.assertTrue(explained["ok"])
        self.assertIn("chronology", explained)
        self.assertIn("key_pivots", explained)
        self.assertIn("SHA256:abcdef1234567890abcdef", explained["key_pivots"]["ssh_keys"])

        # 3. Arbitrage force_merge
        res_merge = self.vault.resolve_conflict(inv_id, c0["src_id"], c0["dst_id"], action="force_merge")
        self.assertTrue(res_merge["ok"])
        self.assertEqual(len(self.vault.get_conflicts(inv_id=inv_id)), 0)


if __name__ == "__main__":
    unittest.main()
