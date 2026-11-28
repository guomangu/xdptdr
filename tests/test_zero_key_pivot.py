#!/usr/bin/env python3
"""
LOT 7 — Tests : playbook `zero_key_auto_pivot` (règles déterministes, garde-fou
profondeur max 3 + dédup) et score de confiance agrégé C = 1 - prod(1 - c_i)
dans vault_correlator.
"""

import importlib
import os
import sys
import tempfile
import unittest
from pathlib import Path

HUB_DIR = Path(__file__).resolve().parent.parent / "containers" / "hub"
if str(HUB_DIR) not in sys.path:
    sys.path.insert(0, str(HUB_DIR))

import pivot_playbooks  # noqa: E402
import vault_correlator  # noqa: E402


def _cr(otype, value, entities=None):
    return {
        "connector": "test", "requires_api_key": False, "query": value,
        "observable_type": otype, "value": value, "title": None, "snippet": "",
        "confidence": 0.8,
        "provenance": {"source_name": "test", "source_url": "", "via_tor": False, "collected_at": "2026-01-01T00:00:00Z"},
        "extracted_entities": entities or {"onions": [], "emails": [], "domains": [], "ips": [], "pgp_fingerprints": [], "crypto_addresses": []},
    }


class TestZeroKeyPivotPlan(unittest.TestCase):
    def test_rules_by_type(self):
        p_user = pivot_playbooks.plan_zero_key_auto_pivot("type:username", "@alice_dev")
        self.assertEqual(p_user["actions"], ["socmint:enum_username", "darkweb:search"])
        self.assertEqual(p_user["entity_norm"], "alice_dev")

        p_mail = pivot_playbooks.plan_zero_key_auto_pivot("type:email", "alice@pro-corp.fr")
        self.assertEqual(p_mail["actions"], ["socmint:enum_email", "darkweb:search"])

        p_dom = pivot_playbooks.plan_zero_key_auto_pivot("type:domain", "pro-corp.fr")
        self.assertEqual(p_dom["actions"], ["keyless:crtsh", "keyless:wayback", "keyless:doh"])

        p_ip = pivot_playbooks.plan_zero_key_auto_pivot("type:ip", "1.2.3.4")
        self.assertEqual(p_ip["actions"], ["keyless:internetdb", "keyless:ripestat", "keyless:otx"])

        p_onion = pivot_playbooks.plan_zero_key_auto_pivot("onion", "juhanurmihxlp77nkq76byazcldy2hlmovfu2epvl5ankdibsot4csyd.onion")
        self.assertEqual(p_onion["entity_type"], "type:onion")
        self.assertEqual(p_onion["actions"], ["darkweb:search"])

    def test_guards_max_depth_and_dedup(self):
        p = pivot_playbooks.plan_zero_key_auto_pivot("type:domain", "exemple.fr", depth=4)
        self.assertTrue(p["skipped"])
        self.assertIn("max_depth", p["skip_reason"])
        seen = {("type:domain", "exemple.fr")}
        p2 = pivot_playbooks.plan_zero_key_auto_pivot("type:domain", "https://www.exemple.fr/x", depth=1, seen=seen)
        self.assertTrue(p2["skipped"])
        self.assertEqual(p2["skip_reason"], "already_seen")
        p3 = pivot_playbooks.plan_zero_key_auto_pivot("type:domain", "", depth=1)
        self.assertEqual(p3["skip_reason"], "empty_entity")

    def test_email_webmail_generic_no_domain_pivot(self):
        # webmail générique : pas d'action keyless (pas de pivot domaine bruyant)
        p = pivot_playbooks.plan_zero_key_auto_pivot("type:email", "bob@gmail.com")
        self.assertEqual(p["actions"], ["socmint:enum_email", "darkweb:search"])
        res = pivot_playbooks.execute_zero_key_auto_pivot(
            p, keyless_fn=lambda s, v: [_cr("domain", "gmail.com")],
            darkweb_fn=lambda q: [], socmint_fn=lambda m, v: [],
        )
        self.assertNotIn(("type:domain", "gmail.com"), res["next_observables"])
        # e-mail pro : pivot domaine ajouté
        p2 = pivot_playbooks.plan_zero_key_auto_pivot("type:email", "alice@pro-corp.fr")
        res2 = pivot_playbooks.execute_zero_key_auto_pivot(p2, darkweb_fn=lambda q: [], socmint_fn=lambda m, v: [])
        self.assertIn(("type:domain", "pro-corp.fr"), res2["next_observables"])

    def test_execute_extracts_next_observables_from_bio(self):
        p = pivot_playbooks.plan_zero_key_auto_pivot("type:username", "alice_dev")
        socmint_results = [
            _cr("url", "https://github.com/alice_dev", entities={
                "onions": [], "emails": ["alice@pro-corp.fr"], "domains": ["pro-corp.fr"],
                "ips": [], "pgp_fingerprints": [], "crypto_addresses": []}),
        ]
        doh_results = [_cr("ip", "1.2.3.4")]
        res = pivot_playbooks.execute_zero_key_auto_pivot(
            p,
            keyless_fn=lambda s, v: doh_results if s == "doh" else [],
            darkweb_fn=lambda q: [_cr("onion", "juhanurmihxlp77nkq76byazcldy2hlmovfu2epvl5ankdibsot4csyd.onion")],
            socmint_fn=lambda m, v: socmint_results,
        )
        self.assertTrue(res["ok"])
        self.assertIn("socmint:enum_username", res["actions_run"])
        self.assertIn("darkweb:search", res["actions_run"])
        self.assertEqual(res["findings_produced"], 2)
        self.assertIn(("type:email", "alice@pro-corp.fr"), res["next_observables"])
        self.assertIn(("type:domain", "pro-corp.fr"), res["next_observables"])

    def test_execute_resilience_action_error(self):
        p = pivot_playbooks.plan_zero_key_auto_pivot("type:domain", "exemple.fr")

        def bad_keyless(src, v):
            raise RuntimeError("source down")

        res = pivot_playbooks.execute_zero_key_auto_pivot(p, keyless_fn=bad_keyless, darkweb_fn=lambda q: [])
        self.assertFalse(res["ok"])
        self.assertEqual(len(res["errors"]), 3)  # crtsh + wayback + doh en erreur, aucune exception levée


class TestAggregateConfidence(unittest.TestCase):
    def test_formula(self):
        self.assertAlmostEqual(vault_correlator.aggregate_confidence([0.5]), 0.5)
        self.assertAlmostEqual(vault_correlator.aggregate_confidence([0.5, 0.5]), 0.75)
        self.assertAlmostEqual(vault_correlator.aggregate_confidence([0.9, 0.9, 0.9]), 0.999)
        self.assertEqual(vault_correlator.aggregate_confidence([]), 0.0)
        self.assertEqual(vault_correlator.aggregate_confidence([1.0, 1.0]), 1.0)
        self.assertEqual(vault_correlator.aggregate_confidence([0.0, 0.0]), 0.0)

    def test_alerts_carry_aggregated_confidence(self):
        tmpdir = tempfile.TemporaryDirectory()
        os.environ["HUB_DATA_DIR"] = tmpdir.name
        import vault
        importlib.reload(vault)
        vault.init_db()
        vault.store_findings("inv_c", "cible-a", [
            {"source": "leakdb", "title": "Fuite", "value": "shared@pro-corp.fr", "category": "leak", "confidence": 0.9},
            {"source": "searxng", "title": "Mention", "value": "shared@pro-corp.fr", "category": "contact", "confidence": 0.6},
        ])
        vault.store_findings("inv_c2", "cible-b", [
            {"source": "searxng", "title": "Autre cible", "value": "shared@pro-corp.fr", "category": "contact", "confidence": 0.8},
        ])
        alerts = vault.get_critical_correlations("inv_c")
        # cohérence avec les confidences réellement stockées en base
        conn = vault._connect()
        confs = [r["confidence"] for r in conn.execute(
            "SELECT confidence FROM findings WHERE inv_id = 'inv_c' AND value = 'shared@pro-corp.fr'"
        ).fetchall()]
        conn.close()
        tmpdir.cleanup()
        self.assertTrue(alerts)
        for a in alerts:
            self.assertIn("confidence_aggregated", a)
            self.assertIn("sources_count", a)
            self.assertGreater(a["confidence_aggregated"], 0.0)
            self.assertLessEqual(a["confidence_aggregated"], 1.0)
        leak_alerts = [a for a in alerts if a["type"] == "leak_exposure"]
        self.assertTrue(leak_alerts)
        expected = vault_correlator.aggregate_confidence(confs)
        self.assertAlmostEqual(leak_alerts[0]["confidence_aggregated"], expected, places=6)
        # la formule agrégée majore toujours la meilleure confiance individuelle
        self.assertGreaterEqual(leak_alerts[0]["confidence_aggregated"], max(confs))


if __name__ == "__main__":
    unittest.main()
