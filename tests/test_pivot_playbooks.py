"""Tests unitaires Lot 3 : playbooks multi-connecteurs et file persistante pivot_queue."""

import os
import sys
import tempfile
import unittest
from pathlib import Path

HUB_DIR = Path(__file__).resolve().parent.parent / "containers" / "hub"
if str(HUB_DIR) not in sys.path:
    sys.path.insert(0, str(HUB_DIR))

import pivot_playbooks  # noqa: E402
import vault  # noqa: E402


class TestPivotPlaybooks(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self._old_dir = vault.DATA_DIR
        self._old_db = vault.DB_PATH
        self._old_arch = vault.ARCHIVES_DIR
        self._old_key = vault.SECRET_KEY_PATH
        tmp_path = Path(self._tmp.name)
        vault.DATA_DIR = tmp_path
        vault.DB_PATH = tmp_path / "vault.db"
        vault.ARCHIVES_DIR = tmp_path / "archives"
        vault.SECRET_KEY_PATH = tmp_path / "vault_secret.key"
        vault.init_db()

    def tearDown(self):
        vault.DATA_DIR = self._old_dir
        vault.DB_PATH = self._old_db
        vault.ARCHIVES_DIR = self._old_arch
        vault.SECRET_KEY_PATH = self._old_key
        self._tmp.cleanup()

    def test_playbook_plans_by_entity_type(self):
        p_email = pivot_playbooks.plan_pivot_playbook("type:email", "alice.martin@acme.fr", core_entity="Alice Martin")
        self.assertEqual(p_email["connectors"], ["socmint", "deep_sources", "searxng"])
        self.assertTrue(any('"alice.martin@acme.fr"' in q for q in p_email["searxng_queries"]))
        self.assertTrue(any('"alice.martin" "Alice Martin"' in q for q in p_email["searxng_queries"]))

        p_user = pivot_playbooks.plan_pivot_playbook("type:username", "@alice_osint", core_entity="Alice Martin")
        self.assertEqual(p_user["connectors"], ["socmint", "deep_sources", "searxng"])
        self.assertEqual(p_user["entity_norm"], "alice_osint")

        p_dom = pivot_playbooks.plan_pivot_playbook(
            "type:domain", "https://www.acme.fr/about", core_entity="Alice Martin", context={"target_kind": "person"}
        )
        self.assertEqual(p_dom["connectors"], ["webcheck", "deep_sources", "searxng"])
        self.assertEqual(p_dom["searxng_queries"], ['site:acme.fr "Alice Martin"'])

        p_siren = pivot_playbooks.plan_pivot_playbook("type:siren", "552081317", core_entity="Alice Martin")
        self.assertEqual(p_siren["connectors"], ["deep_sources", "searxng"])
        self.assertIn('"552081317"', p_siren["searxng_queries"])

        p_phone = pivot_playbooks.plan_pivot_playbook("type:phone", "06 12 34 56 78")
        self.assertEqual(p_phone["connectors"], ["searxng"])
        self.assertIn("+33612345678", p_phone["searxng_queries"][0])
        self.assertIn("06 12 34 56 78", p_phone["searxng_queries"][0])

        # Mot-clé contextuel jamais requêté seul sans core_entity
        p_kw_alone = pivot_playbooks.plan_pivot_playbook("type:named_entity", "Horizon Numerique", core_entity="")
        self.assertTrue(p_kw_alone["skipped"])
        p_kw_anchored = pivot_playbooks.plan_pivot_playbook("type:named_entity", "Horizon Numerique", core_entity="Alice Martin")
        self.assertFalse(p_kw_anchored["skipped"])
        self.assertEqual(p_kw_anchored["searxng_queries"], ['"Alice Martin" "Horizon Numerique"'])

    def test_pivot_queue_deduplication_and_execution(self):
        r1 = vault.enqueue_pivot("inv_test", "type:email", "alice@acme.fr", source_finding_id="f1", priority_score=0.95)
        r2 = vault.enqueue_pivot("inv_test", "type:email", "alice@acme.fr", source_finding_id="f2", priority_score=0.80)
        self.assertTrue(r1["enqueued"])
        self.assertFalse(r2["enqueued"])
        items = vault.list_pivot_queue("inv_test", status="pending")
        self.assertEqual(len(items), 1)

        plan = pivot_playbooks.plan_pivot_playbook("type:email", "alice@acme.fr", core_entity="Alice Martin")
        res = pivot_playbooks.execute_pivot_playbook(
            plan,
            searxng_fn=lambda q: 2,
            deep_fn=lambda op, arg: 1,
            socmint_fn=lambda op, arg: 1,
        )
        self.assertTrue(res["ok"])
        self.assertGreaterEqual(res["findings_produced"], 5)


if __name__ == "__main__":
    unittest.main()
