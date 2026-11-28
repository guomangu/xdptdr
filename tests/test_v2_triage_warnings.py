#!/usr/bin/env python3
"""
Spec V2 §1.1/§2.1 — Tests : listes d'alerte statiques (warning_matcher.py +
data/warning_lists.json), colonnes de triage (vault_schema), crochet
store_findings, machine à états triage_service.py (pending/validated/rejected,
SSE triage.item_queued / triage.item_resolved) et routes /api/vault/triage/*.
"""

import importlib
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "containers", "hub")))


class V2TriageTestBase(unittest.TestCase):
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
        self.keyless_cache = keyless_cache
        self.sse_bus = sse_bus
        self.warning_matcher = warning_matcher
        self.vault = vault
        self.vault_correlator = vault_correlator
        self.triage = triage_service
        self.app = app
        self.vault.init_db()
        # tâches post-validation rendues hermétiques (pas de réseau / pas d'archivage réel)
        self.triage._archive_source_async = lambda *a, **k: None
        self.triage._network_pipeline_async = lambda *a, **k: None

    def tearDown(self):
        self._tmpdir.cleanup()

    def make_handler(self, path, body=None):
        app = self.app
        sent = {}

        class FakeHandler(app.HubHandler):
            def _send_json(self, payload, status=200):
                sent["payload"] = payload
                sent["status"] = status

            def _read_json_body(self):
                return body or {}

        handler = FakeHandler.__new__(FakeHandler)
        handler.path = path
        handler.headers = {}
        sent["handler"] = handler
        return sent

    def store_two(self, inv_id="inv_w1"):
        self.vault.store_findings(inv_id, "alice exemple.fr", [
            {"source": "searxng", "title": "Contact", "value": "contact@exemple.fr",
             "url": "https://exemple.fr/contact", "snippet": "page de contact"},
            {"source": "searxng", "title": "Blog", "value": "https://blog.exemple.fr/post-1",
             "url": "https://blog.exemple.fr/post-1", "snippet": "article de blog"},
        ])
        res = self.vault.search_vault(query="", inv_id=inv_id, limit=50)
        by_value = {f["value"]: f for f in res["findings"]}
        return by_value


class TestWarningMatcher(V2TriageTestBase):
    def test_check_ip_resolver_and_cidr(self):
        m = self.warning_matcher.get_matcher()
        self.assertTrue(m.check("ip", "1.1.1.1")["shared_infrastructure"])       # résolveur public
        self.assertTrue(m.check("ip", "8.8.8.8")["shared_infrastructure"])
        self.assertTrue(m.check("ip", "104.16.132.229")["shared_infrastructure"])  # CIDR Cloudflare 104.16.0.0/12
        self.assertFalse(m.check("ip", "203.0.113.9")["shared_infrastructure"])
        self.assertFalse(m.check("ip", "pas-une-ip")["shared_infrastructure"])

    def test_check_asn(self):
        m = self.warning_matcher.get_matcher()
        self.assertTrue(m.check("asn", "AS13335")["shared_infrastructure"])
        self.assertTrue(m.check("asn", "as13335")["shared_infrastructure"])  # insensible à la casse
        self.assertFalse(m.check("asn", "AS64500")["shared_infrastructure"])

    def test_check_email_generic_and_public_provider(self):
        m = self.warning_matcher.get_matcher()
        self.assertTrue(m.check("email", "contact@exemple.fr")["shared_infrastructure"])   # préfixe générique
        self.assertTrue(m.check("email", "admin@exemple.fr")["shared_infrastructure"])
        self.assertTrue(m.check("email", "jean@gmail.com")["shared_infrastructure"])       # hébergeur public
        r = m.check("email", "jean.dupont@agenceweb68.fr")
        self.assertFalse(r["shared_infrastructure"])

    def test_check_domain_favicon_tls(self):
        m = self.warning_matcher.get_matcher()
        self.assertTrue(m.check("domain", "monblog.wordpress.com")["shared_infrastructure"])
        self.assertFalse(m.check("domain", "exemple.fr")["shared_infrastructure"])
        self.assertTrue(m.check("favicon_mmh3", "-247388890")["default_artifact"])  # Nginx default
        self.assertFalse(m.check("favicon_mmh3", "123456789")["default_artifact"])
        self.assertTrue(m.check("tls_issuer", "CN=R3, O=Let's Encrypt")["shared_infrastructure"])

    def test_enrich_item_pose_tags_et_champs(self):
        m = self.warning_matcher.get_matcher()
        item = m.enrich_item({"value": "https://1.1.1.1/dashboard", "title": "x", "tags": ["type:ip"]})
        self.assertTrue(item["shared_infrastructure"])
        self.assertTrue(item["warning_reason"])
        self.assertIn("qual:shared_infra", item["tags"])
        self.assertIn("type:ip", item["tags"])  # tags existants préservés
        clean = m.enrich_item({"value": "https://exemple.fr/page", "title": "y"})
        self.assertFalse(clean["shared_infrastructure"])
        self.assertNotIn("qual:shared_infra", clean.get("tags", []))
        self.assertIs(m.enrich_item("pas-un-dict"), "pas-un-dict")  # jamais d'exception


class TestVaultSchemaV2(V2TriageTestBase):
    def test_colonnes_triage_presentes(self):
        with self.vault._DB_LOCK:
            conn = self.vault._connect()
            try:
                f_cols = [r["name"] for r in conn.execute("PRAGMA table_info(findings)").fetchall()]
                r_cols = [r["name"] for r in conn.execute("PRAGMA table_info(relations)").fetchall()]
            finally:
                conn.close()
        for c in ("triage_status", "shared_infrastructure", "warning_reason"):
            self.assertIn(c, f_cols)
        self.assertIn("triage_status", r_cols)

    def test_store_findings_applique_warning_avant_insertion(self):
        by_value = self.store_two("inv_schema")
        contact = by_value["contact@exemple.fr"]
        self.assertEqual(int(contact["shared_infrastructure"]), 1)
        self.assertTrue(contact["warning_reason"])
        self.assertIn("qual:shared_infra", contact["tags"])
        self.assertEqual(str(contact["triage_status"]), "pending")  # défaut V2
        blog = by_value["https://blog.exemple.fr/post-1"]
        self.assertEqual(int(blog["shared_infrastructure"]), 0)
        self.assertEqual(str(blog["triage_status"]), "pending")


class TestTriageService(V2TriageTestBase):
    def test_normalize_status(self):
        n = self.triage.normalize_status
        self.assertEqual(n("pending"), "pending")
        self.assertEqual(n("untriaged"), "pending")   # compat historique
        self.assertEqual(n("VALIDATED"), "validated")
        self.assertEqual(n("refuse"), "rejected")
        self.assertEqual(n("nimportequoi"), "pending")  # clément sur l'inconnu

    def test_enqueue_item_publie_sse_et_enrichit(self):
        item = self.triage.enqueue_item("inv_q", {"value": "contact@exemple.fr", "title": "c", "url": "https://exemple.fr/c"})
        self.assertTrue(item["shared_infrastructure"])
        self.assertIn("qual:shared_infra", item["tags"])
        events = self.sse_bus.BUS.get_since("inv_q", 0)
        names = [e["event"] for e in events]
        self.assertIn("triage.item_queued", names)
        ev = next(e for e in events if e["event"] == "triage.item_queued")
        self.assertTrue(ev["data"]["shared_infrastructure"])
        self.assertTrue(ev["data"]["warning_reason"])
        self.assertEqual(ev["data"]["inv_id"], "inv_q")

    def test_queue_et_stats_par_statut(self):
        by_value = self.store_two("inv_stats")
        q = self.triage.queue("inv_stats", status="pending")
        self.assertTrue(q["ok"])
        self.assertEqual(q["count"], 2)
        self.assertTrue(all(i["triage_status"] == "pending" for i in q["items"]))
        self.assertEqual(q["count"], len(self.triage.queue("inv_stats", status="validated")["items"]) + 2)
        st = self.triage.stats("inv_stats")
        self.assertEqual(st["counts"]["pending"], 2)
        self.assertEqual(st["counts"]["validated"], 0)
        self.assertEqual(st["total"], 2)
        # la file expose le warning
        item = next(i for i in q["items"] if i["value"] == "contact@exemple.fr")
        self.assertTrue(item["shared_infrastructure"])
        self.assertTrue(item["warning_reason"])

    def test_set_triage_valide_met_a_jour_coffre_et_sse(self):
        by_value = self.store_two("inv_set")
        fid = by_value["https://blog.exemple.fr/post-1"]["id"]
        res = self.triage.set_triage("inv_set", fid, "validated", actor="analyste")
        self.assertTrue(res["ok"])
        self.assertEqual(res["status"], "validated")
        self.assertTrue(res["post_actions"]["pivot_authorized"])
        f = next(f for f in self.vault.search_vault(query="", inv_id="inv_set", limit=50)["findings"] if f["id"] == fid)
        self.assertEqual(f["triage_state"], "validated")       # compat historique
        self.assertEqual(str(f["triage_status"]), "validated")  # champ V2
        self.assertIn("qual:human_validated", f["tags"])
        events = self.sse_bus.BUS.get_since("inv_set", 0)
        ev = next(e for e in events if e["event"] == "triage.item_resolved")
        self.assertEqual(ev["data"]["status"], "validated")
        self.assertEqual(ev["data"]["finding_id"], fid)
        self.assertEqual(ev["data"]["actor"], "analyste")
        self.assertEqual(self.triage.queue("inv_set", status="pending")["count"], 1)
        self.assertEqual(self.triage.queue("inv_set", status="validated")["count"], 1)
        st = self.triage.stats("inv_set")
        self.assertEqual(st["counts"]["validated"], 1)
        self.assertEqual(st["counts"]["pending"], 1)

    def test_set_triage_rejete_ajoute_exclusion_locale(self):
        by_value = self.store_two("inv_rej")
        fid = by_value["contact@exemple.fr"]["id"]
        res = self.triage.set_triage("inv_rej", fid, "rejected")
        self.assertTrue(res["ok"])
        f = next(f for f in self.vault.search_vault(query="", inv_id="inv_rej", limit=50)["findings"] if f["id"] == fid)
        self.assertEqual(f["triage_state"], "rejected")
        self.assertEqual(str(f["triage_status"]), "rejected")
        rej = self.vault.get_rejected_items("inv_rej")["findings"]
        self.assertTrue(any(r["value_raw"] == "contact@exemple.fr" for r in rej))
        self.assertEqual(self.triage.stats("inv_rej")["counts"]["rejected"], 1)

    def test_set_triage_erreurs(self):
        res = self.triage.set_triage("inv_err", "", "validated")
        self.assertFalse(res["ok"])
        by_value = self.store_two("inv_err")
        fid = by_value["https://blog.exemple.fr/post-1"]["id"]
        res2 = self.triage.set_triage("inv_err", "id_inexistant", "validated")
        self.assertFalse(res2["ok"])

    def test_set_relation_triage(self):
        fp = "0123456789ABCDEF0123456789ABCDEF01234567"
        self.vault.store_findings("inv_rel", "alice", [
            {"source": "searxng", "title": "Clé PGP", "value": "https://keys.example/key",
             "url": "https://keys.example/key", "snippet": f"empreinte {fp}"},
        ])
        corr = self.vault_correlator.find_artifact_correlations(
            "inv_rel", {"id": "fnew", "value": "https://autre.example", "snippet": f"pgp {fp}"})
        self.assertTrue(any(c["rule"] == "pgp_fingerprint" for c in corr))
        with self.vault._DB_LOCK:
            conn = self.vault._connect()
            try:
                row = conn.execute(
                    "SELECT id FROM relations WHERE inv_id = ? AND relation_type = ? LIMIT 1",
                    ("inv_rel", self.vault_correlator.CORRELATED_BY_ARTIFACT),
                ).fetchone()
            finally:
                conn.close()
        self.assertIsNotNone(row)
        res = self.triage.set_relation_triage("inv_rel", row["id"], "validated")
        self.assertTrue(res["ok"])
        with self.vault._DB_LOCK:
            conn = self.vault._connect()
            try:
                st = conn.execute("SELECT triage_status FROM relations WHERE id = ?", (row["id"],)).fetchone()["triage_status"]
            finally:
                conn.close()
        self.assertEqual(st, "validated")
        events = self.sse_bus.BUS.get_since("inv_rel", 0)
        self.assertIn("triage.item_resolved", [e["event"] for e in events])


class TestTriageRoutesHttp(V2TriageTestBase):
    def test_routes_get_queue_stats(self):
        self.store_two("inv_http")
        sent = self.make_handler("/api/vault/triage/queue?inv_id=inv_http&status=pending")
        sent["handler"].do_GET()
        self.assertEqual(sent["status"], 200)
        self.assertTrue(sent["payload"]["ok"])
        self.assertEqual(sent["payload"]["count"], 2)

        sent = self.make_handler("/api/vault/triage/stats?inv_id=inv_http")
        sent["handler"].do_GET()
        self.assertTrue(sent["payload"]["ok"])
        self.assertEqual(sent["payload"]["counts"]["pending"], 2)

    def test_routes_post_set_et_relation(self):
        by_value = self.store_two("inv_http2")
        fid = by_value["https://blog.exemple.fr/post-1"]["id"]
        sent = self.make_handler("/api/vault/triage/set", {"inv_id": "inv_http2", "finding_id": fid, "status": "validated"})
        sent["handler"].do_POST()
        self.assertEqual(sent["status"], 200)
        self.assertTrue(sent["payload"]["ok"])
        self.assertEqual(sent["payload"]["status"], "validated")

        sent = self.make_handler("/api/vault/triage/set", {"inv_id": "inv_http2", "finding_id": "", "status": "validated"})
        sent["handler"].do_POST()
        self.assertEqual(sent["status"], 400)
        self.assertFalse(sent["payload"]["ok"])

        sent = self.make_handler("/api/vault/triage/queue?inv_id=inv_http2&status=validated")
        sent["handler"].do_GET()
        self.assertEqual(sent["payload"]["count"], 1)


if __name__ == "__main__":
    unittest.main()
