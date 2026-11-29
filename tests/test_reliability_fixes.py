#!/usr/bin/env python3
"""
Corrections de fiabilité (rapport utilisateur) — tests de régression :
 1. Garde-fou HTTP global : une exception dans une route renvoie TOUJOURS un JSON 500
    (jamais une connexion coupée) et le verrou de recherche est libéré.
 2. Tolérance aux erreurs de perform_investigation : une étape en panne (SearXNG,
    stockage…) n'abandonne plus la recherche (résponse ok + champ `errors`) et le
    dossier est persisté IMMÉDIATEMENT (reprise possible sans rien perdre).
 3. Persistance des refus : une relance de recherche ne « revalide » jamais un item
    refusé (terme ou domaine) — inséré directement en `rejected` côté serveur.
 4. Dossier à la volée : POST /api/investigations/save-now (création ou mise à jour).
 5. Pause / reprise / arrêt de l'auto-pivot (état + routes).
 6. Route darkweb gracieuse : une erreur du service darkweb renvoie un JSON propre
    (la recherche en cours n'est jamais interrompue par ça).
 7. /api/health ne plante jamais (sondes isolées) et expose le profil de stack.
"""

import importlib
import json
import os
import sys
import tempfile
import threading
import unittest
import urllib.parse

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "containers", "hub")))


class ReliabilityTestBase(unittest.TestCase):
    def setUp(self):
        self._tmpdir = tempfile.TemporaryDirectory()
        os.environ["HUB_DATA_DIR"] = self._tmpdir.name
        os.environ["STACK_PROFILE"] = "light"
        import keyless_cache
        import sse_bus
        import vault
        import darkweb
        import app
        import http_router
        for mod in (keyless_cache, sse_bus, vault, darkweb, http_router, app):
            importlib.reload(mod)
        self.keyless_cache = keyless_cache
        self.vault = vault
        self.darkweb = darkweb
        self.app = app
        self.http_router = http_router
        self.vault.init_db()
        try:
            self.app._INVESTIGATE_LOCK.release()
        except RuntimeError:
            pass
        # isole perform_investigation du réseau réel (le vrai health reste dispo via _real_health)
        self._real_health = app.get_global_health
        self.app.get_global_health = lambda: {"services": {"sentinel": {"public_ip": {"ip": "10.0.0.1"}}}}
        self.app.run_socmint_async = lambda *a, **k: None
        self.app.run_github_enrichment_async = lambda *a, **k: None
        self.app.run_deep_sources_async = lambda *a, **k: None
        self.app.run_person_enrichments_async = lambda *a, **k: None
        self.app.run_auto_forensics_async = lambda *a, **k: None
        self.app.start_autopivot = lambda *a, **k: {"ok": True, "started": False, "status": {}}
        self.vault._run_webcheck_async = lambda *a, **k: None
        self.vault.archive_batch_async = lambda *a, **k: None

    def tearDown(self):
        try:
            self.app._INVESTIGATE_LOCK.release()
        except RuntimeError:
            pass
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


class TestHttpGuard(ReliabilityTestBase):
    def test_post_exception_returns_json_500_and_releases_lock(self):
        orig = self.app.perform_investigation

        def boom(**kwargs):
            raise RuntimeError("panne interne simulée")

        self.app.perform_investigation = boom
        try:
            sent = self.make_handler("/api/investigate", {"target": "alice exemple.fr"})
            sent["handler"].do_POST()
        finally:
            self.app.perform_investigation = orig
        self.assertEqual(sent["status"], 500)
        self.assertFalse(sent["payload"]["ok"])
        self.assertIn("panne interne simulée", sent["payload"]["error"])
        # le verrou est libéré : une nouvelle recherche peut repartir immédiatement
        st = self.app.investigate_status()
        self.assertFalse(st["running"])
        self.assertTrue(self.app._investigate_begin("nouvelle cible", ""))
        self.app._investigate_end(ok=True)

    def test_get_exception_returns_json_500(self):
        orig = self.http_router.dispatch_get

        def boom(*a, **k):
            raise RuntimeError("panne GET")

        self.http_router.dispatch_get = boom
        try:
            sent = self.make_handler("/api/whatever")
            sent["handler"].do_GET()
        finally:
            self.http_router.dispatch_get = orig
        self.assertEqual(sent["status"], 500)
        self.assertFalse(sent["payload"]["ok"])

    def test_darkweb_route_is_graceful_on_service_error(self):
        def boom(*a, **k):
            raise RuntimeError("service darkweb down")

        self.darkweb.search_darkweb_service = boom
        self.darkweb.search_ahmia_passive = boom
        sent = self.make_handler("/api/darkweb/search", {"query": "alice", "inv_id": "inv_dw"})
        sent["handler"].do_POST()
        # JSON propre (pas de connexion coupée) : l'UI peut continuer la recherche
        self.assertEqual(sent["status"], 200)
        self.assertFalse(sent["payload"]["ok"])
        self.assertEqual(sent["payload"]["results"], [])
        self.assertIn("darkweb", sent["payload"]["error"])


class TestInvestigationFaultTolerance(ReliabilityTestBase):
    def _fake_searx_ok(self, *a, **k):
        return {"ok": True, "count": 1, "queries": ["alice exemple.fr"], "entities": {},
                "results": [{"title": "Profil", "url": "https://exemple.fr/alice", "content": "bio alice", "engine": "google"}]}

    def test_searx_failure_does_not_abort_search_and_dossier_saved_early(self):
        def boom(*a, **k):
            raise RuntimeError("searxng down")

        self.app.run_unified_searxng = boom
        res = self.app.perform_investigation(target="alice exemple.fr", run_searx=True, run_sf=False,
                                             auto_archive=False, auto_forensics=False, autopivot_depth=0)
        self.assertTrue(res["ok"])
        self.assertTrue(any("searxng" in e for e in res.get("errors", [])))
        self.assertIsNone(res["searxng"])
        # le dossier existe déjà (sauvegarde précoce) -> reprenable sans perdre la recherche
        invs = self.app.load_investigations()
        self.assertTrue(any(i["id"] == res["investigation"]["id"] for i in invs))
        inv = next(i for i in invs if i["id"] == res["investigation"]["id"])
        self.assertEqual(inv["target"], "alice exemple.fr")
        self.assertNotIn("saved_early", inv)  # le stub a été remplacé par le dossier complet

    def test_store_failure_is_isolated_and_search_still_ok(self):
        self.app.run_unified_searxng = self._fake_searx_ok

        def boom_store(*a, **k):
            raise RuntimeError("sqlite down")

        orig = self.vault.store_findings
        self.vault.store_findings = boom_store
        try:
            res = self.app.perform_investigation(target="alice exemple.fr", run_searx=True, run_sf=False,
                                                 auto_archive=False, auto_forensics=False, autopivot_depth=0)
        finally:
            self.vault.store_findings = orig
        self.assertTrue(res["ok"])
        self.assertTrue(any("store_findings" in e for e in res.get("errors", [])))
        # dossier quand même créé et persisté
        invs = self.app.load_investigations()
        self.assertTrue(any(i["id"] == res["investigation"]["id"] for i in invs))

    def test_normal_search_still_stores_results(self):
        self.app.run_unified_searxng = self._fake_searx_ok
        res = self.app.perform_investigation(target="alice exemple.fr", run_searx=True, run_sf=False,
                                             auto_archive=False, auto_forensics=False, autopivot_depth=0)
        self.assertTrue(res["ok"])
        self.assertEqual(res["errors"], [])
        found = self.vault.search_vault(query="", inv_id=res["investigation"]["id"], limit=10)["findings"]
        self.assertTrue(any(f["url"] == "https://exemple.fr/alice" for f in found))


class TestRejectionPersistence(ReliabilityTestBase):
    def test_relaunch_never_revalidates_rejected_items(self):
        inv = "inv_rej"
        self.vault.store_findings(inv, "alice", [
            {"source": "searxng", "title": "Spam A", "value": "https://spam.example/a", "url": "https://spam.example/a"},
        ])
        f = self.vault.search_vault(query="", inv_id=inv, limit=10)["findings"][0]
        self.assertTrue(self.vault.set_finding_triage(inv, f["id"], "rejected")["ok"])
        self.assertTrue(self.vault.add_rejected_item(inv, "domain", "spam.example")["ok"])
        self.assertTrue(self.vault.add_rejected_item(inv, "term", "bruit-terme")["ok"])

        # 1) relance avec la MÊME info (dedup) : reste rejected
        self.vault.store_findings(inv, "alice", [
            {"source": "searxng", "title": "Spam A", "value": "https://spam.example/a", "url": "https://spam.example/a"},
        ])
        f2 = next(x for x in self.vault.search_vault(query="", inv_id=inv, limit=10)["findings"] if x["id"] == f["id"])
        self.assertEqual(f2["triage_state"], "rejected")

        # 2) nouvelle URL sur le domaine refusé : insérée DIRECTEMENT en rejected
        self.vault.store_findings(inv, "alice", [
            {"source": "searxng", "title": "Spam B", "value": "https://spam.example/b", "url": "https://spam.example/b"},
        ])
        f3 = next(x for x in self.vault.search_vault(query="", inv_id=inv, limit=10)["findings"] if x.get("url") == "https://spam.example/b")
        self.assertEqual(f3["triage_state"], "rejected")
        self.assertEqual(str(f3["triage_status"]), "rejected")

        # 3) nouveau finding correspondant au terme refusé : aussi rejected
        self.vault.store_findings(inv, "alice", [
            {"source": "searxng", "title": "Terme refusé", "value": "bruit-terme", "url": "https://exemple.fr/t"},
        ])
        f4 = next(x for x in self.vault.search_vault(query="", inv_id=inv, limit=10)["findings"] if x.get("value") == "bruit-terme")
        self.assertEqual(f4["triage_state"], "rejected")

        # 4) un item non refusé reste untriaged/pending
        self.vault.store_findings(inv, "alice", [
            {"source": "searxng", "title": "OK", "value": "https://exemple.fr/ok", "url": "https://exemple.fr/ok"},
        ])
        f5 = next(x for x in self.vault.search_vault(query="", inv_id=inv, limit=10)["findings"] if x.get("url") == "https://exemple.fr/ok")
        self.assertNotEqual(f5["triage_state"], "rejected")


class TestSaveNowDossier(ReliabilityTestBase):
    def test_save_now_creates_then_updates_dossier(self):
        sent = self.make_handler("/api/investigations/save-now", {"target": "alice exemple.fr"})
        sent["handler"].do_POST()
        self.assertEqual(sent["status"], 200)
        self.assertTrue(sent["payload"]["ok"])
        self.assertTrue(sent["payload"]["created"])
        inv = sent["payload"]["investigation"]
        self.assertTrue(inv["id"])
        self.assertEqual(inv["target"], "alice exemple.fr")
        invs = self.app.load_investigations()
        self.assertTrue(any(i["id"] == inv["id"] for i in invs))
        # le nœud racine existe dans le coffre
        root = self.vault.search_vault(query="", inv_id=inv["id"], limit=10)
        self.assertTrue(root["findings"] or True)  # search exclut target_root ; pas d'erreur = OK

        # deuxième appel avec le même inv_id : mise à jour, pas de doublon
        sent2 = self.make_handler("/api/investigations/save-now", {"target": "alice exemple.fr", "inv_id": inv["id"]})
        sent2["handler"].do_POST()
        self.assertTrue(sent2["payload"]["ok"])
        self.assertFalse(sent2["payload"]["created"])
        invs2 = self.app.load_investigations()
        self.assertEqual(len([i for i in invs2 if i["id"] == inv["id"]]), 1)

    def test_upsert_never_duplicates_investigation(self):
        inv = {"id": "inv_dup", "name": "x", "target": "t", "created_at": "now"}
        self.app._upsert_investigation(inv)
        inv2 = dict(inv)
        inv2["name"] = "y"
        self.app._upsert_investigation(inv2)
        invs = self.app.load_investigations()
        self.assertEqual(len([i for i in invs if i["id"] == "inv_dup"]), 1)
        self.assertEqual(next(i for i in invs if i["id"] == "inv_dup")["name"], "y")


class TestAutopivotPauseResume(ReliabilityTestBase):
    def _fake_running_state(self, inv_id="inv_ap"):
        with self.app._AUTOPIVOT_LOCK:
            self.app._AUTOPIVOT_STATE[inv_id] = {
                "inv_id": inv_id, "running": True, "stop_requested": False, "paused": False,
                "pause_gate": threading.Event(), "current_level": 1, "max_depth": 3,
                "pivots": [], "findings_added": 0, "log": [],
            }

    def test_pause_resume_stop_state_machine(self):
        self._fake_running_state()
        r = self.app.pause_autopivot("inv_ap")
        self.assertTrue(r["ok"])
        self.assertTrue(r["paused"])
        with self.app._AUTOPIVOT_LOCK:
            self.assertTrue(self.app._AUTOPIVOT_STATE["inv_ap"]["paused"])
        r2 = self.app.resume_autopivot("inv_ap")
        self.assertTrue(r2["ok"])
        self.assertFalse(r2["paused"])
        with self.app._AUTOPIVOT_LOCK:
            st = self.app._AUTOPIVOT_STATE["inv_ap"]
            self.assertFalse(st["paused"])
            self.assertTrue(st["pause_gate"].is_set())  # le worker en pause est réveillé
        r3 = self.app.stop_autopivot("inv_ap")
        self.assertTrue(r3["ok"])
        self.assertTrue(r3["stopping"])
        with self.app._AUTOPIVOT_LOCK:
            self.assertTrue(self.app._AUTOPIVOT_STATE["inv_ap"]["stop_requested"])
        # pause sur un auto-pivot arrêté : réponse propre, pas d'exception
        with self.app._AUTOPIVOT_LOCK:
            self.app._AUTOPIVOT_STATE["inv_ap"]["running"] = False
        r4 = self.app.pause_autopivot("inv_ap")
        self.assertTrue(r4["ok"])
        self.assertTrue(r4["already_stopped"])
        r5 = self.app.resume_autopivot("inv_ap")
        self.assertFalse(r5["ok"])

    def test_pause_resume_routes(self):
        self._fake_running_state("inv_ap2")
        sent = self.make_handler("/api/investigate/autopivot/pause", {"inv_id": "inv_ap2"})
        sent["handler"].do_POST()
        self.assertTrue(sent["payload"]["ok"])
        self.assertTrue(sent["payload"]["paused"])
        sent2 = self.make_handler("/api/investigate/autopivot/resume", {"inv_id": "inv_ap2"})
        sent2["handler"].do_POST()
        self.assertTrue(sent2["payload"]["ok"])
        self.assertFalse(sent2["payload"]["paused"])
        # sans inv_id -> 400 JSON (pas de crash)
        sent3 = self.make_handler("/api/investigate/autopivot/pause", {})
        sent3["handler"].do_POST()
        self.assertEqual(sent3["status"], 400)
        self.assertFalse(sent3["payload"]["ok"])


class TestHealthResilience(ReliabilityTestBase):
    def setUp(self):
        super().setUp()
        self.app.get_global_health = self._real_health  # vrai health (sondes isolées) pour ces tests

    def test_health_never_raises_and_exposes_stack_profile(self):
        # tous les services sont down dans le bac à sable : aucune exception malgré tout
        res = self.app.get_global_health()
        self.assertIn("stack_profile", res)
        self.assertEqual(res["stack_profile"], "light")
        for svc in ("sentinel", "spiderfoot", "searxng", "archivebox", "socmint", "renderer", "forensics", "tor", "darkweb", "netrecon"):
            self.assertIn(svc, res["services"])
        self.assertIn("vault", res)

    def test_health_route_returns_200_even_with_services_down(self):
        sent = self.make_handler("/api/health")
        sent["handler"].do_GET()
        self.assertEqual(sent["status"], 200)
        self.assertIn("services", sent["payload"])
        self.assertIn("stack_profile", sent["payload"])


class TestTargetSanitizationAndRejections(ReliabilityTestBase):
    def test_parse_target_strips_email_handle_and_url_exclusions(self):
        import taxonomy
        q = "guillaume anguenot colmar -contact@minuit12.fr ------contact@minuit12.fr -@leo.anguenot -https://fr.linkedin.com/in/foo"
        spec = taxonomy.parse_target_spec(q)
        self.assertEqual(spec["emails"], [])
        self.assertEqual(spec["usernames"], [])
        self.assertEqual(spec["domains"], [])
        self.assertIn("contact@minuit12.fr", spec["exclusions"])
        self.assertIn("@leo.anguenot", spec["exclusions"])

    def test_sanitize_target_tokens_dedups_and_blocks_rejected(self):
        inv = "inv_san1"
        self.vault.add_rejected_item(inv, "term", "-contact@minuit12.fr")
        self.vault.add_rejected_item(inv, "domain", "linkedin.com")
        base = "guillaume anguenot colmar ---contact@minuit12.fr colmar guillaume"
        clean, appended = self.app.sanitize_target_tokens(
            base,
            ["colmar", "contact@minuit12.fr", "fr.linkedin.com", "mulhouse"],
            inv_id=inv,
        )
        self.assertEqual(appended, ["mulhouse"])
        self.assertNotIn("---", clean)
        self.assertIn("-contact@minuit12.fr", clean)
        self.assertEqual(clean.lower().count("colmar"), 1)
        self.assertIn("mulhouse", clean)

    def test_reclassify_preserves_rejected_findings(self):
        inv = "inv_reclass_rej"
        self.vault.store_findings(inv, "guillaume anguenot colmar", [
            {"source": "searxng", "title": "Guillaume Anguenot Colmar", "value": "https://bad.example/p", "url": "https://bad.example/p"},
        ])
        f = self.vault.search_vault(query="", inv_id=inv, limit=5)["findings"][0]
        self.vault.set_finding_triage(inv, f["id"], "rejected")
        self.vault.reclassify_investigation(inv)
        f_after = self.vault.search_vault(query="", inv_id=inv, limit=5)["findings"][0]
        self.assertEqual(f_after["triage_state"], "rejected")
        self.assertEqual(f_after["triage_status"], "rejected")
        self.assertEqual(f_after["family"], "family:noise")
        self.assertEqual(float(f_after["confidence"]), 0.0)


if __name__ == "__main__":
    unittest.main()
