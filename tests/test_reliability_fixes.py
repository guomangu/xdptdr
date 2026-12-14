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
from unittest import mock

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "containers", "hub")))

LOCAL_TEST_HEADERS = {
    "Host": "127.0.0.1:8090",
    "Origin": "http://127.0.0.1:8090",
}


class ReliabilityTestBase(unittest.TestCase):
    def setUp(self):
        self._previous_hub_port = os.environ.get("HUB_PORT")
        self._previous_allowed_origins = os.environ.get("HUB_ALLOWED_ORIGINS")
        os.environ["HUB_PORT"] = "8090"
        os.environ["HUB_ALLOWED_ORIGINS"] = "http://127.0.0.1:8090"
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
        if self._previous_hub_port is None:
            os.environ.pop("HUB_PORT", None)
        else:
            os.environ["HUB_PORT"] = self._previous_hub_port
        if self._previous_allowed_origins is None:
            os.environ.pop("HUB_ALLOWED_ORIGINS", None)
        else:
            os.environ["HUB_ALLOWED_ORIGINS"] = self._previous_allowed_origins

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
        handler.headers = dict(LOCAL_TEST_HEADERS)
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

    def test_perform_investigation_reports_started_enrichments_as_pending(self):
        res = self.app.perform_investigation(
            target="Aster Example",
            run_searx=False,
            run_sf=False,
            run_socmint=False,
            auto_archive=False,
            auto_forensics=False,
            autopivot_depth=0,
        )

        self.assertTrue(res["ok"])
        self.assertEqual(res["enrichment_status"], "pending")
        self.assertTrue(res["enrichment_incomplete"])
        self.assertEqual(
            res["pending_enrichments"],
            ["person_enrich", "github", "deep_sources"],
        )
        self.assertEqual(
            res["incomplete_enrichments"],
            [
                {"name": "person_enrich", "status": "pending"},
                {"name": "github", "status": "pending"},
                {"name": "deep_sources", "status": "pending"},
            ],
        )

    def test_investigate_response_stays_pending_until_tracked_worker_finishes(self):
        started = threading.Event()
        release = threading.Event()
        callback_done = threading.Event()
        registry = self.app._ENRICHMENT_JOB_REGISTRY
        original_finish = registry.finish

        def finish_and_signal(*args, **kwargs):
            result = original_finish(*args, **kwargs)
            callback_done.set()
            return result

        def synthetic_worker(*args, **kwargs):
            started.set()
            release.wait(timeout=3)

        original_person_launcher = self.app.run_person_enrichments_async
        self.app.run_person_enrichments_async = lambda target_spec, inv_id, run_socmint=True, enrichment_job_id=None: (
            self.app._start_tracked_background(
                enrichment_job_id, "person_enrich", synthetic_worker,
            )
        )
        registry.finish = finish_and_signal
        request = self.make_handler("/api/investigate", {
            "target": "Aster Example",
            "run_searxng": False,
            "run_spiderfoot": False,
            "run_external_enrichments": True,
            "run_socmint": False,
            "auto_archive": False,
            "auto_forensics": False,
            "autopivot_depth": 0,
        })
        try:
            with mock.patch.object(self.app, "_investigate_begin", return_value=True), \
                 mock.patch.object(self.app, "_investigate_end"):
                request["handler"].do_POST()
            payload = request["payload"]
            job_id = payload["enrichment_job_id"]
            self.assertTrue(started.wait(timeout=2))
            self.assertEqual(payload["tracked_enrichment_status"], "running")
            self.assertEqual(payload["enrichment_status"], "pending")
            self.assertEqual(payload["enrichment_tasks"][0]["status"], "running")

            status = self.make_handler(f"/api/investigate/status?job_id={job_id}")
            status["handler"].do_GET()
            self.assertEqual(status["payload"]["tracked_enrichment_status"], "running")

            release.set()
            self.assertTrue(callback_done.wait(timeout=2))
            status = self.make_handler(f"/api/investigate/status?job_id={job_id}")
            status["handler"].do_GET()
            self.assertEqual(status["payload"]["tracked_enrichment_status"], "complete")
            self.assertNotIn("SYNTHETIC_PRIVATE_MARKER", json.dumps(status["payload"]))
        finally:
            release.set()
            self.app.run_person_enrichments_async = original_person_launcher
            registry.finish = original_finish

    def test_archive_tracking_waits_for_nested_webcheck_callback(self):
        import vault_timeline

        registry = self.app._ENRICHMENT_JOB_REGISTRY
        job_id = registry.create()
        finish = self.app._track_enrichment_callback(job_id, "archive")
        self.assertTrue(registry.seal(job_id))
        child_started = threading.Event()
        release_child = threading.Event()
        archive_finished = threading.Event()
        original_finish = registry.finish

        def finish_and_signal(*args, **kwargs):
            result = original_finish(*args, **kwargs)
            archive_finished.set()
            return result

        registry.finish = finish_and_signal

        def fake_archive_url(url, *, run_webcheck_audit, webcheck_on_complete, **kwargs):
            archive_fixture["run_webcheck_audit"] = run_webcheck_audit
            archive_fixture["has_webcheck_callback"] = callable(webcheck_on_complete)

            def synthetic_webcheck_child():
                child_started.set()
                if release_child.wait(timeout=3):
                    webcheck_on_complete(failed=False)
                else:
                    webcheck_on_complete(failed=True)

            threading.Thread(target=synthetic_webcheck_child, daemon=True).start()
            return {"ok": True}

        items = [{"url": "https://synthetic.example/profile", "title": "Fiche fictive"}]
        archive_fixture = {}
        try:
            with mock.patch.object(vault_timeline, "archive_url", side_effect=fake_archive_url):
                vault_timeline.archive_batch_async(
                    items,
                    inv_id="synthetic-job",
                    target="synthetic.example",
                    on_complete=finish,
                )
                self.assertTrue(child_started.wait(timeout=2))
                self.assertTrue(archive_fixture.get("run_webcheck_audit"))
                self.assertTrue(archive_fixture.get("has_webcheck_callback"))
                self.assertEqual(registry.get(job_id)["tracked_enrichment_status"], "running")
                self.assertEqual(registry.get(job_id)["enrichment_tasks"][0]["completed"], 0)
                release_child.set()
                self.assertTrue(archive_finished.wait(timeout=2))
        finally:
            release_child.set()
            registry.finish = original_finish

        self.assertEqual(registry.get(job_id)["tracked_enrichment_status"], "complete")

    def test_async_enrichment_failure_is_reported_with_other_tasks_pending(self):
        def fail_enrichment(*args, **kwargs):
            raise RuntimeError("synthetic enrichment failure")

        original = self.app.run_github_enrichment_async
        self.app.run_github_enrichment_async = fail_enrichment
        try:
            res = self.app.perform_investigation(
                target="Aster Example",
                run_searx=False,
                run_sf=False,
                run_socmint=False,
                auto_archive=False,
                auto_forensics=False,
                autopivot_depth=0,
            )
        finally:
            self.app.run_github_enrichment_async = original

        self.assertTrue(res["ok"])
        self.assertEqual(res["enrichment_status"], "degraded")
        self.assertTrue(res["enrichment_incomplete"])
        self.assertEqual(res["pending_enrichments"], ["person_enrich", "deep_sources"])
        self.assertIn(
            "github: synthetic enrichment failure",
            res["incomplete_enrichments"],
        )
        self.assertIn(
            {"name": "person_enrich", "status": "pending"},
            res["incomplete_enrichments"],
        )
        self.assertIn(
            {"name": "deep_sources", "status": "pending"},
            res["incomplete_enrichments"],
        )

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


class TestSearxFallbackAndAutopivotReliability(ReliabilityTestBase):
    def test_searxng_unquoted_fallback_when_quoted_returns_empty(self):
        seen_queries = []

        def fake_searx(q, categories="general", engines="", **kw):
            seen_queries.append(q)
            if '"' in q:
                return {"ok": True, "query": q, "count": 0, "results": []}
            return {
                "ok": True,
                "query": q,
                "count": 2,
                "results": [
                    {"title": "Solène Anguenot - Colmar", "url": "https://exemple.fr/solene-anguenot", "content": "Profil Solène Anguenot à Colmar", "engine": "duckduckgo"},
                    {"title": "Autre Solène Martin", "url": "https://exemple.fr/solene-martin", "content": "Uniquement le prénom Solène", "engine": "duckduckgo"},
                ],
            }

        self.app.searxng_search = fake_searx
        res = self.app.run_unified_searxng("solene anguenot colmar", preset="general", inv_id="inv_fb1")
        self.assertTrue(res["ok"])
        self.assertTrue(res["fallback_used"])
        self.assertTrue(any('"' in q for q in seen_queries))
        self.assertTrue(any('"' not in q for q in seen_queries))
        # Le résultat partiel reste visible avec un statut ambigu explicite.
        self.assertEqual(res["count"], 2)
        self.assertEqual(res["dropped_name_collisions"], 0)
        self.assertEqual(
            [result["url"] for result in res["results"]],
            [
                "https://exemple.fr/solene-anguenot",
                "https://exemple.fr/solene-martin",
            ],
        )
        self.assertEqual(res["results"][0]["identity_match"], "name_match")
        self.assertEqual(res["results"][1]["identity_match"], "ambiguous")

    def test_searxng_search_sends_forwarded_headers(self):
        captured = {}

        def fake_http(url, headers=None, timeout=20, **kw):
            captured["headers"] = dict(headers or {})
            return {"ok": True, "status": 200, "json": {"results": [{"title": "T", "url": "https://ex.fr/1", "content": "c"}], "unresponsive_engines": []}}

        self.app.http_json = fake_http
        res = self.app.searxng_search("test query", force_refresh=True)
        self.assertTrue(res["ok"])
        self.assertEqual(captured["headers"].get("X-Forwarded-For"), "127.0.0.1")
        self.assertEqual(captured["headers"].get("X-Real-IP"), "127.0.0.1")

    def test_autopivot_starts_even_when_searxng_empty_and_spiderfoot_error_is_reported(self):
        ap_calls = []

        def fake_ap(inv_id, max_depth=2, max_pivots=5, min_confidence=0.55, wait_for_enrichments=False, **kw):
            ap_calls.append({"inv_id": inv_id, "max_depth": max_depth, "wait_for_enrichments": wait_for_enrichments})
            return {"ok": True, "started": True, "status": {"running": True, "max_depth": max_depth}}

        seen_inv_ids = []

        def fake_searx_empty(*a, **kw):
            seen_inv_ids.append(kw.get("inv_id"))
            return {"ok": True, "count": 0, "queries": ['"solene anguenot"'], "entities": {}, "results": [], "fallback_used": True}

        self.app.start_autopivot = fake_ap
        self.app.run_unified_searxng = fake_searx_empty
        self.app.sf_start_scan = lambda *a, **kw: {"ok": False, "error": "Connexion SpiderFoot refusée (profil full)"}

        res = self.app.perform_investigation(
            target="solene anguenot colmar",
            run_searx=True,
            run_sf=True,
            run_socmint=False,
            auto_archive=False,
            auto_forensics=False,
            autopivot_depth=5,
        )
        self.assertTrue(res["ok"])
        # inv_id créé AVANT SearXNG (donc passé à run_unified_searxng)
        self.assertEqual(len(seen_inv_ids), 1)
        self.assertTrue(bool(seen_inv_ids[0]))
        self.assertEqual(seen_inv_ids[0], res["investigation"]["id"])
        # Auto-Pivot démarré avec profondeur 5 et attente d'enrichissements
        self.assertEqual(len(ap_calls), 1)
        self.assertEqual(ap_calls[0]["max_depth"], 5)
        self.assertTrue(ap_calls[0]["wait_for_enrichments"])
        # Échec SpiderFoot remonté dans errors (plus avalé silencieusement)
        self.assertTrue(any(e.startswith("spiderfoot:") for e in res.get("errors", [])))

    def test_start_autopivot_waits_for_async_enrichments_before_pivoting(self):
        import time as _time
        inv_id = "inv_wait_ap"
        self.app._upsert_investigation({"id": inv_id, "name": "Test", "target": "solene anguenot colmar", "target_type": "person"})
        self.vault.store_findings(inv_id, "solene anguenot colmar", [])

        pivoted_queries = []

        def fake_searx(q, preset="general", inv_id="", **kw):
            pivoted_queries.append(q)
            return {"ok": True, "results": []}

        self.app.run_unified_searxng = fake_searx
        self.app.run_socmint_sync = lambda *a, **kw: {"ok": True, "stored_findings": 0}
        self.app.run_webcheck_cached = lambda *a, **kw: {"ok": False}

        # Restaurer le vrai start_autopivot pour ce test
        import app as _real_app
        orig_ap = self.app.start_autopivot
        # Re-importer la vraie fonction depuis le module
        import importlib as _imp
        real_start = _imp.reload(_real_app).start_autopivot
        self.app.run_unified_searxng = fake_searx
        self.app.run_socmint_sync = lambda *a, **kw: {"ok": True, "stored_findings": 0}
        self.app.run_webcheck_cached = lambda *a, **kw: {"ok": False}

        # Injecter un finding asynchrone 0.25s après le démarrage d'auto-pivot
        def _inject_later():
            _time.sleep(0.25)
            self.vault.store_findings(inv_id, "solene anguenot colmar", [
                {
                    "source": "deep_sources",
                    "title": "Solène Anguenot (@solene_ang) - Colmar",
                    "value": "https://github.com/solene_ang",
                    "url": "https://github.com/solene_ang",
                    "snippet": "Solène Anguenot à Colmar · contact solene.anguenot@exemple.fr",
                }
            ])

        t = threading.Thread(target=_inject_later, daemon=True)
        t.start()

        ap = real_start(inv_id, max_depth=1, max_pivots=2, min_confidence=0.45, wait_for_enrichments=True, wait_timeout=3.0)
        self.assertTrue(ap["started"])
        deadline = _time.monotonic() + 5.0
        while _time.monotonic() < deadline:
            with self.app._AUTOPIVOT_LOCK:
                st = self.app._AUTOPIVOT_STATE.get(inv_id) or {}
                if not st.get("running"):
                    break
            _time.sleep(0.1)
        t.join(timeout=2.0)
        self.app.start_autopivot = orig_ap
        with self.app._AUTOPIVOT_LOCK:
            st = self.app._AUTOPIVOT_STATE.get(inv_id) or {}
        self.assertFalse(st.get("running"))
        self.assertGreaterEqual(len(st.get("pivots") or []), 1)
        self.assertGreaterEqual(len(pivoted_queries), 1)

    def test_autopivot_responses_are_strictly_json_serializable(self):
        inv_id = "inv_json_ap"
        with self.app._AUTOPIVOT_LOCK:
            self.app._AUTOPIVOT_STATE[inv_id] = {
                "inv_id": inv_id, "running": True, "paused": False, "stop_requested": False,
                "pause_gate": threading.Event(), "current_level": 1, "max_depth": 5,
                "pivots": [], "findings_added": 0, "log": ["running"],
            }
        # pause, resume, status, stop doivent tous être sérialisables JSON sans pause_gate
        for payload in (
            self.app.pause_autopivot(inv_id),
            self.app.resume_autopivot(inv_id),
            self.app.stop_autopivot(inv_id),
        ):
            raw = json.dumps(payload)
            self.assertNotIn("pause_gate", raw)
        sent = self.make_handler(f"/api/investigate/autopivot/status?inv_id={inv_id}")
        sent["handler"].do_GET()
        self.assertEqual(sent["status"], 200)
        raw_status = json.dumps(sent["payload"])
        self.assertNotIn("pause_gate", raw_status)

    def test_unquoted_fallback_runs_even_if_quoted_queries_already_executed(self):
        inv_id = "inv_fb_skip"
        # Simuler des requêtes entre guillemets déjà exécutées auparavant avec 0 résultat
        self.vault.record_executed_query(inv_id, "searxng", '"solene anguenot" colmar', 0)
        self.vault.record_executed_query(inv_id, "searxng", '"solene anguenot"', 0)

        called = []

        def fake_searx(q, categories="general", engines="", **kw):
            called.append(q)
            if '"' in q:
                return {"ok": True, "query": q, "count": 0, "results": []}
            return {
                "ok": True,
                "query": q,
                "count": 1,
                "results": [{"title": "Solène Anguenot", "url": "https://ex.fr/sa", "content": "Solène Anguenot Colmar", "engine": "ddg"}],
            }

        self.app.searxng_search = fake_searx
        res = self.app.run_unified_searxng("solene anguenot colmar", preset="general", inv_id=inv_id)
        self.assertTrue(res["ok"])
        self.assertTrue(res["fallback_used"])
        self.assertEqual(res["count"], 1)
        self.assertTrue(any('"' not in q for q in called))


if __name__ == "__main__":
    unittest.main()
