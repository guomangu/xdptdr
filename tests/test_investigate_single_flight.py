#!/usr/bin/env python3
"""
Tests du contrat « 1 recherche max à la fois » côté Hub (containers/hub/app.py) :
  1. `_investigate_begin` verrouille (2e appel -> False) et `_investigate_end` libère
  2. `investigate_status()` expose l'état (running, target, started_at, ok) pour que l'UI
     puisse ré-afficher une recherche en cours (même après rechargement de page)
  3. Le handler `POST /api/investigate` répond 409 {busy: true, running: {...}} si une
     recherche est déjà en cours, et libère toujours le verrou (finally / exception)
"""

import importlib
import itertools
import json
import os
import sys
import tempfile
import threading
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "containers", "hub")))

LOCAL_TEST_HEADERS = {
    "Host": "127.0.0.1:8090",
    "Origin": "http://127.0.0.1:8090",
}


class TestInvestigateSingleFlight(unittest.TestCase):
    def setUp(self):
        self._previous_hub_port = os.environ.get("HUB_PORT")
        self._previous_allowed_origins = os.environ.get("HUB_ALLOWED_ORIGINS")
        os.environ["HUB_PORT"] = "8090"
        os.environ["HUB_ALLOWED_ORIGINS"] = "http://127.0.0.1:8090"
        self._tmpdir = tempfile.TemporaryDirectory()
        os.environ["HUB_DATA_DIR"] = self._tmpdir.name
        import vault
        import app
        importlib.reload(vault)
        importlib.reload(app)
        self.vault = vault
        self.app = app
        self.vault.init_db()
        # s'assurer qu'aucun verrou n'est pris d'un test précédent
        try:
            self.app._INVESTIGATE_LOCK.release()
        except RuntimeError:
            pass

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

    def test_lock_is_exclusive_and_status_is_exposed(self):
        self.assertTrue(self.app._investigate_begin("guillaume anguenot colmar", ""))
        self.assertFalse(self.app._investigate_begin("autre cible", ""))  # 1 max
        st = self.app.investigate_status()
        self.assertTrue(st["running"])
        self.assertEqual(st["target"], "guillaume anguenot colmar")
        self.assertTrue(st["started_at"])
        self.app._investigate_end(ok=True)
        st = self.app.investigate_status()
        self.assertFalse(st["running"])
        self.assertIs(st["ok"], True)
        self.assertTrue(st["finished_at"])
        # le verrou est bien libéré
        self.assertTrue(self.app._investigate_begin("nouvelle cible", ""))
        self.app._investigate_end(ok=False, error="boom")
        st = self.app.investigate_status()
        self.assertIs(st["ok"], False)
        self.assertEqual(st["error"], "boom")

    def test_handler_returns_409_busy_when_locked(self):
        """Simule le handler POST /api/investigate avec le verrou déjà pris."""
        app = self.app
        self.assertTrue(app._investigate_begin("cible en cours", "inv123"))

        sent = {}

        class FakeHandler(app.HubHandler):
            def _send_json(self, payload, status=200):
                sent["payload"] = payload
                sent["status"] = status

            def _read_json_body(self):
                return {"target": "deuxieme cible"}

        import urllib.parse
        handler = FakeHandler.__new__(FakeHandler)
        handler.path = "/api/investigate?" + urllib.parse.urlencode({})
        handler.headers = dict(LOCAL_TEST_HEADERS)
        # contourner BaseHTTPRequestHandler.__init__
        handler.do_POST()
        self.assertEqual(sent.get("status"), 409)
        self.assertIs(sent["payload"].get("ok"), False)
        self.assertIs(sent["payload"].get("busy"), True)
        self.assertIn("running", sent["payload"])
        self.assertTrue(sent["payload"]["running"]["running"])
        # le verrou initial est toujours pris (la 2e requête ne l'a pas libéré)
        self.assertFalse(app._investigate_begin("encore", ""))
        app._investigate_end(ok=True)

    def test_get_status_route_returns_state(self):
        app = self.app
        app._investigate_begin("cible status", "invX")
        sent = {}

        class FakeHandler(app.HubHandler):
            def _send_json(self, payload, status=200):
                sent["payload"] = payload
                sent["status"] = status

        handler = FakeHandler.__new__(FakeHandler)
        handler.path = "/api/investigate/status?"
        handler.headers = dict(LOCAL_TEST_HEADERS)
        handler.do_GET()
        self.assertEqual(sent.get("status"), 200)
        self.assertIs(sent["payload"]["ok"], True)
        self.assertTrue(sent["payload"]["status"]["running"])
        self.assertEqual(sent["payload"]["status"]["target"], "cible status")
        self.assertNotIn("enrichment_job_id", sent["payload"]["status"])
        app._investigate_end(ok=True)

    def test_reload_during_active_post_reattaches_opaque_enrichment_job_until_terminal(self):
        """The no-ID legacy status route exposes only the active job token for reload recovery."""
        app = self.app
        registry = app._ENRICHMENT_JOB_REGISTRY
        worker_started = threading.Event()
        allow_worker_to_finish = threading.Event()
        post_paused = threading.Event()
        allow_post_to_finish = threading.Event()
        callback_finished = threading.Event()
        post_handler = None
        post_errors = []
        original_perform = app.perform_investigation
        original_finish = registry.finish

        def finish_and_signal(*args, **kwargs):
            result = original_finish(*args, **kwargs)
            callback_finished.set()
            return result

        def blocked_worker():
            worker_started.set()
            allow_worker_to_finish.wait(timeout=3)

        def synthetic_perform_investigation(**kwargs):
            job_id = kwargs["enrichment_job_id"]
            self.assertTrue(app._start_tracked_background(job_id, "person_enrich", blocked_worker))
            self.assertTrue(app.seal_enrichment_job(job_id))
            post_paused.set()
            allow_post_to_finish.wait(timeout=3)
            return {
                "ok": True,
                "investigation": {"id": "SYNTHETIC_INVESTIGATION_MARKER", "target": "SYNTHETIC_TARGET_MARKER"},
            }

        class FakePostHandler(app.HubHandler):
            def _send_json(self, payload, status=200):
                self.sent = {"payload": payload, "status": status}

            def _read_json_body(self):
                return {
                    "target": "SYNTHETIC_TARGET_MARKER",
                    "run_searxng": False,
                    "run_external_enrichments": False,
                    "auto_archive": False,
                    "auto_forensics": False,
                }

        def run_post():
            try:
                post_handler.path = "/api/investigate"
                post_handler.do_POST()
            except Exception as exc:  # surfaced to the test thread after cleanup
                post_errors.append(type(exc).__name__)

        registry.finish = finish_and_signal
        app.perform_investigation = synthetic_perform_investigation
        try:
            post_handler = FakePostHandler.__new__(FakePostHandler)
            post_handler.headers = dict(LOCAL_TEST_HEADERS)
            post_handler.sent = {}
            post_thread = threading.Thread(target=run_post, daemon=True)
            post_thread.start()
            self.assertTrue(post_paused.wait(timeout=2), "synthetic POST did not reach its paused stage")
            self.assertTrue(worker_started.wait(timeout=2), "synthetic enrichment worker did not start")

            # Simulate a reload while the POST response is still pending. The legacy GET has no job_id.
            during_post = self._status_handler("/api/investigate/status")
            during_post.do_GET()
            initial_status = during_post.sent["payload"]["status"]
            job_id = initial_status.get("enrichment_job_id")
            self.assertTrue(initial_status["running"])
            self.assertIsInstance(job_id, str)
            self.assertRegex(job_id, r"^[A-Za-z0-9_-]{8,64}$")
            self.assertEqual(set(initial_status) - {"enrichment_job_id"}, {
                "running", "target", "inv_id", "started_at", "finished_at", "ok", "error",
            })

            # A reloaded client can use the opaque token to recover the real worker state.
            running = self._status_handler(f"/api/investigate/status?job_id={job_id}")
            running.do_GET()
            self.assertEqual(running.sent["payload"]["tracked_enrichment_status"], "running")
            self.assertEqual(running.sent["payload"]["enrichment_tasks"][0]["status"], "running")

            allow_post_to_finish.set()
            post_thread.join(timeout=2)
            self.assertFalse(post_thread.is_alive(), "synthetic POST did not finish")
            self.assertEqual(post_errors, [])
            self.assertEqual(post_handler.sent["status"], 200)
            # The main search may finish before enrichments; keep the token available for a later reload.
            after_post = self._status_handler("/api/investigate/status")
            after_post.do_GET()
            self.assertFalse(after_post.sent["payload"]["status"]["running"])
            self.assertEqual(after_post.sent["payload"]["status"].get("enrichment_job_id"), job_id)

            allow_worker_to_finish.set()
            self.assertTrue(callback_finished.wait(timeout=2), "tracked callback did not reach terminal state")
            completed = self._status_handler(f"/api/investigate/status?job_id={job_id}")
            completed.do_GET()
            self.assertEqual(completed.sent["payload"]["tracked_enrichment_status"], "complete")
            self.assertEqual(completed.sent["payload"]["enrichment_tasks"][0]["status"], "complete")

            terminal_status = self._status_handler("/api/investigate/status")
            terminal_status.do_GET()
            self.assertNotIn("enrichment_job_id", terminal_status.sent["payload"]["status"])
            job_projection = json.dumps(running.sent["payload"])
            # Existing legacy status fields (including its existing target) are preserved;
            # the newly additive job projection remains an opaque-ID/scalar-only view.
            self.assertNotIn("SYNTHETIC_TARGET_MARKER", job_projection)
            self.assertNotIn("SYNTHETIC_INVESTIGATION_MARKER", job_projection)
            self.assertNotIn("query", job_projection.lower())
            self.assertNotIn("contact", job_projection.lower())
        finally:
            allow_post_to_finish.set()
            allow_worker_to_finish.set()
            app.perform_investigation = original_perform
            registry.finish = original_finish
            if post_handler is not None:
                # Ensure a failing assertion cannot leave the single-flight lock held.
                if 'post_thread' in locals():
                    post_thread.join(timeout=1)
            try:
                app._INVESTIGATE_LOCK.release()
            except RuntimeError:
                pass

    def test_enrichment_status_waits_for_actual_worker_callback(self):
        registry = self.app._ENRICHMENT_JOB_REGISTRY
        job_id = registry.create()
        self.assertTrue(job_id)
        worker_started = threading.Event()
        allow_worker_to_finish = threading.Event()
        callback_done = threading.Event()
        original_finish = registry.finish

        def finish_and_signal(*args, **kwargs):
            result = original_finish(*args, **kwargs)
            callback_done.set()
            return result

        registry.finish = finish_and_signal

        def synthetic_worker():
            worker_started.set()
            allow_worker_to_finish.wait(timeout=2)

        try:
            self.assertTrue(self.app._start_tracked_background(job_id, "person_enrich", synthetic_worker))
            self.assertTrue(registry.seal(job_id))
            self.assertTrue(worker_started.wait(timeout=2))

            handler = self._status_handler(f"/api/investigate/status?job_id={job_id}")
            handler.do_GET()
            self.assertEqual(handler.sent["payload"]["tracked_enrichment_status"], "running")
            self.assertEqual(handler.sent["payload"]["enrichment_tasks"][0]["status"], "running")

            allow_worker_to_finish.set()
            self.assertTrue(callback_done.wait(timeout=2))
        finally:
            allow_worker_to_finish.set()
            registry.finish = original_finish
        handler = self._status_handler(f"/api/investigate/status?job_id={job_id}")
        handler.do_GET()
        payload = handler.sent["payload"]
        self.assertEqual(payload["tracked_enrichment_status"], "complete")
        self.assertEqual(payload["enrichment_tasks"][0]["status"], "complete")
        self.assertEqual(payload["enrichment_tasks"][0]["completed"], 1)
        self.assertNotIn("target", payload)
        self.assertNotIn("query", payload)
        self.assertEqual(
            payload["autonomous_monitors"],
            {"spiderfoot_requested": False, "autopivot_requested": False},
        )
        self.assertNotIn("contact", json.dumps(payload).lower())
        self.assertNotIn("SYNTHETIC_PRIVATE_MARKER", json.dumps(payload))

    def test_enrichment_worker_failure_is_generic_and_terminal(self):
        registry = self.app._ENRICHMENT_JOB_REGISTRY
        job_id = registry.create()
        callback_done = threading.Event()
        original_finish = registry.finish

        def finish_and_signal(*args, **kwargs):
            result = original_finish(*args, **kwargs)
            callback_done.set()
            return result

        registry.finish = finish_and_signal

        def fail_synthetically():
            raise RuntimeError("SYNTHETIC_PRIVATE_MARKER")

        try:
            self.assertTrue(self.app._start_tracked_background(job_id, "github", fail_synthetically))
            self.assertTrue(registry.seal(job_id))
            self.assertTrue(callback_done.wait(timeout=2))
        finally:
            registry.finish = original_finish

        handler = self._status_handler(f"/api/investigate/status?job_id={job_id}")
        handler.do_GET()
        payload = handler.sent["payload"]
        self.assertEqual(payload["tracked_enrichment_status"], "failed")
        self.assertEqual(payload["enrichment_tasks"][0]["status"], "failed")
        self.assertEqual(payload["enrichment_tasks"][0]["failed"], 1)
        self.assertNotIn("SYNTHETIC_PRIVATE_MARKER", json.dumps(payload))

    def test_unknown_enrichment_job_is_generic_and_does_not_echo_token(self):
        marker = "opaque-unknown-fixture-token"
        handler = self._status_handler(f"/api/investigate/status?job_id={marker}")
        handler.do_GET()
        self.assertEqual(handler.sent["status"], 404)
        self.assertNotIn(marker, json.dumps(handler.sent["payload"]))

    def test_ambiguous_enrichment_job_query_is_rejected_without_echo(self):
        marker = "opaque-invalid-fixture-token"
        handler = self._status_handler(
            f"/api/investigate/status?job_id={marker}&job_id=opaque-second-fixture-token"
        )
        handler.do_GET()
        self.assertEqual(handler.sent["status"], 400)
        self.assertNotIn(marker, json.dumps(handler.sent["payload"]))

    def _status_handler(self, path):
        app = self.app

        class FakeHandler(app.HubHandler):
            def _send_json(self, payload, status=200):
                self.sent = {"payload": payload, "status": status}

        handler = FakeHandler.__new__(FakeHandler)
        handler.path = path
        handler.headers = dict(LOCAL_TEST_HEADERS)
        handler.sent = {}
        return handler


class TestEnrichmentJobRegistry(unittest.TestCase):
    def setUp(self):
        from enrichment_jobs import EnrichmentJobRegistry

        self.now = [0.0]
        tokens = itertools.count(1)
        self.registry = EnrichmentJobRegistry(
            clock=lambda: self.now[0],
            token_factory=lambda: f"opaque-fixture-{next(tokens)}",
            ttl_seconds=1,
            max_jobs=2,
        )

    def test_task_is_not_complete_until_registry_is_sealed(self):
        job_id = self.registry.create()
        self.assertTrue(self.registry.register(job_id, "person_enrich"))
        self.assertTrue(self.registry.start(job_id, "person_enrich"))
        self.assertTrue(self.registry.finish(job_id, "person_enrich"))

        self.assertEqual(self.registry.get(job_id)["tracked_enrichment_status"], "running")
        self.assertTrue(self.registry.seal(job_id))
        projection = self.registry.get(job_id)
        self.assertEqual(projection["tracked_enrichment_status"], "complete")
        self.assertEqual(projection["enrichment_tasks"][0]["status"], "complete")

    def test_failed_task_is_terminal_without_raw_error_fields(self):
        job_id = self.registry.create()
        self.assertTrue(self.registry.register(job_id, "deep_sources"))
        self.assertTrue(self.registry.start(job_id, "deep_sources"))
        self.assertTrue(self.registry.finish(job_id, "deep_sources", failed=True))
        self.registry.seal(job_id)

        projection = self.registry.get(job_id)
        self.assertEqual(projection["tracked_enrichment_status"], "failed")
        task = projection["enrichment_tasks"][0]
        self.assertEqual(task["failed"], 1)
        self.assertEqual(set(task), {"name", "status", "scheduled", "completed", "failed"})
        self.assertNotIn("error", json.dumps(projection).lower())

    def test_repeated_task_name_waits_for_every_scheduled_worker(self):
        job_id = self.registry.create()
        for _ in range(2):
            self.assertTrue(self.registry.register(job_id, "gravatar"))
            self.assertTrue(self.registry.start(job_id, "gravatar"))
        self.assertTrue(self.registry.seal(job_id))

        self.assertTrue(self.registry.finish(job_id, "gravatar"))
        projection = self.registry.get(job_id)
        task = projection["enrichment_tasks"][0]
        self.assertEqual(projection["tracked_enrichment_status"], "running")
        self.assertEqual(task["scheduled"], 2)
        self.assertEqual(task["completed"], 1)

        self.assertTrue(self.registry.finish(job_id, "gravatar"))
        self.assertEqual(self.registry.get(job_id)["tracked_enrichment_status"], "complete")

    def test_requested_autonomous_monitors_are_projected_as_boolean_flags(self):
        job_id = self.registry.create()
        self.assertTrue(self.registry.set_monitors(job_id, spiderfoot_requested=True))
        self.assertTrue(self.registry.seal(job_id))

        projection = self.registry.get(job_id)
        self.assertEqual(projection["tracked_enrichment_status"], "complete")
        self.assertEqual(
            projection["autonomous_monitors"],
            {"spiderfoot_requested": True, "autopivot_requested": False},
        )

    def test_unknown_task_names_are_rejected(self):
        job_id = self.registry.create()
        self.assertFalse(self.registry.register(job_id, "SYNTHETIC_QUERY_MARKER"))
        self.assertEqual(self.registry.get(job_id)["enrichment_tasks"], [])

    def test_ttl_keeps_active_jobs_and_cap_evicts_only_terminal_jobs(self):
        active_job_ids = [self.registry.create() for _ in range(2)]
        for job_id in active_job_ids:
            self.assertTrue(self.registry.register(job_id, "github"))
            self.assertTrue(self.registry.start(job_id, "github"))
            self.assertTrue(self.registry.seal(job_id))

        self.now[0] = 0.5
        self.assertIsNone(self.registry.create())
        self.assertEqual(self.registry.prune(), 0)
        for job_id in active_job_ids:
            self.assertEqual(self.registry.get(job_id)["tracked_enrichment_status"], "running")

        self.assertTrue(self.registry.finish(active_job_ids[0], "github"))
        replacement = self.registry.create()
        self.assertTrue(replacement)
        self.assertIsNone(self.registry.get(active_job_ids[0]))
        self.assertEqual(self.registry.get(active_job_ids[1])["tracked_enrichment_status"], "running")
        self.assertTrue(self.registry.seal(replacement))

        self.now[0] = 1.1
        self.assertEqual(self.registry.prune(), 0)
        self.assertEqual(self.registry.get(active_job_ids[1])["tracked_enrichment_status"], "running")

        self.now[0] = 1.6
        self.assertEqual(self.registry.prune(), 1)
        self.assertIsNone(self.registry.get(replacement))
        self.assertEqual(self.registry.get(active_job_ids[1])["tracked_enrichment_status"], "running")


if __name__ == "__main__":
    unittest.main()
