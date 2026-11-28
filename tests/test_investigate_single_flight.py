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
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "containers", "hub")))


class TestInvestigateSingleFlight(unittest.TestCase):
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
        handler.do_GET()
        self.assertEqual(sent.get("status"), 200)
        self.assertIs(sent["payload"]["ok"], True)
        self.assertTrue(sent["payload"]["status"]["running"])
        self.assertEqual(sent["payload"]["status"]["target"], "cible status")
        app._investigate_end(ok=True)


if __name__ == "__main__":
    unittest.main()
