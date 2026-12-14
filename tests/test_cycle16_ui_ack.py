#!/usr/bin/env python3
"""Cycle 16 regressions for browser UI acknowledgements and control API auth."""

import importlib
import io
import json
import os
import re
import sys
import tempfile
import unittest
from pathlib import Path


HUB_DIR = Path(__file__).resolve().parents[1] / "containers" / "hub"
sys.path.insert(0, str(HUB_DIR))


class _ReadTrackingStream(io.BytesIO):
    def __init__(self, value):
        super().__init__(value)
        self.read_calls = 0

    def read(self, size=-1):
        self.read_calls += 1
        return super().read(size)


class Cycle16UiAckTests(unittest.TestCase):
    def setUp(self):
        self._old_env = {
            name: os.environ.get(name)
            for name in ("HUB_DATA_DIR", "HUB_PORT", "HUB_ALLOWED_ORIGINS")
        }
        self._tmpdir = tempfile.TemporaryDirectory()
        os.environ["HUB_DATA_DIR"] = self._tmpdir.name
        os.environ["HUB_PORT"] = "8090"
        os.environ["HUB_ALLOWED_ORIGINS"] = ""

        import apikeys
        import app
        import control_service
        import sse_bus
        import ui_controller

        importlib.reload(apikeys)
        importlib.reload(sse_bus)
        importlib.reload(ui_controller)
        importlib.reload(control_service)
        importlib.reload(app)

        self.apikeys = apikeys
        self.app = app
        token = self.apikeys.issue_agent_token("cycle16-ui-ack", ["ui_pilot"])
        self.assertTrue(token["ok"], token.get("error"))
        self.ui_pilot_token = token["token"]

    def tearDown(self):
        self._tmpdir.cleanup()
        for name, value in self._old_env.items():
            if value is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = value

    def make_handler(self, path, *, body=None, token=None, overrides=None):
        sent = {}
        body_bytes = json.dumps(body or {}).encode("utf-8")

        class FakeHandler(self.app.HubHandler):
            def _send_json(self, payload, status=200):
                sent["payload"] = payload
                sent["status"] = status

        handler = FakeHandler.__new__(FakeHandler)
        handler.path = path
        handler.command = "POST"
        handler.headers = {
            "Host": "localhost:8090",
            "Origin": "http://localhost:8090",
            "Content-Type": "application/json",
            "Content-Length": str(len(body_bytes)),
        }
        if token:
            handler.headers["X-Agent-Token"] = token
        for name, value in (overrides or {}).items():
            if value is None:
                handler.headers.pop(name, None)
            else:
                handler.headers[name] = value
        handler.rfile = _ReadTrackingStream(body_bytes)
        sent["handler"] = handler
        return sent

    def test_browser_ack_accepts_same_origin_without_agent_token(self):
        sent = self.make_handler(
            "/api/ui/ack",
            body={"event_id": 17, "inv_id": "synthetic-cycle16"},
        )

        sent["handler"].do_POST()

        self.assertEqual(sent["status"], 200)
        self.assertTrue(sent["payload"]["ok"])
        self.assertTrue(sent["payload"]["ack"])
        self.assertEqual(sent["handler"].rfile.read_calls, 1)

    def test_browser_ack_rejects_bad_host_or_origin_before_reading_body(self):
        cases = (
            ("missing Origin", {"Origin": None}),
            ("malicious Origin", {"Origin": "https://attacker.invalid"}),
            ("missing Host", {"Host": None}),
            ("malicious Host", {"Host": "attacker.invalid:8090"}),
        )
        for label, overrides in cases:
            with self.subTest(label=label):
                sent = self.make_handler(
                    "/api/ui/ack",
                    body={"event_id": 18, "inv_id": "synthetic-cycle16"},
                    overrides=overrides,
                )

                sent["handler"].do_POST()

                self.assertEqual(sent["status"], 403)
                self.assertEqual(sent["handler"].rfile.read_calls, 0)

    def test_control_ack_still_requires_ui_pilot_token(self):
        sent = self.make_handler(
            "/api/v1/control/ui/ack",
            body={"event_id": 19, "inv_id": "synthetic-cycle16"},
        )

        sent["handler"].do_POST()

        self.assertEqual(sent["status"], 403)
        self.assertEqual(sent["handler"].rfile.read_calls, 0)

    def test_control_ack_accepts_provisioned_ui_pilot_scope(self):
        sent = self.make_handler(
            "/api/v1/control/ui/ack",
            body={"event_id": 20, "inv_id": "synthetic-cycle16"},
            token=self.ui_pilot_token,
        )

        sent["handler"].do_POST()

        self.assertEqual(sent["status"], 200)
        self.assertTrue(sent["payload"]["ok"])
        self.assertTrue(sent["payload"]["ack"])
        self.assertEqual(sent["handler"].rfile.read_calls, 1)

    def test_frontend_ack_uses_browser_route_without_control_token(self):
        source = (HUB_DIR / "static" / "js" / "11-events-init.js").read_text(encoding="utf-8")
        match = re.search(r"api\('/api/ui/ack'\s*,\s*\{(.*?)\}\)\.catch", source, re.DOTALL)

        self.assertIsNotNone(match, "le frontend doit poster l'acquittement vers /api/ui/ack")
        self.assertNotIn("X-Agent-Token", match.group(1))
