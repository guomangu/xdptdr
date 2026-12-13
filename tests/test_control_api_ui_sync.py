#!/usr/bin/env python3
"""
Plan d'amélioration §1 — Sprint 2 : API de contrôle `/api/v1/control/*`,
UIController + synchronisation SSE `control.*` (ui_controller.py,
routes/control_api_routes.py, control_service.py, 11-events-init.js).
"""

import importlib
import io
import json
import os
import sys
import tempfile
import unittest
import urllib.parse

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "containers", "hub")))


class ControlApiTestBase(unittest.TestCase):
    def setUp(self):
        self._tmpdir = tempfile.TemporaryDirectory()
        os.environ["HUB_DATA_DIR"] = self._tmpdir.name
        import apikeys
        import agent_audit
        import keyless_cache
        import vault
        import app
        import sse_bus
        import ui_controller
        import control_service
        importlib.reload(apikeys)
        importlib.reload(agent_audit)
        importlib.reload(keyless_cache)
        importlib.reload(vault)
        importlib.reload(ui_controller)
        importlib.reload(control_service)
        importlib.reload(app)
        self.apikeys = apikeys
        self.agent_audit = agent_audit
        self.vault = vault
        self.app = app
        self.sse_bus = sse_bus
        self.ui = ui_controller
        self.control = control_service
        token = self.apikeys.issue_agent_token("control-api-test", ["admin_opsec"])
        self.assertTrue(token["ok"], token.get("error"))
        self.agent_token = token["token"]
        self.vault.init_db()

    def tearDown(self):
        self._tmpdir.cleanup()

    def make_handler(self, path, body=None, include_token=True):
        app = self.app
        sent = {}

        class FakeHandler(app.HubHandler):
            def _send_json(self, payload, status=200):
                sent["payload"] = payload
                sent["status"] = status

        handler = FakeHandler.__new__(FakeHandler)
        handler.path = path
        port = os.environ.get("HUB_PORT", "8090")
        handler.headers = {
            "Host": f"localhost:{port}",
            "Origin": f"http://localhost:{port}",
            "Content-Type": "application/json",
        }
        if include_token:
            handler.headers["X-Agent-Token"] = self.agent_token
        body_bytes = json.dumps(body or {}).encode("utf-8")
        handler.headers["Content-Length"] = str(len(body_bytes))
        handler.rfile = io.BytesIO(body_bytes)
        sent["handler"] = handler
        return sent


class TestUIController(ControlApiTestBase):
    def test_state_and_command_publish_sse(self):
        ctrl = self.ui.get_ui_controller()
        st = ctrl.get_state()
        self.assertTrue(st["ok"])
        self.assertIn("dossiers", st["views"])

        res = ctrl.apply_command({
            "action": "focus_node",
            "payload": {"view": "graph", "node_id": "ent_98a4f", "zoom": 1.4, "open_inspector": True,
                        "banner": {"level": "info", "title": "Pivot IA détecté", "message": "C=0.91"}},
        }, inv_id="inv_ui")
        self.assertTrue(res["ok"])
        self.assertEqual(res["ui"]["selected_node_id"], "ent_98a4f")
        self.assertTrue(res["ui"]["inspector_open"])

        events = self.sse_bus.BUS.get_since("inv_ui", 0)
        names = [e["event"] for e in events]
        self.assertIn("control.ui.focus_node", names)
        ev = next(e for e in events if e["event"] == "control.ui.focus_node")
        self.assertEqual(ev["data"]["payload"]["node_id"], "ent_98a4f")
        self.assertEqual(ev["data"]["payload"]["banner"]["title"], "Pivot IA détecté")

        bad = ctrl.apply_command({"action": "destroy_everything", "payload": {}}, inv_id="inv_ui")
        self.assertFalse(bad["ok"])

    def test_navigate_and_ack(self):
        ctrl = self.ui.get_ui_controller()
        res = ctrl.apply_command({"action": "navigate_view", "payload": {"view": "vault"}}, inv_id="inv_ui2")
        self.assertTrue(res["ok"])
        self.assertEqual(res["ui"]["active_view"], "vault")
        ack = ctrl.ack(123, inv_id="inv_ui2")
        self.assertTrue(ack["ok"])
        events = [e["event"] for e in self.sse_bus.BUS.get_since("inv_ui2", 0)]
        self.assertIn("control.state.sync", events)


class TestControlApiRoutes(ControlApiTestBase):
    def test_investigations_lifecycle_via_http(self):
        sent = self.make_handler("/api/v1/control/investigations", {"title": "Test", "target": "alice@example.org", "tags": ["test"], "opsec_profile": "hybrid"})
        sent["handler"].do_POST()
        self.assertEqual(sent["status"], 200)
        self.assertTrue(sent["payload"]["ok"])
        inv_id = sent["payload"]["investigation"]["id"]
        self.assertTrue(inv_id.startswith("inv_"))

        sent2 = self.make_handler("/api/v1/control/investigations")
        sent2["handler"].do_GET()
        self.assertEqual(sent2["status"], 200)
        invs = sent2["payload"]["investigations"]
        self.assertEqual(len(invs), 1)
        self.assertEqual(invs[0]["id"], inv_id)
        self.assertTrue(invs[0]["active"])
        self.assertIn("integrity_hash", invs[0]["metrics"])

        # activation publie un événement de navigation UI
        sent3 = self.make_handler(f"/api/v1/control/investigations/{inv_id}/activate", {})
        sent3["handler"].do_POST()
        self.assertTrue(sent3["payload"]["ok"])
        events = [e["event"] for e in self.sse_bus.BUS.get_since(inv_id, 0)]
        self.assertIn("control.ui.navigate", events)
        self.assertIn("investigation.activated", events)

    def test_ui_state_and_command_via_http(self):
        sent = self.make_handler("/api/v1/control/ui/state")
        sent["handler"].do_GET()
        self.assertTrue(sent["payload"]["ok"])
        self.assertIn("ui", sent["payload"])

        sent2 = self.make_handler("/api/v1/control/ui/command", {"action": "focus_node", "payload": {"view": "graph", "node_id": "n1"}})
        sent2["handler"].do_POST()
        self.assertTrue(sent2["payload"]["ok"])

        sent3 = self.make_handler("/api/v1/control/ui/state")
        sent3["handler"].do_GET()
        self.assertEqual(sent3["payload"]["ui"]["selected_node_id"], "n1")

    def test_vault_state_and_entity_and_correlate(self):
        self.vault.store_findings("inv_ctl", "alice@example.org", [
            {"source": "searxng", "title": "Profil", "value": "https://example.org/alice", "url": "https://example.org/alice"},
        ])
        sent = self.make_handler("/api/v1/control/vault/inv_ctl/state")
        sent["handler"].do_GET()
        self.assertTrue(sent["payload"]["ok"])
        self.assertIn("nodes", sent["payload"])
        self.assertIn("edges", sent["payload"])
        self.assertIn("integrity_hash", sent["payload"])

        sent2 = self.make_handler("/api/v1/control/vault/inv_ctl/entities", {
            "entity": {"type": "email", "value": "alice@example.org", "source": "ai_agent", "confidence": 0.9, "reasoning": "agent IA"}
        })
        sent2["handler"].do_POST()
        self.assertTrue(sent2["payload"]["ok"])
        self.assertGreaterEqual(sent2["payload"]["stored"], 0)

        sent3 = self.make_handler("/api/v1/control/vault/inv_ctl/correlate", {})
        sent3["handler"].do_POST()
        self.assertTrue(sent3["payload"]["ok"])

    def test_jobs_run_and_status(self):
        sent = self.make_handler("/api/v1/control/jobs/run", {
            "investigation_id": "inv_job", "query": "alice@example.org", "entity_type": "email",
            "connectors": ["connecteur_inexistant_pour_test"], "async": False, "max_budget": 3,
        })
        sent["handler"].do_POST()
        self.assertTrue(sent["payload"]["ok"])
        job_id = sent["payload"]["job_id"]
        self.assertEqual(sent["payload"]["status"], "done")

        sent2 = self.make_handler(f"/api/v1/control/jobs/{job_id}")
        sent2["handler"].do_GET()
        self.assertTrue(sent2["payload"]["ok"])
        self.assertEqual(sent2["payload"]["job"]["status"], "done")

        sent3 = self.make_handler(f"/api/v1/control/jobs/{job_id}/cancel", {})
        sent3["handler"].do_POST()
        self.assertTrue(sent3["payload"]["ok"])
        self.assertTrue(sent3["payload"]["already_finished"])

    def test_connectors_catalog_and_health(self):
        sent = self.make_handler("/api/v1/control/connectors")
        sent["handler"].do_GET()
        self.assertTrue(sent["payload"]["ok"])
        names = [c["name"] for c in sent["payload"]["connectors"]]
        self.assertIn("keyless_net", names)
        for c in sent["payload"]["connectors"]:
            self.assertIn("capabilities", c)
            self.assertIn("network_policy", c)
            self.assertIn("health", c)

        sent2 = self.make_handler("/api/v1/control/system/health")
        sent2["handler"].do_GET()
        self.assertTrue(sent2["payload"]["ok"])
        self.assertEqual(len(sent2["payload"]["containers"]), 9)
        self.assertIn("tor", sent2["payload"])

    def test_opsec_policy_and_rotate(self):
        sent = self.make_handler("/api/v1/control/opsec/policy", {"mode": "strict_tor"})
        sent["handler"].do_POST()
        self.assertTrue(sent["payload"]["ok"])
        self.assertEqual(sent["payload"]["policy"], "strict_tor")

        import opsec_router
        self.assertEqual(opsec_router.get_policy(), "strict_tor")
        opsec_router.set_policy("hybrid")

        # clearnet exige human_confirmed -> pending_approval
        sent2 = self.make_handler("/api/v1/control/opsec/policy", {"mode": "clearnet"})
        sent2["handler"].do_POST()
        self.assertFalse(sent2["payload"]["ok"])
        self.assertTrue(sent2["payload"]["pending_approval"])

    def test_scopes_and_audit(self):
        tok = self.apikeys.issue_agent_token("agent-test", ["read_only"])
        self.assertTrue(tok["ok"])
        self.assertTrue(tok["token"].startswith("xdptdr_"))
        ok_read = self.apikeys.authorize_token(tok["token"], "read_only")
        self.assertTrue(ok_read["ok"])
        ko = self.apikeys.authorize_token(tok["token"], "analyst")
        self.assertFalse(ko["ok"])
        ko2 = self.apikeys.authorize_token("mauvais-token", "read_only")
        self.assertFalse(ko2["ok"])

        # sans header -> 403 quand des tokens existent
        sent = self.make_handler("/api/v1/control/system/health", include_token=False)
        sent["handler"].do_GET()
        self.assertEqual(sent["status"], 403)

        # audit jsonl append-only
        self.agent_audit.log_call(actor="agent-test", tool="list_connectors", params={}, result={"ok": True}, duration_ms=1.5, scope="read_only")
        entries = self.agent_audit.read_audit(limit=10)
        self.assertTrue(any(e["tool"] == "list_connectors" and e["actor"] == "agent-test" for e in entries))

    def test_delete_requires_human_confirmation(self):
        sent = self.make_handler("/api/v1/control/investigations", {"target": "cible.test"})
        sent["handler"].do_POST()
        inv_id = sent["payload"]["investigation"]["id"]

        sent2 = self.make_handler(f"/api/v1/control/investigations/{inv_id}/delete", {})
        sent2["handler"].do_POST()
        self.assertFalse(sent2["payload"]["ok"])
        self.assertTrue(sent2["payload"]["pending_approval"])

        sent3 = self.make_handler(f"/api/v1/control/investigations/{inv_id}/delete", {"human_confirmed": True})
        sent3["handler"].do_POST()
        self.assertTrue(sent3["payload"]["ok"])


class TestPivotEngineBounds(ControlApiTestBase):
    def test_entropy_thresholds(self):
        import pivot_engine
        self.assertGreaterEqual(pivot_engine.entity_entropy_norm("email", "alice@proton.me"), pivot_engine.TAU_H)
        self.assertLess(pivot_engine.entity_entropy_norm("keyword", "admin"), pivot_engine.TAU_H)
        self.assertLess(pivot_engine.entity_entropy_norm("keyword", "contact"), pivot_engine.TAU_H)
        d = pivot_engine.should_pivot("email", "alice@proton.me", depth=1, budget_used=0, max_budget=15, max_depth=2)
        self.assertTrue(d["pivot"])
        d2 = pivot_engine.should_pivot("email", "alice@proton.me", depth=2, budget_used=0, max_budget=15, max_depth=2)
        self.assertTrue(d2["pivot"])
        d3 = pivot_engine.should_pivot("email", "alice@proton.me", depth=3, budget_used=0, max_budget=15, max_depth=2)
        self.assertFalse(d3["pivot"])
        self.assertEqual(d3["reasons"]["fail"], "max_depth_reached")
        d4 = pivot_engine.should_pivot("keyword", "admin", depth=1, budget_used=0)
        self.assertFalse(d4["pivot"])
        self.assertEqual(d4["reasons"]["fail"], "entropy_below_tau")
        d5 = pivot_engine.should_pivot("email", "alice@proton.me", depth=1, budget_used=15, max_budget=15)
        self.assertFalse(d5["pivot"])
        self.assertEqual(d5["reasons"]["fail"], "budget_exhausted")

    def test_single_flight_and_recursive_expansion(self):
        import pivot_engine
        key = pivot_engine.single_flight_key("socmint", "alice_dev")
        self.assertTrue(pivot_engine.mark_in_flight(key))
        self.assertFalse(pivot_engine.mark_in_flight(key))
        self.assertTrue(pivot_engine.is_in_flight(key))
        pivot_engine.unmark_in_flight(key)
        self.assertFalse(pivot_engine.is_in_flight(key))

        calls = []

        def fake_run(inv_id, etype, value, options=None):
            calls.append((etype, value))
            next_candidate = {
                "username": {"type": "email", "value": "alice@b.co", "priority": 0.9},
                "email": {"type": "domain", "value": "b.co", "priority": 0.9},
            }.get(etype)
            return [{
                "connector": "fake",
                "value": value,
                "pivot_candidates": [next_candidate] if next_candidate else [],
            }]

        summary = pivot_engine.expand_recursive(
            "inv_piv", "username", "alice_dev", max_depth=2, max_budget=10,
            run_fn=fake_run, sse_publish=lambda i, e, d: self.sse_bus.publish(i, e, d),
        )
        self.assertTrue(summary["ok"])
        self.assertEqual(summary["run"], 2)
        self.assertEqual(calls, [("username", "alice_dev"), ("email", "alice@b.co")])
        self.assertNotIn(("domain", "b.co"), calls)
        self.assertEqual(summary["depth_max"], 2)
        events = [e["event"] for e in self.sse_bus.BUS.get_since("inv_piv", 0)]
        self.assertIn("pivot.progress", events)

    def test_edge_labels_and_multi_axis(self):
        import vault_correlator
        self.assertEqual(vault_correlator.classify_edge_label(0.91), "confirmed")
        self.assertEqual(vault_correlator.classify_edge_label(0.70), "probable")
        self.assertEqual(vault_correlator.classify_edge_label(0.30), "hypothesis")
        c = vault_correlator.aggregate_confidence_axes([(1.0, 0.9), (0.8, 0.5)])
        self.assertAlmostEqual(c, 1 - (1 - 0.9) * (1 - 0.4), places=5)


class TestOpsecRouter(ControlApiTestBase):
    def test_classify_and_fail_closed(self):
        import opsec_router
        self.assertEqual(opsec_router.classify_traffic("http://abc.onion/path"), opsec_router.LEVEL_3_DARKWEB)
        self.assertEqual(opsec_router.classify_traffic("example.fr", connector="netrecon"), opsec_router.LEVEL_2_ACTIVE_OSINT)
        self.assertEqual(opsec_router.classify_traffic("crt.sh", connector="keyless_net"), opsec_router.LEVEL_1_PUBLIC_API)
        route = opsec_router.route_for("http://abc.onion/", connector="darkweb_search")
        self.assertEqual(route["route"], "tor_socks5")
        self.assertTrue(route["fail_closed"])

    def test_blocked_status_triggers_alert(self):
        import opsec_router
        opsec_router.reset_block_counters()
        res = opsec_router.handle_blocked_status(403, inv_id="inv_op", target="example.fr")
        self.assertTrue(res["handled"])
        events = [e for e in self.sse_bus.BUS.get_since("inv_op", 0) if e["event"] == "opsec.alert"]
        self.assertTrue(events)
        self.assertEqual(events[-1]["data"]["status"], 403)
        res2 = opsec_router.handle_blocked_status(200, inv_id="inv_op")
        self.assertFalse(res2["handled"])


if __name__ == "__main__":
    unittest.main()
