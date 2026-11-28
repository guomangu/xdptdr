#!/usr/bin/env python3
"""
Plan d'amélioration §1.5 — Sprint 3 : passerelle MCP étendue (resources
`xdptdr://`, 8 nouveaux outils de contrôle délégués à control_service,
scopes apikeys, journal d'audit agent_audit.jsonl).
"""

import importlib
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "containers", "hub")))


class TestMcpControlPlane(unittest.TestCase):
    def setUp(self):
        self._tmpdir = tempfile.TemporaryDirectory()
        os.environ["HUB_DATA_DIR"] = self._tmpdir.name
        import apikeys
        import agent_audit
        import keyless_cache
        import vault
        import app
        import mcp_server
        import ui_controller
        import control_service
        importlib.reload(apikeys)
        importlib.reload(agent_audit)
        importlib.reload(keyless_cache)
        importlib.reload(vault)
        importlib.reload(ui_controller)
        importlib.reload(control_service)
        importlib.reload(mcp_server)
        importlib.reload(app)
        self.apikeys = apikeys
        self.agent_audit = agent_audit
        self.vault = vault
        self.app = app
        self.mcp = mcp_server
        self.control = control_service
        self.vault.init_db()

    def tearDown(self):
        self._tmpdir.cleanup()

    def _call(self, method, params=None, req_id=1):
        payload = {"jsonrpc": "2.0", "id": req_id, "method": method}
        if params is not None:
            payload["params"] = params
        return self.app.dispatch_mcp(payload)

    def test_tools_list_includes_control_plane_tools(self):
        res = self._call("tools/list")
        tools = [t["name"] for t in res["result"]["tools"]]
        for legacy in ("osint_search_vault", "osint_get_tree", "osint_investigate", "osint_vpn_rotate"):
            self.assertIn(legacy, tools)
        for new in ("list_connectors", "run_investigation_job", "pivot_on_entity", "add_vault_evidence",
                    "control_ui_view", "highlight_graph_node", "rotate_tor_circuit", "seal_and_export_dossier"):
            self.assertIn(new, tools)

    def test_resources_list_and_read(self):
        res = self._call("resources/list")
        uris = [r["uri"] for r in res["result"]["resources"]]
        for expected in ("xdptdr://ui/state", "xdptdr://investigations/active", "xdptdr://vault/active/graph", "xdptdr://system/health"):
            self.assertIn(expected, uris)

        res2 = self._call("resources/read", {"uri": "xdptdr://ui/state"}, req_id=2)
        self.assertNotIn("error", res2)
        contents = res2["result"]["contents"]
        self.assertEqual(contents[0]["uri"], "xdptdr://ui/state")
        data = json.loads(contents[0]["text"])
        self.assertTrue(data["ok"])
        self.assertIn("ui", data)

        res3 = self._call("resources/read", {"uri": "xdptdr://unknown"}, req_id=3)
        self.assertIn("error", res3)

    def test_control_tools_delegate_and_audit(self):
        # list_connectors via MCP
        res = self._call("tools/call", {"name": "list_connectors", "arguments": {}}, req_id=10)
        payload = json.loads(res["result"]["content"][0]["text"])
        self.assertTrue(payload["ok"])
        self.assertIn("keyless_net", [c["name"] for c in payload["connectors"]])

        # control_ui_view -> événement SSE control.ui.*
        res2 = self._call("tools/call", {
            "name": "control_ui_view",
            "arguments": {"inv_id": "inv_mcp3", "action": "focus_node", "payload": {"view": "graph", "node_id": "n42"}},
        }, req_id=11)
        payload2 = json.loads(res2["result"]["content"][0]["text"])
        self.assertTrue(payload2["ok"])

        import sse_bus
        events = [e["event"] for e in sse_bus.BUS.get_since("inv_mcp3", 0)]
        self.assertIn("control.ui.focus_node", events)

        # highlight_graph_node
        res3 = self._call("tools/call", {"name": "highlight_graph_node", "arguments": {"inv_id": "inv_mcp3", "node_id": "n42", "banner": {"level": "info", "title": "Pivot IA", "message": "C=0.91"}}}, req_id=12)
        payload3 = json.loads(res3["result"]["content"][0]["text"])
        self.assertTrue(payload3["ok"])

        # add_vault_evidence
        res4 = self._call("tools/call", {"name": "add_vault_evidence", "arguments": {
            "inv_id": "inv_mcp3",
            "entity": {"type": "email", "value": "alice@proton.me", "confidence": 0.9, "reasoning": "agent", "source": "ai_agent"},
        }}, req_id=13)
        payload4 = json.loads(res4["result"]["content"][0]["text"])
        self.assertTrue(payload4["ok"])

        # audit log : chaque appel MCP est journalisé
        entries = self.agent_audit.read_audit(limit=50)
        tools_audited = {e["tool"] for e in entries}
        self.assertIn("list_connectors", tools_audited)
        self.assertIn("control_ui_view", tools_audited)
        self.assertIn("add_vault_evidence", tools_audited)
        mcp_entries = [e for e in entries if e["actor"] == "mcp_agent"]
        self.assertTrue(mcp_entries)
        self.assertTrue(all(e["scope"] in ("read_only", "analyst", "ui_pilot", "admin_opsec") for e in mcp_entries))

    def test_run_investigation_job_tool(self):
        res = self._call("tools/call", {"name": "run_investigation_job", "arguments": {
            "investigation_id": "inv_job_mcp",
            "query": "alice@proton.me",
            "entity_type": "email",
            "connectors": ["connecteur_inexistant_test"],
            "async": False,
            "max_budget": 2,
        }}, req_id=20)
        payload = json.loads(res["result"]["content"][0]["text"])
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["status"], "done")
        self.assertTrue(payload["job_id"].startswith("job_"))

    def test_seal_and_export_dossier_tool(self):
        created = self.control.create_investigation({"target": "cible-mcp.fr", "title": "MCP"})
        inv_id = created["investigation"]["id"]
        res = self._call("tools/call", {"name": "seal_and_export_dossier", "arguments": {"inv_id": inv_id, "format": "json"}}, req_id=30)
        payload = json.loads(res["result"]["content"][0]["text"])
        self.assertTrue(payload["ok"])
        self.assertIn("path", payload)
        self.assertIn("sha256", payload)
        self.assertIn("verifiable_export", payload)

    def test_scope_enforcement_on_tokens(self):
        tok = self.apikeys.issue_agent_token("agent-ro", ["read_only"])
        self.assertTrue(self.apikeys.authorize_token(tok["token"], "read_only")["ok"])
        self.assertFalse(self.apikeys.authorize_token(tok["token"], "ui_pilot")["ok"])
        tok_admin = self.apikeys.issue_agent_token("agent-admin", ["admin_opsec"])
        self.assertTrue(self.apikeys.authorize_token(tok_admin["token"], "ui_pilot")["ok"])
        listed = self.apikeys.list_agent_tokens()
        self.assertEqual(len(listed["tokens"]), 2)
        rev = self.apikeys.revoke_agent_token(tok["token_id"])
        self.assertTrue(rev["revoked"])
        self.assertFalse(self.apikeys.authorize_token(tok["token"], "read_only")["ok"])


if __name__ == "__main__":
    unittest.main()
