"""Synthetic in-process authorization checks for the MCP POST route."""

import importlib
import os
import sys
import unittest
from urllib.parse import urlsplit
from unittest import mock


HUB_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "containers", "hub"))
if HUB_DIR not in sys.path:
    sys.path.insert(0, HUB_DIR)


class _FakeHandler:
    def __init__(self, headers):
        self.headers = dict(headers)
        self.responses = []

    def _send_json(self, payload, status=200):
        self.responses.append((status, payload))


class _FakeApp:
    def __init__(self):
        self.calls = []

    def dispatch_mcp(self, payload, actor="mcp_agent"):
        self.calls.append((payload, actor))
        return {"jsonrpc": "2.0", "id": payload.get("id"), "result": {"synthetic": True}}


class McpRequestAuthorizationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.system_routes = importlib.import_module("routes.system_routes")
        cls.mcp_server = importlib.import_module("mcp_server")

    def _request(self, method, params=None, *, headers=None, token=None):
        request_headers = {
            "Host": "localhost:8090",
            "Origin": "http://localhost:8090",
        }
        if headers:
            for name, value in headers.items():
                if value is None:
                    request_headers.pop(name, None)
                else:
                    request_headers[name] = value
        if token:
            request_headers["X-Agent-Token"] = token
        payload = {"jsonrpc": "2.0", "id": 71, "method": method}
        if params is not None:
            payload["params"] = params
        handler = _FakeHandler(request_headers)
        app = _FakeApp()
        auth_calls = []

        scopes_by_token = {
            "synthetic-read-token": {"read_only"},
            "synthetic-analyst-token": {"read_only", "analyst"},
        }

        def fake_authorize(headers_arg, required_scope):
            token_value = headers_arg.get("X-Agent-Token", "")
            auth_calls.append((token_value, required_scope))
            granted = required_scope in scopes_by_token.get(token_value, set())
            return {
                "ok": granted,
                "token_id": "synthetic-token-id" if granted else "",
                "actor": "synthetic-mcp-agent" if granted else "",
            }

        with mock.patch.dict(
            os.environ,
            {"HUB_PORT": "8090", "HUB_ALLOWED_ORIGINS": "http://localhost:8090"},
            clear=False,
        ), mock.patch.object(
            self.system_routes.control_service, "authorize", side_effect=fake_authorize
        ):
            handled = self.system_routes.handle_post(
                handler, urlsplit("/api/mcp"), payload, A=app
            )
        return payload, handler, app, auth_calls, handled

    def test_same_origin_metadata_methods_are_public_but_originless_metadata_is_not(self):
        for method in ("initialize", "tools/list", "resources/list"):
            with self.subTest(method=method):
                self.assertIsNone(self.mcp_server.required_scope_for_request({"method": method}))
                _, handler, app, auth_calls, handled = self._request(method)
                self.assertTrue(handled)
                self.assertEqual(len(app.calls), 1)
                self.assertEqual(app.calls[0][1], "same_origin_mcp_ui")
                self.assertEqual(handler.responses[0][0], 200)
                self.assertEqual(auth_calls, [])

        _, handler, app, auth_calls, handled = self._request(
            "tools/list", headers={"Origin": None}
        )
        self.assertTrue(handled)
        self.assertEqual(auth_calls, [("", "read_only")])
        self.assertEqual(handler.responses[0][0], 403)
        self.assertEqual(handler.responses[0][1]["scope"], "read_only")
        self.assertEqual(app.calls, [])

    def test_tools_call_requires_exact_mapped_analyst_scope(self):
        payload = {
            "jsonrpc": "2.0", "id": 73, "method": "tools/call",
            "params": {"name": "osint_investigate", "arguments": {"target": "Aster Example"}},
        }
        self.assertEqual(self.mcp_server.required_scope_for_request(payload), "analyst")

        _, anonymous_handler, anonymous_app, anonymous_auth, _ = self._request(
            "tools/call", payload["params"]
        )
        self.assertEqual(anonymous_auth, [("", "analyst")])
        self.assertEqual(anonymous_handler.responses[0][0], 403)
        self.assertEqual(anonymous_app.calls, [])

        _, denied_handler, denied_app, denied_auth, _ = self._request(
            "tools/call", payload["params"], token="synthetic-read-token"
        )
        self.assertEqual(denied_auth, [("synthetic-read-token", "analyst")])
        self.assertEqual(denied_handler.responses[0][0], 403)
        self.assertEqual(denied_app.calls, [])

        _, accepted_handler, accepted_app, accepted_auth, handled = self._request(
            "tools/call",
            payload["params"],
            token="synthetic-analyst-token",
        )
        self.assertTrue(handled)
        self.assertEqual(accepted_auth, [("synthetic-analyst-token", "analyst")])
        self.assertEqual(accepted_handler.responses[0][0], 200)
        self.assertEqual(accepted_app.calls[0][1], "synthetic-mcp-agent")

        _, machine_handler, machine_app, machine_auth, handled = self._request(
            "tools/call",
            payload["params"],
            headers={"Origin": None, "Referer": None},
            token="synthetic-analyst-token",
        )
        self.assertTrue(handled)
        self.assertEqual(machine_auth, [("synthetic-analyst-token", "analyst")])
        self.assertEqual(machine_handler.responses[0][0], 200)
        self.assertEqual(machine_app.calls[0][1], "synthetic-mcp-agent")

        mapped_scopes = {
            "osint_search_vault": "read_only",
            "osint_investigate": "analyst",
            "control_ui_view": "ui_pilot",
            "osint_vpn_rotate": "admin_opsec",
        }
        for tool_name, scope in mapped_scopes.items():
            with self.subTest(tool=tool_name):
                self.assertEqual(
                    self.mcp_server.required_scope_for_request({
                        "method": "tools/call", "params": {"name": tool_name}
                    }),
                    scope,
                )

    def test_resources_read_requires_read_only_scope(self):
        params = {"uri": "xdptdr://system/health"}
        self.assertEqual(
            self.mcp_server.required_scope_for_request({"method": "resources/read", "params": params}),
            "read_only",
        )
        _, denied_handler, denied_app, denied_auth, _ = self._request("resources/read", params)
        self.assertEqual(denied_auth, [("", "read_only")])
        self.assertEqual(denied_handler.responses[0][0], 403)
        self.assertEqual(denied_app.calls, [])

        _, accepted_handler, accepted_app, accepted_auth, _ = self._request(
            "resources/read", params, token="synthetic-read-token"
        )
        self.assertEqual(accepted_auth, [("synthetic-read-token", "read_only")])
        self.assertEqual(accepted_handler.responses[0][0], 200)
        self.assertEqual(accepted_app.calls[0][1], "synthetic-mcp-agent")

    def test_hostile_origin_and_host_are_rejected_even_with_a_valid_token(self):
        for headers in (
            {"Origin": "http://attacker.invalid", "Host": "localhost:8090"},
            {"Origin": "http://localhost:8090", "Host": "attacker.invalid"},
        ):
            with self.subTest(headers=headers):
                payload = {"jsonrpc": "2.0", "id": 74, "method": "tools/call", "params": {"name": "osint_investigate"}}
                handler = _FakeHandler({**headers, "X-Agent-Token": "synthetic-analyst-token"})
                app = _FakeApp()
                with mock.patch.dict(os.environ, {"HUB_ALLOWED_ORIGINS": "http://localhost:8090"}, clear=False), \
                     mock.patch.object(self.system_routes.control_service, "authorize", return_value={
                         "ok": True, "token_id": "synthetic-token-id", "actor": "synthetic-agent"
                     }) as authorize:
                    handled = self.system_routes.handle_post(
                        handler, urlsplit("/api/mcp"), payload, A=app
                    )
                self.assertTrue(handled)
                self.assertEqual(handler.responses[0][0], 403)
                self.assertEqual(app.calls, [])
                authorize.assert_not_called()


if __name__ == "__main__":
    unittest.main()
