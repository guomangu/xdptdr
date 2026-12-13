"""Synthetic, in-process contract tests for Hub's Sentinel cursor relay."""

import atexit
import importlib
import os
import shutil
import sys
import tempfile
import unittest
from urllib.parse import parse_qs, urlencode, urlsplit
from unittest import mock


HUB_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "containers", "hub"))
if HUB_DIR not in sys.path:
    sys.path.insert(0, HUB_DIR)
SENTINEL_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "containers", "sentinel"))
if SENTINEL_DIR not in sys.path:
    sys.path.insert(0, SENTINEL_DIR)

_HUB_TEST_DATA = tempfile.mkdtemp(prefix="sentinel-hub-proxy-test-")
atexit.register(shutil.rmtree, _HUB_TEST_DATA, ignore_errors=True)
with mock.patch.dict(os.environ, {"HUB_DATA_DIR": _HUB_TEST_DATA, "STACK_PROFILE": "light"}):
    system_routes = importlib.import_module("routes.system_routes")
    hub_app = importlib.import_module("app")
sentinel_webui = importlib.import_module("webui")


class FakeHandler:
    def __init__(self):
        self.responses = []

    def _send_json(self, payload, status=200):
        self.responses.append((status, payload))


class FakeRelayApp:
    SENTINEL_URL = "http://sentinel.synthetic:3845"

    def __init__(self, response):
        self.response = response
        self.calls = []

    def http_json(self, url, *, timeout):
        self.calls.append((url, timeout))
        return {"ok": True, "json": self.response}


class SentinelHubCursorProxyTests(unittest.TestCase):
    def test_nodes_route_forwards_opaque_cursor_to_fixed_sentinel_and_propagates_json(self):
        cursor = "A" * 43
        response = {
            "ok": True,
            "status": "free_found",
            "verified_free_node_count": 1,
            "nodes_checked": 100,
            "unknown_price_count": 0,
            "truncated": True,
            "next_cursor": "next-opaque-token",
            "output": "Synthetic catalogue summary",
        }
        relay_app = FakeRelayApp(response)
        handler = FakeHandler()
        route = urlsplit("/api/sentinel/nodes?" + urlencode({"free": "1", "cursor": cursor}))
        query = parse_qs(route.query, keep_blank_values=True)

        handled = system_routes.handle_get(handler, route, query, A=relay_app)

        self.assertTrue(handled)
        self.assertEqual(len(relay_app.calls), 1)
        upstream_url, timeout = relay_app.calls[0]
        parsed_upstream = urlsplit(upstream_url)
        self.assertEqual((parsed_upstream.scheme, parsed_upstream.netloc, parsed_upstream.path),
                         ("http", "sentinel.synthetic:3845", "/api/nodes"))
        upstream_query = parse_qs(parsed_upstream.query, keep_blank_values=True)
        self.assertEqual(upstream_query, {"free": ["1"], "cursor": [cursor]})
        self.assertEqual(timeout, 50)
        self.assertEqual(handler.responses, [(200, response)])

    def test_nodes_route_rejects_malformed_cursor_without_calling_sentinel(self):
        invalid_requests = (
            ("1", "bad/token\r\nhttps://attacker.synthetic.invalid"),
            ("0", "A" * 43),
        )
        for free, cursor in invalid_requests:
            with self.subTest(free=free, cursor_length=len(cursor)):
                relay_app = FakeRelayApp({"ok": True})
                handler = FakeHandler()
                route = urlsplit("/api/sentinel/nodes?" + urlencode({"free": free, "cursor": cursor}))
                query = parse_qs(route.query, keep_blank_values=True)

                handled = system_routes.handle_get(handler, route, query, A=relay_app)

                self.assertTrue(handled)
                self.assertEqual(relay_app.calls, [])
                self.assertEqual(len(handler.responses), 1)
                status, response = handler.responses[0]
                self.assertEqual(status, 200)
                self.assertFalse(response["ok"])
                self.assertEqual(response["status"], "invalid_cursor")
                self.assertNotIn("error_kind", response)
                self.assertEqual(response["output"], response["error"])
                self.assertNotIn(cursor, str(response))

    def test_hub_relay_preserves_whitelisted_page_error_kind_and_sanitizes_payload(self):
        cursor = "B" * 43
        private_values = (
            "synthetic upstream exception",
            "synthetic raw body",
            "synthetic-private-address.invalid",
            "synthetic-private-remote.invalid:1194",
            "synthetic-upstream-cursor",
        )
        for error_kind in (
            "command_failed",
            "json_missing",
            "json_invalid",
            "schema_invalid",
            "internal_error",
            "upstream_error",
        ):
            with self.subTest(error_kind=error_kind):
                upstream = {
                    "ok": False,
                    "status": "page_error",
                    "error_kind": error_kind,
                    "error": private_values[0],
                    "output": private_values[1],
                    "next_cursor": private_values[4],
                    "nodes_checked": 10,
                    "verified_free_node_count": 7,
                    "unknown_price_count": 2,
                    "address": private_values[2],
                    "remote_addrs": [private_values[3]],
                }
                relay_app = FakeRelayApp(upstream)
                handler = FakeHandler()
                route = urlsplit("/api/sentinel/nodes?" + urlencode({"free": "1", "cursor": cursor}))
                handled = system_routes.handle_get(handler, route, parse_qs(route.query), A=relay_app)

                self.assertTrue(handled)
                self.assertEqual(len(relay_app.calls), 1)
                response = handler.responses[0][1]
                self.assertEqual(response["ok"], False)
                self.assertEqual(response["status"], "page_error")
                self.assertEqual(response["error_kind"], error_kind)
                self.assertEqual(response["error"], "Impossible de lire la liste des nœuds Sentinel.")
                self.assertEqual(response["output"], response["error"])
                self.assertEqual(set(response), {"ok", "status", "error_kind", "error", "output"})
                for private_value in (*private_values, cursor):
                    self.assertNotIn(private_value, str(response))

    def test_hub_relay_omits_unknown_error_kind_and_untrusted_fields(self):
        cursor = "C" * 43
        private_values = (
            "synthetic-unknown-kind",
            "synthetic upstream secret error",
            "synthetic untrusted output address.invalid",
            "synthetic upstream cursor",
            "synthetic remote endpoint.invalid:1194",
        )
        upstream = {
            "ok": False,
            "status": "page_error",
            "error_kind": private_values[0],
            "error": private_values[1],
            "output": private_values[2],
            "next_cursor": private_values[3],
            "nodes_checked": 99,
            "verified_free_node_count": 12,
            "unknown_price_count": 3,
            "address": "synthetic untrusted output address.invalid",
            "remote_addrs": [private_values[4]],
        }
        relay_app = FakeRelayApp(upstream)
        handler = FakeHandler()
        route = urlsplit("/api/sentinel/nodes?" + urlencode({"free": "1", "cursor": cursor}))

        handled = system_routes.handle_get(handler, route, parse_qs(route.query), A=relay_app)

        self.assertTrue(handled)
        self.assertEqual(len(relay_app.calls), 1)
        response = handler.responses[0][1]
        self.assertEqual(response, {
            "ok": False,
            "status": "page_error",
            "error": "Impossible de lire la liste des nœuds Sentinel.",
            "output": "Impossible de lire la liste des nœuds Sentinel.",
        })
        for private_value in (*private_values, cursor):
            self.assertNotIn(private_value, str(response))

    def test_hub_and_sentinel_http_logs_redact_cursor_value_but_keep_parameter(self):
        cursor = "synthetic-secret-cursor-token"
        requests = (
            (hub_app.HubHandler, f'GET /api/sentinel/nodes?free=1&cursor={cursor} HTTP/1.1'),
            (sentinel_webui.Handler, f'GET /api/nodes?free=1&cursor={cursor} HTTP/1.1'),
        )
        for handler_type, request_line in requests:
            with self.subTest(handler=handler_type.__module__):
                handler = handler_type.__new__(handler_type)
                handler.address_string = lambda: "127.0.0.1"
                with mock.patch("builtins.print") as logged:
                    handler.log_message("%s", request_line)
                entry = logged.call_args.args[0]
                self.assertIn("cursor=", entry)
                self.assertNotIn(cursor, entry)
                self.assertIn("/api/", entry)


if __name__ == "__main__":
    unittest.main()
