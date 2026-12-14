"""Synthetic offline contracts for private and correlatable internal errors."""

from contextlib import redirect_stderr, redirect_stdout
import importlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import sys
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from urllib.parse import urlsplit
from unittest import mock


HUB_DIR = Path(__file__).resolve().parent.parent / "containers" / "hub"
if str(HUB_DIR) not in sys.path:
    sys.path.insert(0, str(HUB_DIR))

QUERY_SECRET = "query-sentinel-6f8e1c"
PATH_SECRET = "path-sentinel-a49d22"
BODY_SECRET = "body-sentinel-5cd773"
EXCEPTION_SECRET = "exception-sentinel-87b4a1"
UPSTREAM_SECRET = "upstream-sentinel-1b938e"
VALID_REGEX_SENTINEL = "SENTINEL_VALID_REGEX"

NODE_API_PRIVACY_HARNESS = r"""
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');

const toastElement = {
  textContent: '', innerHTML: '', style: {},
  getAttribute(name) { return name === 'role' ? 'status' : null; },
};
const document = {getElementById(id) { return id === 'toast' ? toastElement : null; }};
const window = {_toastTimer: null, location: {href: 'http://localhost/'}};
let response = {status: 200, ok: true, payload: {ok: true}};
let nextTimer = 1;
const context = {
  AbortController,
  clearTimeout() {},
  setTimeout() { return nextTimer++; },
  document,
  window,
  fetch: async () => ({status: response.status, ok: response.ok, json: async () => response.payload}),
};
vm.createContext(context);

const source = fs.readFileSync(process.env.CORE_JS_PATH, 'utf8');
function extractFunction(name) {
  const asyncStart = source.indexOf(`async function ${name}(`);
  const start = asyncStart >= 0 ? asyncStart : source.indexOf(`function ${name}(`);
  assert.ok(start >= 0, `${name} function not found`);
  const open = source.indexOf('{', start);
  let depth = 0, quote = '', escaped = false, lineComment = false, blockComment = false;
  for (let i = open; i < source.length; i++) {
    const ch = source[i], next = source[i + 1];
    if (lineComment) { if (ch === '\n') lineComment = false; continue; }
    if (blockComment) { if (ch === '*' && next === '/') { blockComment = false; i++; } continue; }
    if (quote) {
      if (escaped) { escaped = false; continue; }
      if (ch === '\\') { escaped = true; continue; }
      if (ch === quote) quote = '';
      continue;
    }
    if (ch === '/' && next === '/') { lineComment = true; i++; continue; }
    if (ch === '/' && next === '*') { blockComment = true; i++; continue; }
    if (ch === '"' || ch === "'" || ch === '`') { quote = ch; continue; }
    if (ch === '{') depth++;
    if (ch === '}' && --depth === 0) return source.slice(start, i + 1);
  }
  throw new Error(`unterminated function ${name}`);
}
function declaration(name) {
  const start = source.indexOf(name);
  assert.ok(start >= 0, `${name} declaration not found`);
  const end = source.indexOf(';', start);
  assert.ok(end >= 0, `${name} declaration is incomplete`);
  return source.slice(start, end + 1);
}
const helpers = [
  declaration('let _correlatedToast'),
  declaration('const _GENERIC_SERVER_ERROR'),
  declaration('const _CORRELATION_ID_RE'),
  extractFunction('_presentHttpServerError'),
];
vm.runInContext(helpers.join('\n') + '\n' + extractFunction('toast') + '\n' + extractFunction('api') +
  '\nglobalThis.__api = api; globalThis.__toast = toast;', context);

async function main() {
  const validId = '0123456789abcdef';
  const generic = 'Une erreur interne est survenue.';

  response = {status: 500, ok: false, payload: {ok: false, error: generic, correlation_id: validId}};
  const internal = await context.__api('/api/synthetic');
  assert.equal(internal.error, generic, 'JSON error must remain generic and separate');
  assert.equal(internal.correlation_id, validId);
  assert.equal(toastElement.textContent, `${generic} Référence : ${validId}`);
  assert.equal(toastElement.getAttribute('role'), 'status');
  assert.equal(toastElement.innerHTML, '', 'the reference must use textContent, never HTML');
  context.__toast(internal.error);
  assert.equal(toastElement.textContent, `${generic} Référence : ${validId}`, 'a caller toast must retain the reference');

  toastElement.textContent = '';
  response = {status: 500, ok: false, payload: {ok: false, error: 'private upstream detail', correlation_id: '<img src=x>'}};
  const invalidId = await context.__api('/api/synthetic');
  assert.equal(invalidId.error, generic);
  assert.doesNotMatch(toastElement.textContent, /<img|private upstream detail/);
  assert.doesNotMatch(toastElement.textContent, /Référence/);
  assert.equal(toastElement.innerHTML, '');

  toastElement.textContent = '';
  response = {status: 400, ok: false, payload: {ok: false, error: 'Requête invalide.', correlation_id: validId}};
  const clientError = await context.__api('/api/synthetic');
  assert.equal(clientError.error, 'Requête invalide.');
  assert.equal(toastElement.textContent, '', '4xx must not receive an internal correlation reference');

  response = {status: 200, ok: true, payload: {ok: true, correlation_id: validId}};
  const success = await context.__api('/api/synthetic');
  assert.equal(success.ok, true);
  assert.equal(toastElement.textContent, '', 'success must not receive an internal correlation reference');

  response = {status: 503, ok: false, payload: {ok: false, error: generic, correlation_id: validId}};
  let thrown;
  try { await context.__api('/api/synthetic', {requireHttpOk: true}); }
  catch (error) { thrown = error; }
  assert.ok(thrown);
  assert.ok(thrown.message.startsWith(generic));
  assert.doesNotMatch(thrown.message, /private upstream detail|<img/);
  assert.equal(toastElement.textContent, `${generic} Référence : ${validId}`);
}

main().then(() => process.stdout.write('correlation toast runtime contract OK\n'))
  .catch(error => { console.error(error); process.exitCode = 1; });
"""


class CaptureHandler:
    def __init__(self, path="/api/synthetic", body=None):
        self.path = path
        self.body = body if body is not None else {}
        self.headers = {
            "Host": "localhost:8090",
            "Origin": "http://localhost:8090",
            "Content-Type": "application/json",
        }
        self.responses = []

    def _read_json_body(self):
        return self.body

    def _send_json(self, payload, status=200):
        self.responses.append((status, payload))

    def address_string(self):
        return "127.0.0.1"


class ErrorPrivacyContractTests(unittest.TestCase):
    def setUp(self):
        self.previous_data_dir = os.environ.get("HUB_DATA_DIR")
        self.previous_port = os.environ.get("HUB_PORT")
        self.previous_origins = os.environ.get("HUB_ALLOWED_ORIGINS")
        self.temp_dir = tempfile.TemporaryDirectory(prefix="xdptdr-error-privacy-")
        os.environ["HUB_DATA_DIR"] = self.temp_dir.name
        os.environ["HUB_PORT"] = "8090"
        os.environ["HUB_ALLOWED_ORIGINS"] = "http://localhost:8090"

        import vault_schema
        import vault_storage
        import vault_entities
        import vault
        import app
        import http_router
        import mcp_server
        import agent_audit
        import control_service
        from routes import connectors_routes, control_api_routes, investigations_routes, system_routes, vault_routes

        # Rebind modules to a fresh temporary data directory for every test.
        for module in (vault_schema, vault_storage, vault_entities, vault, app, http_router, mcp_server, agent_audit, control_service):
            importlib.reload(module)
        self.app = app
        self.http_router = http_router
        self.mcp_server = mcp_server
        self.connectors = importlib.reload(connectors_routes)
        self.control_service = control_service
        self.agent_audit = agent_audit
        self.control_routes = importlib.reload(control_api_routes)
        self.investigations = importlib.reload(investigations_routes)
        self.system_routes = importlib.reload(system_routes)
        self.vault_routes = importlib.reload(vault_routes)
        self.app.INVESTIGATIONS_FILE = Path(self.temp_dir.name) / "investigations.json"
        self.app._ACTIVITY_LOG.clear()

    def tearDown(self):
        self.temp_dir.cleanup()
        for name, previous in (
            ("HUB_DATA_DIR", self.previous_data_dir),
            ("HUB_PORT", self.previous_port),
            ("HUB_ALLOWED_ORIGINS", self.previous_origins),
        ):
            if previous is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = previous

    def _response(self, handler):
        self.assertEqual(len(handler.responses), 1)
        return handler.responses[0]

    def _correlation_id(self, payload):
        value = payload.get("correlation_id")
        self.assertIsInstance(value, str)
        self.assertRegex(value, r"^[0-9a-f]{16}$")
        return value

    def _assert_private(self, value, *, correlation_id=None):
        serialized = json.dumps(value, ensure_ascii=False, sort_keys=True, default=str)
        for secret in (QUERY_SECRET, PATH_SECRET, BODY_SECRET, EXCEPTION_SECRET, UPSTREAM_SECRET, VALID_REGEX_SENTINEL):
            self.assertNotIn(secret, serialized)
        if correlation_id:
            self.assertIn(correlation_id, serialized)

    def _activity_text(self):
        return json.dumps(self.app._ACTIVITY_LOG, ensure_ascii=False, sort_keys=True)

    def _assert_generic_http_error(self, response, *, status=500):
        actual_status, payload = response
        self.assertEqual(actual_status, status)
        self.assertIs(payload.get("ok"), False)
        self.assertEqual(payload.get("error"), "Une erreur interne est survenue.")
        correlation_id = self._correlation_id(payload)
        self._assert_private(payload, correlation_id=correlation_id)
        return correlation_id

    def _assert_correlated_activity(self, correlation_id):
        activity = self._activity_text()
        self._assert_private(activity, correlation_id=correlation_id)

    @unittest.skipUnless(shutil.which("node"), "Node.js is required for the synthetic correlation toast contract")
    def test_api_correlation_reference_uses_accessible_text_toast(self):
        core_js = HUB_DIR / "static" / "js" / "01-core.js"
        result = subprocess.run(
            ["node", "-e", NODE_API_PRIVACY_HARNESS],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
            env={"PATH": os.environ.get("PATH", ""), "CORE_JS_PATH": str(core_js)},
        )
        self.assertEqual(result.returncode, 0, f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}")
        self.assertIn("correlation toast runtime contract OK", result.stdout)

    def test_http_get_and_post_unexpected_errors_are_generic_and_correlated(self):
        get_handler = CaptureHandler(f"/api/{PATH_SECRET}?token={QUERY_SECRET}")
        with mock.patch.object(self.http_router, "dispatch_get", side_effect=RuntimeError(EXCEPTION_SECRET)):
            self.http_router.handle_get_safe(get_handler)
        get_corr = self._assert_generic_http_error(self._response(get_handler))
        self._assert_correlated_activity(get_corr)
        activity_handler = CaptureHandler("/api/activity")
        self.system_routes.handle_get(activity_handler, urlsplit(activity_handler.path), {}, self.app)
        activity_status, activity_payload = self._response(activity_handler)
        self.assertEqual(activity_status, 200)
        self.assertIs(activity_payload.get("ok"), True)
        self._assert_private(activity_payload, correlation_id=get_corr)

        self.app._ACTIVITY_LOG.clear()
        post_handler = CaptureHandler(f"/api/{PATH_SECRET}?token={QUERY_SECRET}", {"value": BODY_SECRET})
        with mock.patch.object(self.http_router, "dispatch_post", side_effect=RuntimeError(EXCEPTION_SECRET)):
            self.http_router.handle_post_safe(post_handler)
        post_corr = self._assert_generic_http_error(self._response(post_handler))
        self._assert_correlated_activity(post_corr)

    def test_expected_http_4xx_status_and_message_are_preserved(self):
        handler = CaptureHandler("/api/synthetic")
        with mock.patch.object(
            self.http_router,
            "dispatch_get",
            side_effect=self.http_router.RequestBodyError(418, "Refus synthétique."),
        ):
            self.http_router.handle_get_safe(handler)
        status, payload = self._response(handler)
        self.assertEqual(status, 418)
        self.assertEqual(payload, {"ok": False, "error": "Refus synthétique."})
        self.assertEqual(self.app._ACTIVITY_LOG, [])

    def test_http_error_log_fallback_is_private_and_shares_correlation_id(self):
        handler = CaptureHandler(f"/api/{PATH_SECRET}?token={QUERY_SECRET}")
        stderr = io.StringIO()
        with mock.patch.object(self.app, "log_activity", side_effect=RuntimeError(BODY_SECRET)), \
             mock.patch.object(self.http_router, "dispatch_get", side_effect=RuntimeError(EXCEPTION_SECRET)), \
             redirect_stderr(stderr), redirect_stdout(stderr):
            self.http_router.handle_get_safe(handler)
        corr = self._assert_generic_http_error(self._response(handler))
        output = stderr.getvalue()
        self._assert_private(output, correlation_id=corr)

    def test_exception_class_marker_allowlist_does_not_log_regex_shaped_message(self):
        import error_privacy

        self.assertEqual(error_privacy._safe_exception_class(RuntimeError(VALID_REGEX_SENTINEL)), "RuntimeError")
        self.assertEqual(error_privacy._safe_exception_class(VALID_REGEX_SENTINEL), "InternalError")
        for marker in (
            "ContactReviewFailure", "PivotPlaybookFailure", "PurgeIncomplete", "PurgeResultInvalid",
            "RendererUnavailable", "StorageUnavailable", "TrackingUnavailable",
        ):
            with self.subTest(marker=marker):
                self.assertEqual(error_privacy._safe_exception_class(marker), marker)

        handler = CaptureHandler(f"/api/{PATH_SECRET}?token={QUERY_SECRET}")
        with mock.patch.object(
            self.http_router,
            "dispatch_get",
            side_effect=RuntimeError(VALID_REGEX_SENTINEL),
        ):
            self.http_router.handle_get_safe(handler)
        corr = self._assert_generic_http_error(self._response(handler))
        self._assert_correlated_activity(corr)

    def test_access_log_omits_request_path_and_query(self):
        output = io.StringIO()
        request_line = f'GET /api/{PATH_SECRET}?token={QUERY_SECRET} HTTP/1.1'
        with redirect_stdout(output):
            self.app.HubHandler.log_message(CaptureHandler(), '"%s" %d -', request_line, 500)
        access_log = output.getvalue()
        self.assertIn("GET", access_log)
        self.assertIn("500", access_log)
        self._assert_private(access_log)

    def test_investigation_exception_and_status_projection_do_not_reveal_input_or_failure(self):
        handler = CaptureHandler(
            f"/api/investigate?trace={QUERY_SECRET}",
            {"target": "Synthetic Person", "name": BODY_SECRET, "inv_id": "synthetic-case"},
        )
        with mock.patch.object(self.app, "perform_investigation", side_effect=RuntimeError(EXCEPTION_SECRET)):
            self.investigations.handle_post(handler, urlsplit(handler.path), handler.body, self.app)
        corr = self._assert_generic_http_error(self._response(handler))
        self._assert_correlated_activity(corr)

        status_handler = CaptureHandler(f"/api/investigate/status?trace={QUERY_SECRET}")
        self.investigations.handle_get(
            status_handler, urlsplit(status_handler.path), {}, self.app
        )
        status, payload = self._response(status_handler)
        self.assertEqual(status, 200)
        self.assertIs(payload.get("ok"), True)
        self._assert_private(payload, correlation_id=corr)

    def test_investigation_delete_exception_is_generic(self):
        handler = CaptureHandler(
            f"/api/investigations/delete?trace={QUERY_SECRET}",
            {"id": "synthetic-case", "human_confirmed": True, "unused": BODY_SECRET},
        )
        with mock.patch.object(self.app, "load_investigations", return_value=[{"id": "synthetic-case"}]), \
             mock.patch.object(self.investigations.vault, "purge_investigation_data", side_effect=RuntimeError(EXCEPTION_SECRET)):
            self.investigations.handle_post(handler, urlsplit(handler.path), handler.body, self.app)
        corr = self._assert_generic_http_error(self._response(handler))
        self._assert_correlated_activity(corr)

    def test_contact_review_unexpected_failure_is_generic_and_correlated(self):
        handler = CaptureHandler(
            f"/api/contact-reviews?trace={QUERY_SECRET}",
            {
                "inv_id": "synthetic-case",
                "candidate_id": 73,
                "decision": "validated",
                "candidate": BODY_SECRET,
                "contact": UPSTREAM_SECRET,
                "query": QUERY_SECRET,
            },
        )
        with mock.patch.object(
            self.vault_routes.vault,
            "set_identity_contact_review",
            side_effect=RuntimeError(EXCEPTION_SECRET),
        ):
            self.http_router.handle_post_safe(handler)
        corr = self._assert_generic_http_error(self._response(handler))
        self.assertEqual(self._response(handler)[1].get("error_kind"), "internal_error")
        self._assert_correlated_activity(corr)

    def test_partial_purge_keeps_partial_outcome_without_raw_details(self):
        handler = CaptureHandler(
            f"/api/investigations/delete?trace={QUERY_SECRET}",
            {"id": "synthetic-case", "human_confirmed": True},
        )
        partial_failure = {
            "ok": False,
            "partial": True,
            "errors": [EXCEPTION_SECRET],
            "path": PATH_SECRET,
            "detail": BODY_SECRET,
        }
        with mock.patch.object(self.app, "load_investigations", return_value=[{"id": "synthetic-case"}]), \
             mock.patch.object(self.investigations.vault, "purge_investigation_data", return_value=partial_failure):
            self.investigations.handle_post(handler, urlsplit(handler.path), handler.body, self.app)
        status, payload = self._response(handler)
        self.assertEqual(status, 500)
        self.assertIs(payload.get("ok"), False)
        self.assertTrue(payload.get("partial") is True or (payload.get("purge") or {}).get("partial") is True)
        self.assertIsInstance(payload.get("error"), str)
        self.assertTrue(payload["error"])
        self._assert_private(payload)

    def test_darkweb_connector_failure_is_generic_and_correlated(self):
        handler = CaptureHandler(
            f"/api/darkweb/search?trace={QUERY_SECRET}",
            {"query": BODY_SECRET, "target": "Synthetic target"},
        )
        with mock.patch.object(self.connectors.darkweb, "search_darkweb_service", side_effect=RuntimeError(EXCEPTION_SECRET)):
            self.connectors.handle_post(handler, urlsplit(handler.path), handler.body, self.app)
        status, payload = self._response(handler)
        self.assertEqual(status, 200)
        self.assertIs(payload.get("ok"), False)
        self.assertEqual(payload.get("results"), [])
        self.assertEqual(payload.get("engine"), "darkweb-service")
        self.assertEqual(payload.get("error"), "Une erreur interne est survenue.")
        corr = self._correlation_id(payload)
        self._assert_private(payload, correlation_id=corr)
        self._assert_correlated_activity(corr)

    def test_snapshot_502_discards_upstream_detail_and_payload(self):
        handler = CaptureHandler(
            f"/api/archive/snapshot?trace={QUERY_SECRET}",
            {"url": f"https://snapshot.example.invalid/page?token={BODY_SECRET}", "target": "Synthetic"},
        )
        upstream = {
            "ok": False,
            "status": 502,
            "error": EXCEPTION_SECRET,
            "json": {"detail": UPSTREAM_SECRET, "submitted": BODY_SECRET},
        }
        with mock.patch.object(
            self.connectors.url_security,
            "validate_url",
            return_value=SimpleNamespace(url=handler.body["url"]),
        ), mock.patch.object(self.connectors.A, "http_json", return_value=upstream):
            self.connectors.handle_post(handler, urlsplit(handler.path), handler.body, self.app)
        corr = self._assert_generic_http_error(self._response(handler), status=502)
        self.assertEqual(self._response(handler)[1].get("error_kind"), "renderer_unavailable")
        self._assert_correlated_activity(corr)

    def test_mcp_internal_failure_uses_jsonrpc_error_data_and_correlated_activity(self):
        request = {
            "jsonrpc": "2.0",
            "id": "synthetic-request-id",
            "method": "tools/call",
            "params": {
                "name": BODY_SECRET,
                "arguments": {"target": QUERY_SECRET, "context": PATH_SECRET},
            },
        }

        def fail(_arguments):
            raise RuntimeError(EXCEPTION_SECRET)

        response = self.mcp_server.handle_mcp_request(request, {BODY_SECRET: fail})
        error = response.get("error") or {}
        self.assertEqual(error.get("code"), -32603)
        self.assertEqual(error.get("message"), "Erreur interne.")
        corr = (error.get("data") or {}).get("correlation_id")
        self.assertIsInstance(corr, str)
        self.assertRegex(corr, r"^[0-9a-f]{16}$")
        self._assert_private(response, correlation_id=corr)
        self._assert_correlated_activity(corr)
        activity_handler = CaptureHandler("/api/activity")
        self.system_routes.handle_get(activity_handler, urlsplit(activity_handler.path), {}, self.app)
        activity_status, activity_payload = self._response(activity_handler)
        self.assertEqual(activity_status, 200)
        self._assert_private(activity_payload, correlation_id=corr)

    def test_mcp_resource_read_failure_uses_generic_jsonrpc_error(self):
        uri = QUERY_SECRET

        def fail_resource():
            raise RuntimeError(EXCEPTION_SECRET)

        response = self.mcp_server.handle_mcp_request(
            {
                "jsonrpc": "2.0",
                "id": 88,
                "method": "resources/read",
                "params": {"uri": uri},
            },
            {},
            resources={uri: fail_resource},
        )
        error = response.get("error") or {}
        self.assertEqual(error.get("code"), -32603)
        self.assertEqual(error.get("message"), "Erreur interne.")
        corr = (error.get("data") or {}).get("correlation_id")
        self.assertIsInstance(corr, str)
        self.assertRegex(corr, r"^[0-9a-f]{16}$")
        self._assert_private(response, correlation_id=corr)
        self._assert_correlated_activity(corr)

    def test_mcp_http_route_returns_jsonrpc_internal_error_with_numeric_request_id(self):
        tool_name = "osint_investigate"
        body = {
            "jsonrpc": "2.0",
            "id": 42,
            "method": "tools/call",
            "params": {
                "name": tool_name,
                "arguments": {"target": QUERY_SECRET, "context": BODY_SECRET},
            },
        }
        handler = CaptureHandler(f"/api/mcp?trace={PATH_SECRET}", body)

        def failing_tool(_arguments):
            raise RuntimeError(EXCEPTION_SECRET)

        def dispatch_mcp(payload, actor="synthetic-agent"):
            return self.mcp_server.handle_mcp_request(payload, {tool_name: failing_tool})

        with mock.patch.object(
            self.system_routes.control_service,
            "authorize",
            return_value={"ok": True, "token_id": "synthetic-token", "actor": "synthetic-agent"},
        ), mock.patch.object(self.app, "dispatch_mcp", side_effect=dispatch_mcp):
            self.system_routes.handle_post(handler, urlsplit(handler.path), body, self.app)
        status, response = self._response(handler)
        self.assertEqual(status, 200)
        self.assertEqual(response.get("id"), 42)
        error = response.get("error") or {}
        self.assertEqual(error.get("code"), -32603)
        self.assertEqual(error.get("message"), "Erreur interne.")
        corr = (error.get("data") or {}).get("correlation_id")
        self.assertIsInstance(corr, str)
        self.assertRegex(corr, r"^[0-9a-f]{16}$")
        self._assert_private(response, correlation_id=corr)
        self._assert_correlated_activity(corr)

    def test_operational_error_kind_remains_available_to_the_ui(self):
        handler = CaptureHandler("/api/sentinel/nodes")
        upstream = {"ok": True, "json": {"ok": False, "status": "page_error", "error_kind": "command_failed"}}
        with mock.patch.object(self.system_routes.A, "http_json", return_value=upstream):
            self.system_routes.handle_get(handler, urlsplit(handler.path), {}, self.app)
        status, payload = self._response(handler)
        self.assertEqual(status, 200)
        self.assertIs(payload.get("ok"), False)
        self.assertEqual(payload.get("error_kind"), "command_failed")
        self.assertNotIn("correlation_id", payload)

    def test_control_api_error_audit_is_redacted_but_retains_operational_metadata(self):
        body = {
            "action": "synthetic_action",
            "inv_id": "synthetic-case",
            "payload": {"query": QUERY_SECRET, "path": PATH_SECRET, "body": BODY_SECRET},
        }
        handler = CaptureHandler(f"/api/v1/control/ui/command?trace={QUERY_SECRET}", body)
        with mock.patch.object(
            self.control_service,
            "authorize",
            return_value={"ok": True, "token_id": "synthetic-token", "actor": "synthetic-agent"},
        ), mock.patch.object(self.control_service, "ui_command", side_effect=RuntimeError(EXCEPTION_SECRET)):
            self.control_routes.handle_post(handler, urlsplit(handler.path), body, self.app)

        status, response = self._response(handler)
        self.assertEqual(status, 500)
        self.assertIs(response.get("ok"), False)
        self.assertEqual(response.get("error"), "Une erreur interne est survenue.")
        corr = self._correlation_id(response)
        self._assert_private(response, correlation_id=corr)

        raw_jsonl = self.agent_audit.audit_path().read_text(encoding="utf-8")
        self._assert_private(raw_jsonl, correlation_id=corr)
        events = self.agent_audit.read_audit()
        self.assertEqual(len(events), 1)
        event = events[0]
        for field in ("ts", "actor", "tool", "scope", "params", "result", "ok", "duration_ms"):
            self.assertIn(field, event)
        self.assertTrue(event["ts"])
        self.assertEqual(event["actor"], "synthetic-agent")
        self.assertEqual(event["tool"], "control_ui_view")
        self.assertEqual(event["scope"], "ui_pilot")
        self.assertIs(event["ok"], False)
        audited_params = event["params"]
        if isinstance(audited_params, str):
            audited_params = json.loads(audited_params)
        self.assertIsInstance(audited_params, dict)
        self.assertEqual(audited_params.get("shape"), "object")
        self.assertGreater(audited_params.get("field_count", 0), 0)
        self.assertRegex(str(event["result"]), r"Erreur interne|correlation_id")
        self.assertIn(corr, json.dumps(event, ensure_ascii=False))

    def test_add_vault_entity_audit_redacts_the_entity_type_sentinel(self):
        body = {
            "entity": {
                "type": QUERY_SECRET,
                "value": BODY_SECRET,
                "source": "synthetic-test",
                "context": PATH_SECRET,
            },
        }
        handler = CaptureHandler(f"/api/v1/control/vault/synthetic-case/entities?trace={QUERY_SECRET}", body)
        with mock.patch.object(
            self.control_service,
            "authorize",
            return_value={"ok": True, "token_id": "synthetic-token", "actor": "synthetic-agent"},
        ), mock.patch.object(self.control_service, "add_vault_entity", side_effect=RuntimeError(EXCEPTION_SECRET)):
            self.control_routes.handle_post(handler, urlsplit(handler.path), body, self.app)
        status, response = self._response(handler)
        self.assertEqual(status, 500)
        self.assertIs(response.get("ok"), False)
        corr = self._correlation_id(response)
        self._assert_private(response, correlation_id=corr)
        raw_jsonl = self.agent_audit.audit_path().read_text(encoding="utf-8")
        self._assert_private(raw_jsonl, correlation_id=corr)
        event = self.agent_audit.read_audit()[-1]
        self.assertEqual(event.get("tool"), "add_vault_evidence")
        self.assertEqual(event.get("scope"), "analyst")
        self.assertIs(event.get("ok"), False)
        self.assertTrue(event.get("ts"))
        self._assert_private(event, correlation_id=corr)

    def test_pivot_failure_persists_only_generic_correlated_error(self):
        inv_id = "synthetic-pivot-case"
        self.app.vault.init_db()
        published = []
        plan = {
            "entity_type": "type:email",
            "entity_raw": QUERY_SECRET,
            "entity_norm": QUERY_SECRET,
            "core_entity": "Synthetic Person",
        }
        with mock.patch.object(self.app.sse_bus, "publish", side_effect=lambda *args: published.append(args)), \
             mock.patch.object(self.app.pivot_playbooks, "plan_pivot_playbook", return_value=plan), \
             mock.patch.object(self.app.pivot_playbooks, "execute_pivot_playbook", return_value={"ok": False, "errors": [EXCEPTION_SECRET], "findings_produced": 0}):
            self.app._run_dispatched_action(
                "synthetic-job", inv_id, "pivot_entity",
                {"entity_type": "type:email", "entity_raw": QUERY_SECRET, "context": {"body": BODY_SECRET}},
                7, (inv_id, "pivot_entity", QUERY_SECRET),
            )

        rows = self.app.vault.list_pivot_queue(inv_id)
        self.assertEqual(len(rows), 1)
        error_msg = rows[0].get("error_msg") or ""
        self.assertIn("Erreur interne", error_msg)
        self._assert_private(error_msg)
        corr_match = re.search(r"[0-9a-f]{16}", error_msg)
        self.assertIsNotNone(corr_match, error_msg)
        corr = corr_match.group(0)
        self.assertEqual(error_msg, f"Une erreur interne est survenue. Corrélation : {corr}")
        progress = [event for event in published if event[1] == "pivot.progress"][-1][2]
        self.assertEqual(progress.get("error"), "Une erreur interne est survenue.")
        self.assertEqual(progress.get("correlation_id"), corr)
        self.assertNotIn("current_entity", progress)
        self._assert_private(progress, correlation_id=corr)
        ack = [event for event in published if event[1] == "action.ack" and event[2].get("state") == "error"]
        self.assertTrue(ack)
        pivot_result = ack[-1][2].get("result", {})
        self.assertEqual(pivot_result.get("errors"), ["Une erreur interne est survenue."])
        self.assertEqual(pivot_result.get("correlation_id"), corr)
        self._assert_private(pivot_result, correlation_id=corr)


if __name__ == "__main__":
    unittest.main()
