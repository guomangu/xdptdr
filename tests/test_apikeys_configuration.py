"""Synthetic API/UI contracts for invalid Hub API-key configuration."""

import importlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from types import SimpleNamespace
from urllib.parse import urlsplit
from unittest import mock


REPO_ROOT = Path(__file__).resolve().parent.parent
HUB_DIR = REPO_ROOT / "containers" / "hub"
UI_HUB_DIR = Path(os.environ.get("API_KEYS_UI_HUB_ROOT", HUB_DIR)).resolve()
sys.path.insert(0, str(HUB_DIR))

PROVIDERS = ("github", "virustotal", "shodan", "hunter", "hibp")
INVALID_MESSAGE = (
    "La configuration des clés API est invalide ou illisible. "
    "Corrigez localement le fichier de configuration avant de réessayer."
)


class FakeHandler:
    def __init__(self):
        self.payload = None
        self.status = None

    def _send_json(self, payload, status=200, **_kwargs):
        self.payload = payload
        self.status = status

    def _send_bytes(self, *_args, **_kwargs):
        raise AssertionError("unexpected byte response in API-key route test")


class ApiKeyConfigurationApiTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="xdptdr-api-keys-test-")
        self.data_dir = Path(self.temp.name) / "hub-data"
        self.data_dir.mkdir(mode=0o700)
        self.previous_env = os.environ.get("HUB_DATA_DIR")
        prior_module = sys.modules.get("apikeys")
        self.previous_module_data_dir = getattr(
            prior_module, "DATA_DIR", Path(self.previous_env or "/data")
        )
        self.previous_module_keys_file = getattr(
            prior_module,
            "API_KEYS_FILE",
            self.previous_module_data_dir / "api_keys.json",
        )
        os.environ["HUB_DATA_DIR"] = str(self.data_dir)

        self.apikeys = importlib.import_module("apikeys")
        self.apikeys = importlib.reload(self.apikeys)
        self.apikeys.DATA_DIR = self.data_dir
        self.apikeys.API_KEYS_FILE = self.data_dir / "api_keys.json"
        self.routes = importlib.import_module("routes.system_routes")

    def tearDown(self):
        self.apikeys.DATA_DIR = self.previous_module_data_dir
        self.apikeys.API_KEYS_FILE = self.previous_module_keys_file
        if self.previous_env is None:
            os.environ.pop("HUB_DATA_DIR", None)
        else:
            os.environ["HUB_DATA_DIR"] = self.previous_env
        self.temp.cleanup()

    def get_api(self):
        handler = FakeHandler()
        handled = self.routes.handle_get(handler, urlsplit("/api/settings/apikeys"), {})
        self.assertTrue(handled)
        self.assertEqual(handler.status, 200)
        return handler.payload

    def post_api(self, payload):
        handler = FakeHandler()
        app_stub = SimpleNamespace(
            SPIDERFOOT_URL="http://127.0.0.1:5001",
            http_json=lambda *_args, **_kwargs: {"ok": True},
        )
        with mock.patch.object(
            self.apikeys,
            "sync_keys_to_spiderfoot",
            return_value={"ok": True, "message": "synthetic sync skipped"},
        ):
            handled = self.routes.handle_post(
                handler, urlsplit("/api/settings/apikeys"), payload, app_stub
            )
        self.assertTrue(handled)
        return handler.status, handler.payload

    def test_absent_configuration_can_be_initialized_and_then_reads_masked(self):
        absent = self.get_api()
        self.assertEqual(absent["state"], "absent")
        self.assertTrue(absent["ok"])
        self.assertEqual(set(absent["keys"]), set(PROVIDERS))
        self.assertTrue(all(value == "" for value in absent["keys"].values()))
        self.assertFalse(any(absent["configured"].values()))

        status, saved = self.post_api({"github": "synthetic-github-key-9384"})
        self.assertEqual(status, 200)
        self.assertTrue(saved["ok"])
        self.assertEqual(saved["state"], "valid")
        self.assertEqual(saved["keys"]["github"], "••••9384")
        self.assertNotIn("synthetic-github-key-9384", json.dumps(saved, ensure_ascii=False))

        loaded = self.get_api()
        self.assertTrue(loaded["ok"])
        self.assertEqual(loaded["state"], "valid")
        self.assertEqual(loaded["keys"]["github"], "••••9384")
        self.assertNotIn("synthetic-github-key-9384", json.dumps(loaded, ensure_ascii=False))

    def test_valid_existing_json_is_masked_and_remains_mutable(self):
        self.apikeys.API_KEYS_FILE.write_text(
            json.dumps({"github": "synthetic-valid-github-token-6812", "hunter": "short"}),
            encoding="utf-8",
        )
        loaded = self.get_api()
        self.assertEqual(loaded["state"], "valid")
        self.assertTrue(loaded["ok"])
        self.assertEqual(loaded["keys"]["github"], "••••6812")
        self.assertEqual(loaded["keys"]["hunter"], "••••hort")
        self.assertNotIn("synthetic-valid-github-token-6812", json.dumps(loaded, ensure_ascii=False))

        status, saved = self.post_api({"github": "synthetic-updated-token-4291"})
        self.assertEqual(status, 200)
        self.assertEqual(saved["state"], "valid")
        self.assertEqual(saved["keys"]["github"], "••••4291")
        self.assertNotIn("synthetic-updated-token-4291", json.dumps(saved, ensure_ascii=False))

    def test_truncated_json_is_reported_generically_and_never_overwritten(self):
        sentinel = "SYNTHETIC_TEST_KEY_SENTINEL_DO_NOT_LEAK_7642"
        original = (f'{{"github":"{sentinel}", "hunter": ').encode("utf-8")
        self.apikeys.API_KEYS_FILE.write_bytes(original)
        path_text = str(self.apikeys.API_KEYS_FILE)

        get_result = self.get_api()
        post_status, post_result = self.post_api({"github": "synthetic-replacement-9951"})
        self.assertEqual(post_status, 409)

        for result in (get_result, post_result):
            serialized = json.dumps(result, ensure_ascii=False)
            self.assertFalse(result["ok"])
            self.assertEqual(result["state"], "invalid")
            self.assertEqual(result["error"], INVALID_MESSAGE)
            self.assertEqual(set(result), {"ok", "state", "error"})
            self.assertNotIn(sentinel, serialized)
            self.assertNotIn(path_text, serialized)
            self.assertNotIn("JSONDecodeError", serialized)
            self.assertNotIn("Expecting property name", serialized)
        self.assertEqual(self.apikeys.API_KEYS_FILE.read_bytes(), original)
        self.assertEqual(list(self.data_dir.glob(".api_keys.*.tmp")), [])

    def test_non_regular_key_path_fails_closed(self):
        self.apikeys.API_KEYS_FILE.mkdir()
        result = self.get_api()
        self.assertFalse(result["ok"])
        self.assertEqual(result["state"], "invalid")
        self.assertEqual(result["error"], INVALID_MESSAGE)
        status, save_result = self.post_api({"github": "synthetic-must-not-be-written"})
        self.assertEqual(status, 409)
        self.assertFalse(save_result["ok"])
        self.assertEqual(save_result["state"], "invalid")
        self.assertTrue(self.apikeys.API_KEYS_FILE.is_dir())
        self.assertEqual(list(self.data_dir.glob(".api_keys.*.tmp")), [])


NODE_HARNESS = r"""
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');

class Element {
  constructor(id) {
    this.id = id;
    this.value = '';
    this.disabled = false;
    this.textContent = '';
    this.attributes = new Map();
    this.classNames = new Set();
    this.classList = {
      add: name => this.classNames.add(name),
      remove: name => this.classNames.delete(name),
      contains: name => this.classNames.has(name),
    };
  }
  setAttribute(name, value) { this.attributes.set(name, String(value)); }
  getAttribute(name) { return this.attributes.has(name) ? this.attributes.get(name) : null; }
}

const providers = ['github', 'virustotal', 'shodan', 'hunter', 'hibp'];
const elements = new Map();
for (const provider of providers) elements.set('ak-' + provider, new Element('ak-' + provider));
elements.set('ak-status', new Element('ak-status'));
elements.set('ak-save', new Element('ak-save'));
elements.set('apikeys-modal', new Element('apikeys-modal'));
const document = {
  getElementById: id => elements.get(id) || null,
  querySelectorAll: selector => selector.includes('input')
    ? providers.map(provider => elements.get('ak-' + provider))
    : [],
};
const apiCalls = [];
let responses = [];
let pendingApi = null;
async function api(url, options = {}) {
  apiCalls.push({url, options});
  if (pendingApi) return await pendingApi;
  const response = responses.shift();
  if (response && response.reject) throw new Error(response.reject);
  return response;
}
const toastCalls = [];
function toast(message) { toastCalls.push(String(message)); }
function showAccessibleDialog() {}
function hideAccessibleDialog() {}

const source = fs.readFileSync(process.env.OPERATIONS_JS_PATH, 'utf8');
const start = source.indexOf('const API_KEY_PROVIDER_FIELDS');
const end = source.indexOf('\nfunction openInspectModal', start);
assert.ok(start >= 0 && end > start, 'could not extract API-key modal functions');
const context = {document, api, toast, showAccessibleDialog, hideAccessibleDialog};
vm.createContext(context);
vm.runInContext(source.slice(start, end) +
  '\nglobalThis.testOpen = openApiKeysModal; globalThis.testSave = saveApiKeys;', context);

function setFormValues(value) {
  for (const provider of providers) document.getElementById('ak-' + provider).value = value;
}
function assertEnabled(enabled) {
  for (const provider of providers) {
    assert.equal(document.getElementById('ak-' + provider).disabled, !enabled, provider + ' disabled state');
  }
  assert.equal(document.getElementById('ak-save').disabled, !enabled, 'save button disabled state');
}
function keys(values = {}) {
  const result = {};
  for (const provider of providers) result[provider] = values[provider] || '';
  return result;
}

async function main() {
  // An absent configuration is a healthy editable state.
  setFormValues('stale synthetic value');
  responses = [{ok: true, state: 'absent', keys: keys()}];
  await context.testOpen();
  assertEnabled(true);
  assert.ok(providers.every(p => document.getElementById('ak-' + p).value === ''));

  // A valid configuration is editable and loads only the API's masked values.
  responses = [{ok: true, state: 'valid', keys: keys({github: '••••6812'})}];
  await context.testOpen();
  assertEnabled(true);
  assert.equal(document.getElementById('ak-github').value, '••••6812');

  // A save that races with corruption must lock and clear the form too.
  setFormValues('synthetic stale value before POST');
  responses = [{ok: false, state: 'invalid', error: 'synthetic POST parser detail'}];
  await context.testSave();
  assertEnabled(false);
  assert.ok(providers.every(p => document.getElementById('ak-' + p).value === ''), 'invalid POST must clear values');
  const postRecoveryStatus = document.getElementById('ak-status').textContent;
  assert.match(postRecoveryStatus.toLowerCase(), /corrige|restaur|local/);
  assert.ok(!postRecoveryStatus.includes('synthetic POST parser detail'));

  // Invalid state clears prior values, announces a safe status, and prevents POST.
  responses = [{ok: false, state: 'invalid', error: 'synthetic parser/path detail must not be shown'}];
  await context.testOpen();
  assertEnabled(false);
  assert.ok(providers.every(p => document.getElementById('ak-' + p).value === ''), 'invalid state must clear values');
  const recoveryStatus = document.getElementById('ak-status').textContent;
  assert.match(recoveryStatus.toLowerCase(), /corrige|restaur|local/);
  assert.ok(!recoveryStatus.includes('synthetic parser/path detail'));
  const callsBeforeSave = apiCalls.length;
  await context.testSave();
  assert.equal(apiCalls.length, callsBeforeSave, 'save must not issue an API call while configuration is invalid');

  // Transport, sanitized 5xx, and unexpected schema all fail closed with one
  // generic verification message, distinct from the local-recovery guidance.
  const genericFailures = [
    {response: {ok: false, error: 'SYNTHETIC_HTTP_500_DETAIL'}},
    {response: {ok: true, state: 'unknown', keys: keys()}, detail: 'SYNTHETIC_SCHEMA_DETAIL'},
    {response: {reject: 'SYNTHETIC_TRANSPORT_DETAIL'}, detail: 'SYNTHETIC_TRANSPORT_DETAIL'},
  ];
  for (const failure of genericFailures) {
    setFormValues('stale synthetic value before failed reload');
    responses = [failure.response];
    await context.testOpen();
    assertEnabled(false);
    assert.ok(providers.every(p => document.getElementById('ak-' + p).value === ''), 'failed load must clear values');
    const genericStatus = document.getElementById('ak-status').textContent;
    assert.match(genericStatus.toLowerCase(), /impossible.*vérifier/);
    assert.notEqual(genericStatus, recoveryStatus, 'failure categories must have distinct guidance');
    for (const detail of ['SYNTHETIC_HTTP_500_DETAIL', 'SYNTHETIC_SCHEMA_DETAIL', 'SYNTHETIC_TRANSPORT_DETAIL']) {
      assert.ok(!genericStatus.includes(detail), 'must not expose ' + detail);
    }
  }

  // Reopening first clears stale values, even before an invalid response arrives.
  setFormValues('stale value from previous render');
  let resolvePending;
  pendingApi = new Promise(resolve => { resolvePending = resolve; });
  const reload = context.testOpen();
  assertEnabled(false);
  assert.ok(providers.every(p => document.getElementById('ak-' + p).value === ''), 'reload must clear values before fetch resolves');
  resolvePending({ok: false, state: 'invalid', error: 'synthetic detail'});
  await reload;
  pendingApi = null;
  assertEnabled(false);
  assert.ok(providers.every(p => document.getElementById('ak-' + p).value === ''));

  console.log('API-key invalid-configuration UI contracts OK');
}

main().catch(error => { console.error(error); process.exitCode = 1; });
"""


@unittest.skipUnless(shutil.which("node"), "Node.js is required for the synthetic API-key UI harness")
class ApiKeyConfigurationUiTests(unittest.TestCase):
    def test_invalid_reload_clears_and_locks_fields_until_healthy_configuration(self):
        env = os.environ.copy()
        env["OPERATIONS_JS_PATH"] = str(UI_HUB_DIR / "static" / "js" / "03c-operations-tools.js")
        result = subprocess.run(
            ["node", "-e", NODE_HARNESS],
            cwd=REPO_ROOT,
            env=env,
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        self.assertEqual(result.returncode, 0, f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}")
        self.assertIn("API-key invalid-configuration UI contracts OK", result.stdout)

    def test_status_region_is_accessible_and_save_button_is_selectable(self):
        html = (UI_HUB_DIR / "index.html").read_text(encoding="utf-8")
        status_match = re.search(r'<span\b[^>]*id="ak-status"[^>]*>', html)
        self.assertIsNotNone(status_match, "API-key status span is missing")
        self.assertRegex(status_match.group(0), r'\brole="status"')
        self.assertRegex(status_match.group(0), r'\baria-live="polite"')
        self.assertRegex(html, r'<button[^>]*id="ak-save"')


if __name__ == "__main__":
    unittest.main()
