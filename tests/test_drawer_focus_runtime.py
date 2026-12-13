"""Synthetic runtime regressions for drawer and deletion focus management."""

import os
from pathlib import Path
import shutil
import subprocess
import unittest


HUB_DIR = Path(__file__).resolve().parent.parent / "containers" / "hub"
EVENTS_PATH = HUB_DIR / "static" / "js" / "11-events-init.js"
DOSSIERS_PATH = HUB_DIR / "static" / "js" / "03-dossiers-tools.js"

NODE_HARNESS = r"""
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');

const focusEvents = [];
class Element {
  constructor(id, {parent = null, role = '', visible = true, tagName = 'button'} = {}) {
    this.id = id;
    this.parentElement = parent;
    this.role = role;
    this.visible = visible;
    this.tagName = tagName;
    this.attributes = new Map();
    this.classNames = new Set();
    this.isConnected = true;
    this.disabled = false;
    this.children = [];
    if (parent) parent.children.push(this);
    this.classList = {
      contains: name => this.classNames.has(name),
      add: name => this.classNames.add(name),
      remove: name => this.classNames.delete(name),
      toggle: name => {
        if (this.classNames.has(name)) this.classNames.delete(name);
        else this.classNames.add(name);
        return this.classNames.has(name);
      },
    };
  }
  setAttribute(name, value) {
    this.attributes.set(name, String(value));
    if (name === 'inert') this.inert = true;
  }
  removeAttribute(name) {
    this.attributes.delete(name);
    if (name === 'inert') this.inert = false;
  }
  getAttribute(name) { return this.attributes.has(name) ? this.attributes.get(name) : null; }
  hasAttribute(name) { return this.attributes.has(name); }
  matches(selector) { return selector === '[role="dialog"]' && this.role === 'dialog'; }
  querySelector(selector) {
    if (selector === '#drawer-close') return byId.get('drawer-close');
    if (selector === '[role="dialog"]') return this.role === 'dialog' ? this : null;
    return null;
  }
  querySelectorAll(selector) {
    if (this.id === 'drawer' && selector.includes('button')) {
      return [byId.get('drawer-close'), byId.get('drawer-next')].filter(Boolean);
    }
    return [];
  }
  getClientRects() { return this.visible ? [{}] : []; }
  focus(options) {
    document.activeElement = this;
    focusEvents.push({id: this.id, options: options || null});
  }
  contains(element) {
    for (let node = element; node; node = node.parentElement) if (node === this) return true;
    return false;
  }
}

const byId = new Map();
const add = element => { byId.set(element.id, element); return element; };
const drawer = add(new Element('drawer', {role: 'dialog'}));
drawer.setAttribute('aria-hidden', 'true');
drawer.setAttribute('inert', '');
const drawerTitle = add(new Element('drawer-title', {tagName: 'span'}));
const drawerBody = add(new Element('drawer-body', {tagName: 'div'}));
const closeButton = add(new Element('drawer-close', {parent: drawer}));
const nextButton = add(new Element('drawer-next', {parent: drawer}));
const trigger = add(new Element('drawer-trigger'));
const heading = add(new Element('dossiers-title', {tagName: 'h2', visible: true}));
const status = add(new Element('toast', {role: 'status'}));

const document = {
  activeElement: trigger,
  body: new Element('body', {tagName: 'body'}),
  getElementById: id => byId.get(id) || null,
  querySelector(selector) {
    if (selector === '.drawer.open, .modal-backdrop.open') return drawer.classList.contains('open') ? drawer : null;
    return null;
  },
  querySelectorAll(selector) {
    if (selector === '.src-card.kbd-focus') return [];
    return [];
  },
};
const window = {confirmCalls: [], confirm(message) { this.confirmCalls.push(message); return true; }};
const HubState = {
  selectedCardId: null,
  invId: 'synthetic-review-inv',
  invTarget: 'Aster Example',
  feed: [{
    id: 'synthetic-finding',
    title: 'Synthetic source detail',
    source: 'synthetic-engine',
    url: 'https://directory.example.invalid/synthetic-source',
    snippet: 'Fictional drawer fixture.',
  }],
};
const apiCalls = [];
let apiResponse = {ok: true, complete: true};
async function api(url, options) { apiCalls.push({url, options}); return apiResponse; }
const toastCalls = [];
function toast(message) { toastCalls.push(message); }
function loadDossiers() {}
function safeHttpUrl(value) { return value; }
function _fluxConfBadge() { return {pct: 90, cls: 'b-ok'}; }
function esc(value) { return String(value == null ? '' : value); }
function regData() { return 'synthetic-registered-action'; }
const CSS = {escape: value => String(value)};

function tabOrder() {
  const all = [trigger, closeButton, nextButton];
  return all.filter(element => {
    if (element.disabled || !element.isConnected || !element.visible) return false;
    for (let node = element; node; node = node.parentElement) {
      if (node.inert || node.getAttribute('aria-hidden') === 'true' || node.hidden) return false;
    }
    return true;
  });
}

const context = {
  document, window, HubState, api, toast, loadDossiers, focusEvents, apiCalls, toastCalls,
  tabOrder, safeHttpUrl, _fluxConfBadge, esc, regData, CSS,
};
vm.createContext(context);

const events = fs.readFileSync(process.env.EVENTS_JS_PATH, 'utf8');
const accessibleDialogHelpers = events.slice(0, events.indexOf('function togglePortraitSheet()'));
const keyHandlerStart = events.indexOf('function fluxKeyHandler(e)');
const keyHandlerEnd = events.indexOf('\nfunction fluxScrollHide', keyHandlerStart);
assert.ok(keyHandlerStart >= 0 && keyHandlerEnd > keyHandlerStart);
const keyHandler = events.slice(keyHandlerStart, keyHandlerEnd);
const drawerStart = events.indexOf('function closeDrawer()');
const drawerEnd = events.indexOf('\nfunction fluxDelegatedClick', drawerStart);
assert.ok(drawerStart >= 0 && drawerEnd > drawerStart);
vm.runInContext(
  accessibleDialogHelpers + '\n' + keyHandler + '\n' + events.slice(drawerStart, drawerEnd) +
  '\nglobalThis.testShowAccessibleDialog = showAccessibleDialog;' +
  '\nglobalThis.testHideAccessibleDialog = hideAccessibleDialog;' +
  '\nglobalThis.testFluxKeyHandler = fluxKeyHandler;' +
  '\nglobalThis.testOpenFluxDrawer = openFluxDrawer;' +
  '\nglobalThis.testCloseDrawer = closeDrawer;',
  context,
);

const dossiers = fs.readFileSync(process.env.DOSSIERS_JS_PATH, 'utf8');
const deleteStart = dossiers.indexOf('async function deleteDossier(id)');
const deleteEnd = dossiers.indexOf('\nfunction partialDossierDeleteNotice', deleteStart);
assert.ok(deleteStart >= 0 && deleteEnd > deleteStart);
vm.runInContext(
  dossiers.slice(deleteStart, deleteEnd) +
  '\nglobalThis.testDeleteDossier = deleteDossier;' +
  '\nglobalThis.testFocusDossierDeleteResult = focusDossierDeleteResult;',
  context,
);

// The closed drawer is removed from the modeled Tab sequence before opening.
assert.equal(drawer.getAttribute('aria-hidden'), 'true');
assert.equal(drawer.inert, true);
assert.deepEqual(tabOrder().map(element => element.id), ['drawer-trigger']);
let prevented = false;
context.testFluxKeyHandler({key: 'Tab', shiftKey: false, target: trigger, preventDefault() { prevented = true; }});
assert.equal(prevented, false);
assert.equal(document.activeElement, trigger);

// Opening removes inert, announces the visible state, and focuses the close button.
context.testOpenFluxDrawer('synthetic-finding');
assert.equal(drawer.getAttribute('aria-hidden'), 'false');
assert.equal(drawer.inert, false);
assert.equal(document.activeElement, closeButton);
assert.deepEqual(tabOrder().map(element => element.id), ['drawer-trigger', 'drawer-close', 'drawer-next']);

// Closing restores the hidden/inert state and returns focus to the opener.
context.testCloseDrawer();
assert.equal(drawer.getAttribute('aria-hidden'), 'true');
assert.equal(drawer.inert, true);
assert.equal(document.activeElement, trigger);
assert.deepEqual(tabOrder().map(element => element.id), ['drawer-trigger']);

async function verifyDeleteFocus() {
  heading.visible = true;
  document.activeElement = trigger;
  await context.testDeleteDossier('synthetic-dossier-id');
  assert.equal(document.activeElement, heading);
  assert.equal(window.confirmCalls.length, 1);
  assert.match(window.confirmCalls[0], /dossier et son historique/);
  assert.equal(apiCalls[0].url, '/api/investigations/delete');
  assert.equal(JSON.parse(apiCalls[0].options.body).human_confirmed, true);

  heading.visible = false;
  document.activeElement = trigger;
  await context.testDeleteDossier('synthetic-dossier-id');
  assert.equal(document.activeElement, status);
  assert.equal(window.confirmCalls.length, 2);
  assert.equal(apiCalls.length, 2);
}

verifyDeleteFocus().then(() => process.stdout.write('drawer and deletion focus runtime contract OK\n'))
  .catch(error => { console.error(error); process.exitCode = 1; });
"""


@unittest.skipUnless(shutil.which("node"), "Node.js is required for this focus runtime test")
class TestDrawerFocusRuntime(unittest.TestCase):
    def test_drawer_tab_state_and_deletion_focus_restoration(self):
        env = {
            "PATH": os.environ.get("PATH", ""),
            "EVENTS_JS_PATH": str(EVENTS_PATH),
            "DOSSIERS_JS_PATH": str(DOSSIERS_PATH),
        }
        result = subprocess.run(
            ["node", "-e", NODE_HARNESS],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
            env=env,
        )
        self.assertEqual(result.returncode, 0, f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}")
        self.assertIn("drawer and deletion focus runtime contract OK", result.stdout)


if __name__ == "__main__":
    unittest.main()
