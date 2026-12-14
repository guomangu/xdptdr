"""Synthetic DOM/VM checks for Cycle 3 loading and mobile-sheet regressions."""

import os
from pathlib import Path
import re
import shutil
import subprocess
import unittest


HUB_DIR = Path(os.environ.get("CYCLE3_UI_HUB_ROOT", Path(__file__).resolve().parent.parent / "containers" / "hub")).resolve()
LAYOUT_CSS = HUB_DIR / "static" / "css" / "04-vault-graph.css"

NODE_HARNESS = r"""
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');

class Element {
  constructor(id) {
    this.id = id;
    this.attributes = new Map();
    this.dataset = {};
    this.hidden = false;
    this.value = '';
    this._innerHTML = '';
    this._textContent = '';
    this.style = {};
    this.classNames = new Set();
    this.children = [];
    this.classList = {
      contains: name => this.classNames.has(name),
      add: name => this.classNames.add(name),
      remove: name => this.classNames.delete(name),
      toggle: (name, force) => {
        const next = force === undefined ? !this.classNames.has(name) : !!force;
        if (next) this.classNames.add(name); else this.classNames.delete(name);
        return next;
      },
    };
  }
  setAttribute(name, value) {
    this.attributes.set(name, String(value));
    if (name === 'data-state') this.dataset.state = String(value);
  }
  get innerHTML() { return this._innerHTML; }
  set innerHTML(value) { this._innerHTML = String(value == null ? '' : value); }
  get textContent() { return this._textContent; }
  set textContent(value) { this._textContent = String(value == null ? '' : value); }
  getAttribute(name) { return this.attributes.has(name) ? this.attributes.get(name) : null; }
  removeAttribute(name) {
    this.attributes.delete(name);
    if (name === 'data-state') delete this.dataset.state;
  }
  contains(child) { return this.children.includes(child); }
  querySelector() { return this.children[0] || null; }
  focus() { if (activeDocument) activeDocument.activeElement = this; }
  querySelector() { return this.children[0] || null; }
  replaceChildren() { this.innerHTML = ''; this.children = []; }
  getBoundingClientRect() { return {width: 620, height: 420}; }
}

const ids = [
  'dossiers-list','dossiers-load-status','tab-dossiers','dossiers-filter-q',
  'vault-load-status','tab-vault','vault-f-count','vault-a-count','vault-inv-select','vault-q','vault-min-split',
  'vault-tax-bar','vault-facets-cnt','vault-signal-bar','vault-cat-bar','vault-tree-view','vault-findings-list',
  'vault-archives-list','vault-archive-filter','graph-load-status','tab-graph','graph-inv-select','graph-signal-only',
  'graph-canvas','graph-empty-state','timeline-count','timeline-strip',
];

function makeDocument() {
  const elements = new Map(ids.map(id => [id, new Element(id)]));
  const canvas = elements.get('graph-canvas');
  canvas.parentElement = {getBoundingClientRect: () => ({width: 620, height: 420})};
  canvas.getContext = () => ({});
  const body = new Element('body');
  const document = {
    elements, body, documentElement: {scrollTop: 0, style: {setProperty() {}}}, activeElement: body,
    getElementById: id => elements.get(id) || null,
    querySelectorAll: () => [], querySelector: () => null,
    addEventListener() {},
  };
  return document;
}

const API_SOURCE = fs.readFileSync(process.env.CORE_JS_PATH, 'utf8');
const apiStart = API_SOURCE.indexOf('async function api(');
const apiEnd = API_SOURCE.indexOf('\nfunction syncTopbarHeight()', apiStart);
assert.ok(apiStart >= 0 && apiEnd > apiStart, 'could not extract api()');
const API_FN = API_SOURCE.slice(apiStart, apiEnd);

const SUCCESS = {
  '/api/investigations': {ok: true, items: []},
  '/api/vault/search': {ok: true, findings: [], archives: [], stats: {findings: 0, archives: 0, by_category: {}}},
  '/api/vault/tree': {ok: true, tree: [], stats: {total_findings: 0}},
  '/api/vault/tags': {ok: true, tags: []},
  '/api/vault/graph': {ok: true, nodes: [], edges: [], timeline: []},
};

function contextFor(failure = null, successOverrides = {}) {
  const document = makeDocument();
  const calls = [];
  const context = {
    document,
    window: {scrollY: 0, scrollTo() {}, location: {href: 'http://localhost/'}, addEventListener() {}},
    NAV_STATE: {activeTab: 'flux', activeInvId: '', scrollByTab: {}, activityByTab: {}},
    HubState: {invId: null, invTarget: '', tokens: []},
    CSS: {escape: String}, Element,
    AbortController, setTimeout, clearTimeout,
    calls,
    CAT_LABELS: {all: 'Tout', email: 'E-mail'},
    _vaultSelectedTags: new Set(), _vaultViewMode: 'tree',
    esc: value => String(value == null ? '' : value), regAction: () => 'synthetic-action',
    safeHttpUrl: value => value,
    renderCorrelationsBanner() {}, renderConflictsPanel() {}, renderChronoProfileBadge() {},
    renderBiaxialFilterBar() {}, renderSignalBar() {}, renderRecursiveTree() {},
    setVaultViewMode() {}, bindGraphCanvasEvents() {}, drawGraph() {},
    renderTopbarRunningBanner() {}, _clearTabActivity() {}, syncTopbarHeight() {},
    persistNavState() {}, closeDrawer() {}, closeInspectModal() {}, closeApiKeysModal() {},
    fetch: async (path, options) => {
      calls.push(path);
      const base = Object.keys(SUCCESS).find(key => path.startsWith(key));
      if (failure && path.startsWith(failure.path)) {
        if (failure.kind === 'reject') throw new Error('SYNTHETIC-TRANSPORT-SECRET');
        if (failure.kind === 'http') {
          return {ok: false, status: 503, json: async () => SUCCESS[base]};
        }
        if (failure.kind === 'false') {
          return {ok: true, status: 200, json: async () => ({ok: false, error: 'SYNTHETIC-API-SECRET'})};
        }
        if (failure.kind === 'invalid') {
          return {ok: true, status: 200, json: async () => ({ok: true})};
        }
      }
      return {ok: true, status: 200, json: async () => Object.prototype.hasOwnProperty.call(successOverrides, base) ? successOverrides[base] : SUCCESS[base]};
    },
  };
  vm.createContext(context);
  vm.runInContext(API_FN, context);
  vm.runInContext(fs.readFileSync(process.env.DOSSIERS_JS_PATH, 'utf8'), context);
  vm.runInContext(fs.readFileSync(process.env.VAULT_JS_PATH, 'utf8'), context);
  vm.runInContext(fs.readFileSync(process.env.GRAPH_JS_PATH, 'utf8'), context);
  // Canvas painting is outside the loader-state contract under test.
  vm.runInContext('drawGraph = function() {}; bindGraphCanvasEvents = function() {};', context);
  return context;
}

function assertErrorState(page, context) {
  const el = context.document.elements;
  if (page === 'dossiers') {
    const box = el.get('dossiers-list');
    const status = el.get('dossiers-load-status');
    assert.equal(status.hidden, false);
    assert.equal(status.dataset.state, 'error');
    assert.equal(status.getAttribute('role'), 'alert');
    assert.match(status.innerHTML, /Impossible de charger les dossiers/);
    assert.match(status.innerHTML, /Réessayer/);
    assert.match(status.innerHTML, /onclick="loadDossiers\(\)"/);
    assert.doesNotMatch(status.innerHTML, /SYNTHETIC-/);
    assert.doesNotMatch(box.innerHTML, /Aucun dossier sauvegardé/);
    return;
  }
  const status = el.get(page === 'vault' ? 'vault-load-status' : 'graph-load-status');
  const noun = page === 'vault' ? 'coffre' : 'graphe';
  assert.equal(status.hidden, false);
  assert.equal(status.dataset.state, 'error');
  assert.equal(status.getAttribute('role'), 'alert');
  assert.match(status.innerHTML, new RegExp(`Impossible de charger le ${noun}`));
  assert.match(status.innerHTML, /Réessayer/);
  assert.match(status.innerHTML, new RegExp(`onclick="load${page === 'vault' ? 'Vault' : 'Graph'}\\(\\)"`));
  assert.doesNotMatch(status.innerHTML, /SYNTHETIC-/);
  if (page === 'vault') {
    assert.equal(el.get('vault-f-count').textContent, '—');
    assert.equal(el.get('vault-a-count').textContent, '—');
    assert.doesNotMatch(el.get('vault-findings-list').textContent, /Aucune découverte/);
    assert.doesNotMatch(el.get('vault-archives-list').textContent, /Aucune page web/);
  } else {
    assert.equal(el.get('timeline-count').textContent, '—');
    assert.equal(el.get('graph-empty-state').hidden, true);
    assert.doesNotMatch(el.get('timeline-strip').textContent, /Aucun événement chronologique/);
  }
}

function successFor(page, context) {
  const el = context.document.elements;
  if (page === 'dossiers') {
    assert.match(el.get('dossiers-list').innerHTML, /Aucun dossier sauvegardé/);
    assert.doesNotMatch(el.get('dossiers-list').innerHTML, /view-load-state|Impossible de charger/);
  } else if (page === 'vault') {
    assert.equal(el.get('vault-load-status').hidden, true);
    assert.equal(el.get('vault-f-count').textContent, '0');
    assert.equal(el.get('vault-a-count').textContent, '0');
    assert.match(el.get('vault-findings-list').innerHTML, /Aucune découverte/);
    assert.match(el.get('vault-archives-list').innerHTML, /Aucune page web archivée/);
  } else {
    assert.equal(el.get('graph-load-status').hidden, true);
    assert.equal(el.get('timeline-count').textContent, '0');
    assert.equal(el.get('graph-empty-state').hidden, false);
    assert.match(el.get('timeline-strip').innerHTML, /Aucun événement chronologique/);
  }
}

const LOADERS = {
  dossiers: {call: ctx => vm.runInContext('loadDossiers()', ctx), path: '/api/investigations'},
  vault: {call: ctx => vm.runInContext('loadVault()', ctx), path: '/api/vault/search'},
  graph: {call: ctx => vm.runInContext('loadGraph()', ctx), path: '/api/vault/graph'},
};

(async () => {
  for (const [page, loader] of Object.entries(LOADERS)) {
    for (const kind of ['reject', 'http', 'false', 'invalid']) {
      const failure = {path: loader.path, kind};
      const context = contextFor(failure);
      const result = await loader.call(context);
      assert.equal(result, false, `${page}/${kind} should fail closed`);
      assert.ok(context.calls.some(path => path.startsWith(loader.path)), `${page}/${kind} endpoint not requested`);
      assertErrorState(page, context);
      failure.kind = 'success';
      assert.equal(await loader.call(context), true, `${page}/${kind} retry should recover`);
      successFor(page, context);
    }
    const context = contextFor();
    const result = await loader.call(context);
    assert.equal(result, true, `${page} empty success should complete`);
    successFor(page, context);
  }

  const staleFailure = {path: '', kind: 'success'};
  const staleContext = contextFor(staleFailure, {
    '/api/investigations': {ok: true, items: [{id: 'synthetic-dossier', name: 'Synthetic dossier', target: 'Example'}]},
  });
  assert.equal(await LOADERS.dossiers.call(staleContext), true, 'initial dossier success should render');
  assert.match(staleContext.document.elements.get('dossiers-list').innerHTML, /Synthetic dossier/);
  staleFailure.path = '/api/investigations';
  staleFailure.kind = 'reject';
  assert.equal(await LOADERS.dossiers.call(staleContext), false, 'subsequent dossier transport failure should be reported');
  const dossierStatus = staleContext.document.elements.get('dossiers-load-status');
  assert.equal(dossierStatus.hidden, false, 'stale warning should be visible');
  assert.equal(dossierStatus.dataset.state, 'warning');
  assert.match(dossierStatus.innerHTML, /actualiser|précédent|ancien/i);
  assert.match(dossierStatus.innerHTML, /Réessayer/);
  assert.doesNotMatch(dossierStatus.innerHTML, /SYNTHETIC-/);
  assert.match(staleContext.document.elements.get('dossiers-list').innerHTML, /Synthetic dossier/, 'previous dossier must remain visible after refresh failure');
  console.log('Cycle 3 loader error/empty/stale runtime contracts OK');
})().catch(err => { console.error(err.stack || err); process.exit(1); });
"""

NAV_HARNESS = r"""
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const core = fs.readFileSync(process.env.CORE_JS_PATH, 'utf8');
const events = fs.readFileSync(process.env.EVENTS_JS_PATH, 'utf8');
const switchStart = core.indexOf('function switchTab(');
const switchEnd = core.indexOf('\nfunction pivotTarget(', switchStart);
const sheetStart = events.indexOf('function setPortraitSheetOpen(');
const sheetEnd = events.indexOf('\nfunction closeDrawer(', sheetStart);
const keyStart = events.indexOf('function fluxKeyHandler(e)');
const keyEnd = events.indexOf('\nfunction fluxScrollHide', keyStart);
assert.ok(switchStart >= 0 && switchEnd > switchStart && sheetStart >= 0 && sheetEnd > sheetStart && keyStart >= 0 && keyEnd > keyStart);

let activeDocument;
class Element {
  constructor(id, tab = '') {
    this.id = id; this.tab = tab; this.attributes = new Map(); this.children = [];
    this.hidden = false; this.isConnected = true; this.parentElement = null;
    this.classNames = new Set();
    this.classList = {
      contains: n => this.classNames.has(n), add: n => this.classNames.add(n),
      remove: n => this.classNames.delete(n),
      toggle: (n, force) => { const yes = force === undefined ? !this.classNames.has(n) : !!force; if (yes) this.classNames.add(n); else this.classNames.delete(n); return yes; },
    };
  }
  setAttribute(n, v) { this.attributes.set(n, String(v)); }
  getAttribute(n) { return this.attributes.has(n) ? this.attributes.get(n) : null; }
  removeAttribute(n) { this.attributes.delete(n); }
  focus() { if (activeDocument) activeDocument.activeElement = this; }
  contains(node) { for (let x = node; x; x = x.parentElement) if (x === this) return true; return false; }
  closest() { return null; }
  querySelector() { return this.children[0] || null; }
}

const body = new Element('body');
const panel = new Element('mobile-more-panel'); panel.hidden = true;
const more = new Element('btn-mobile-more'); more.setAttribute('aria-expanded', 'false');
const sheetToggle = new Element('btn-portrait-sheet-toggle'); sheetToggle.setAttribute('aria-expanded', 'false');
const sheetClose = new Element('btn-portrait-sheet-close');
const fluxPanel = new Element('tab-flux');
const searchInput = new Element('flux-input');
searchInput.setAttribute('role', 'combobox');
fluxPanel.children.push(searchInput); searchInput.parentElement = fluxPanel;
const dossiersPanel = new Element('tab-dossiers');
const vaultPanel = new Element('tab-vault');
const buttons = [new Element('nav-flux', 'flux'), new Element('nav-dossiers', 'dossiers'), new Element('nav-vault', 'vault'), more];
const byId = new Map([body,panel,more,sheetToggle,sheetClose,fluxPanel,searchInput,dossiersPanel,vaultPanel,...buttons].map(e => [e.id,e]));
panel.children.push(sheetToggle); sheetToggle.parentElement = panel;
const document = {
  body, activeElement: more, documentElement: {scrollTop: 0},
  getElementById: id => byId.get(id) || null,
  querySelectorAll(selector) {
    if (selector === '.tab-panel') return [fluxPanel,dossiersPanel,vaultPanel];
    if (selector === '.tab-btn, .rail-btn, .bottom-bar button, .mobile-more-panel button') return buttons;
    const match = selector.match(/\[data-tab="([^"]+)"\]/);
    return match ? buttons.filter(button => button.tab === match[1]) : [];
  },
  querySelector() { return null; },
};
activeDocument = document;
const window = {scrollY: 0, scrollTo() {}, location: {href: 'http://localhost/'}};
const context = {
  document, window, Element, CSS: {escape: String}, NAV_STATE: {activeTab:'dossiers', activeInvId:'', scrollByTab:{}, activityByTab:{}},
  HubState: {invId:null, searchRunning:null},
  _normalizeTabId: value => String(value || 'flux'), _clearTabActivity() {}, _markTabActivity() {},
  renderTopbarRunningBanner() {}, persistNavState() {}, syncTopbarHeight() {},
  fluxRefresh() {}, loadDossiers() {}, loadVault() {}, loadGraph() {}, loadSpiderfootScans() {},
  renderToolsCards() {}, loadActivityFeed() {}, closeDrawer() {}, closeInspectModal() {}, closeApiKeysModal() {},
};
vm.createContext(context);
vm.runInContext(events.slice(sheetStart,sheetEnd), context);
vm.runInContext(core.slice(switchStart,switchEnd), context);
vm.runInContext(events.slice(keyStart,keyEnd), context);

context.toggleMobileMore();
assert.equal(panel.hidden, false);
assert.equal(more.getAttribute('aria-expanded'), 'true');
context.togglePortraitSheet();
assert.equal(panel.hidden, true, 'opening information sheet must close the Plus menu');
assert.equal(more.getAttribute('aria-expanded'), 'false');
assert.equal(body.classList.contains('sheet-open'), true);
assert.equal(sheetToggle.getAttribute('aria-expanded'), 'true');
assert.equal(document.activeElement, sheetClose);

context.switchTab('flux', {explicit:true});
assert.equal(body.classList.contains('sheet-open'), false, 'navigation must close the sheet');
assert.equal(sheetToggle.getAttribute('aria-expanded'), 'false');
assert.equal(panel.hidden, true);
assert.equal(fluxPanel.classList.contains('active'), true, 'Recherche should be the active view after navigation');
assert.equal(body.classList.contains('view-flux'), true);
assert.equal(document.getElementById('flux-input').getAttribute('role'), 'combobox');
assert.equal(searchInput.hidden, false, 'search input must remain accessible after returning to Recherche');

context.togglePortraitSheet();
assert.equal(sheetToggle.getAttribute('aria-expanded'), 'true');
context.closePortraitSheet(true);
assert.equal(body.classList.contains('sheet-open'), false);
assert.equal(sheetToggle.getAttribute('aria-expanded'), 'false');
assert.equal(document.activeElement, more);

context.toggleMobileMore();
context.togglePortraitSheet();
context.fluxKeyHandler({key:'Escape', target:{tagName:'BODY'}, preventDefault(){}});
assert.equal(body.classList.contains('sheet-open'), false, 'Escape must close the sheet');
assert.equal(sheetToggle.getAttribute('aria-expanded'), 'false');
assert.equal(panel.hidden, true);
assert.equal(more.getAttribute('aria-expanded'), 'false');
console.log('Cycle 3 mobile sheet runtime contracts OK');
"""


@unittest.skipUnless(shutil.which("node"), "Node.js is required for the synthetic UI runtime harness")
class TestCycle3UiRuntime(unittest.TestCase):
    def run_node(self, script, extra_env=None):
        env = os.environ.copy()
        env.update({
            "CORE_JS_PATH": str(HUB_DIR / "static" / "js" / "01-core.js"),
            "DOSSIERS_JS_PATH": str(HUB_DIR / "static" / "js" / "03-dossiers-tools.js"),
            "VAULT_JS_PATH": str(HUB_DIR / "static" / "js" / "05-vault-page.js"),
            "GRAPH_JS_PATH": str(HUB_DIR / "static" / "js" / "06-graph-timeline.js"),
            "EVENTS_JS_PATH": str(HUB_DIR / "static" / "js" / "11-events-init.js"),
        })
        if extra_env:
            env.update(extra_env)
        return subprocess.run(["node", "-e", script], capture_output=True, text=True, timeout=15, check=False, env=env)

    def test_loaders_fail_closed_and_preserve_valid_empty_states_with_retry(self):
        result = self.run_node(NODE_HARNESS)
        self.assertEqual(result.returncode, 0, f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}")
        self.assertIn("Cycle 3 loader error/empty/stale runtime contracts OK", result.stdout)

    def test_mobile_sheet_navigation_and_escape_update_aria_state(self):
        result = self.run_node(NAV_HARNESS)
        self.assertEqual(result.returncode, 0, f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}")
        self.assertIn("Cycle 3 mobile sheet runtime contracts OK", result.stdout)

    def test_mobile_content_reserves_safe_area_above_fixed_navigation(self):
        css = LAYOUT_CSS.read_text(encoding="utf-8")
        self.assertRegex(css, r"\.bottom-bar\s*\{[^}]*padding-bottom:\s*env\(safe-area-inset-bottom\)[^}]*height:\s*calc\(56px \+ env\(safe-area-inset-bottom\)\)")
        self.assertRegex(css, r"html\s*\{\s*scroll-padding-bottom:\s*calc\(80px \+ env\(safe-area-inset-bottom\)\)\s*;\s*\}")
        self.assertRegex(css, r"\.main-col \.tab-panel[^}]*padding:\s*10px 10px calc\(80px \+ env\(safe-area-inset-bottom\)\)[^}]*scroll-margin-bottom:\s*calc\(80px \+ env\(safe-area-inset-bottom\)\)")


if __name__ == "__main__":
    unittest.main()
