"""Static UI journey/accessibility contracts when browser automation is unavailable."""

import ast
from html.parser import HTMLParser
import json
from pathlib import Path
import re
import shutil
import subprocess
import unittest


HUB_DIR = Path(__file__).resolve().parent.parent / "containers" / "hub"
SENTINEL_WEBUI = Path(__file__).resolve().parent.parent / "containers" / "sentinel" / "webui.py"

SYNTHETIC_CONTACTS = (
    {
        "identity_match": "name_match",
        "source": "searxng",
        "source_url": "https://directory.example.invalid/profile/aster-example",
        "engine": "synthetic-engine",
        "title": "Aster Example — annuaire fictif",
        "snippet_ctx": "Fiche de test fictive.",
    },
    {
        "identity_match": "ambiguous",
        "source": "searxng",
        "source_url": "https://directory.example.invalid/profile/aster-only",
        "engine": "synthetic-engine",
        "title": "Aster — annuaire fictif",
        "snippet_ctx": "Nom partiel dans une fiche fictive.",
    },
)


class _IdCollector(HTMLParser):
    def __init__(self):
        super().__init__()
        self.by_id = {}

    def handle_starttag(self, tag, attrs):
        attributes = dict(attrs)
        element_id = attributes.get("id")
        if element_id:
            self.by_id[element_id] = (tag, attributes)


class TestUIJourneyContracts(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.index_html = (HUB_DIR / "index.html").read_text(encoding="utf-8")
        cls.js_files = sorted((HUB_DIR / "static" / "js").glob("*.js"))
        cls.css_files = sorted((HUB_DIR / "static" / "css").glob("*.css"))
        cls.js = "\n".join(path.read_text(encoding="utf-8") for path in cls.js_files)
        cls.css = "\n".join(path.read_text(encoding="utf-8") for path in cls.css_files)
        parser = _IdCollector()
        parser.feed(cls.index_html)
        cls.elements = parser.by_id

    def test_synthetic_confirmed_and_ambiguous_contact_fixtures_are_safe(self):
        self.assertEqual([item["identity_match"] for item in SYNTHETIC_CONTACTS], ["name_match", "ambiguous"])
        for item in SYNTHETIC_CONTACTS:
            self.assertTrue(item["source_url"].startswith("https://directory.example.invalid/"))
            self.assertEqual(item["source"], "searxng")
            self.assertEqual(item["engine"], "synthetic-engine")

    def test_search_input_toggles_and_submit_support_accessible_keyboard_use(self):
        self.assertIn("flux-input", self.elements)
        _, search_input = self.elements["flux-input"]
        self.assertTrue(search_input.get("aria-label", "").strip())
        self.assertIn("Enter", search_input.get("onkeydown", "") + self.js)
        self.assertIn("ArrowDown", search_input.get("onkeydown", "") + self.js)
        self.assertIn("fluxInputEnter", self.js)

        for toggle_id, controlled_id in (
            ("btn-toggle-meta-fields", "inv-search-meta-fields"),
            ("btn-toggle-engines", "engine-drawer"),
        ):
            self.assertIn(toggle_id, self.elements)
            _, toggle = self.elements[toggle_id]
            self.assertEqual(toggle.get("aria-controls"), controlled_id)
            self.assertIn(toggle.get("aria-expanded"), ("true", "false"))
        self.assertIn("btn-flux-complete", self.elements)

    def test_search_status_and_contacts_expose_live_identity_provenance(self):
        self.assertIn("search-outcome-summary", self.elements)
        _, status = self.elements["search-outcome-summary"]
        self.assertEqual(status.get("role"), "status")
        self.assertEqual(status.get("aria-live"), "polite")

        self.assertIn("search-contact-results", self.elements)
        for contract in (
            "identity_match",
            "name_match",
            "ambiguous",
            "search_status",
            "engine_status",
            "enrichment_status",
            "identity_status",
            "source_url",
            "source",
            "engine",
            "title",
            "snippet_ctx",
        ):
            self.assertIn(contract, self.js)

    def test_triage_validate_reject_and_source_citation_are_connected(self):
        self.assertIn("triageValidate", self.js)
        self.assertIn("triageReject", self.js)
        self.assertIn("triage_set", self.js)
        self.assertIn("validated", self.js)
        self.assertIn("rejected", self.js)
        self.assertIn("sourceUrl", self.js)
        self.assertIn("citation", self.js)
        self.assertRegex(self.js, re.compile(r"aria-label[^\n]{0,120}(?:valider|refuser|triage)", re.IGNORECASE))

    def test_partial_dossier_deletion_announces_retained_data_accessibly(self):
        self.assertIn("toast", self.elements)
        _, toast = self.elements["toast"]
        self.assertEqual(toast.get("role"), "status")
        self.assertEqual(toast.get("aria-live"), "polite")
        self.assertEqual(toast.get("aria-atomic"), "true")

        delete_script = (HUB_DIR / "static" / "js" / "03-dossiers-tools.js").read_text(encoding="utf-8")
        self.assertIn("res.complete === false || res.partial === true", delete_script)
        self.assertIn("toast(partialDossierDeleteNotice(res), 10000)", delete_script)
        self.assertIn("Dossier supprimé localement, mais la purge est partielle", delete_script)
        self.assertIn("retained_external_archives", delete_script)
        self.assertIn("retained_shared_snapshots", delete_script)
        self.assertIn("Dossier supprimé.", delete_script)

    def test_closed_drawer_is_inert_and_delete_focuses_visible_heading(self):
        drawer = self.elements["drawer"][1]
        self.assertIn("inert", drawer)
        self.assertIn("removeAttribute('inert')", self.js)
        self.assertIn("setAttribute('inert', '')", self.js)
        self.assertIn('id="dossiers-title" tabindex="-1"', self.js)
        self.assertIn("focusDossierDeleteResult()", self.js)
        self.assertIn("document.getElementById('toast')", self.js)

    def test_operations_module_loads_after_dossiers_before_runtime_handlers(self):
        scripts = re.findall(r'<script\s+src="/static/js/([^"]+)"', self.index_html)
        self.assertLess(scripts.index("03-dossiers-tools.js"), scripts.index("03c-operations-tools.js"))
        self.assertLess(scripts.index("03c-operations-tools.js"), scripts.index("03b-quick-tools.js"))
        self.assertLess(scripts.index("03b-quick-tools.js"), scripts.index("11-events-init.js"))
        operations = (HUB_DIR / "static" / "js" / "03c-operations-tools.js").read_text(encoding="utf-8")
        self.assertIn("function renderToolsCards()", operations)
        self.assertIn("async function archiveOneUrl(", operations)
        self.assertIn("async function triggerAutoPivot(", operations)
        self.assertIn("async function runWebCheck(", operations)

    def test_save_resume_and_stop_controls_have_existing_actions(self):
        self.assertIn("btn-save-dossier", self.elements)
        self.assertIn("btn-stop-live-scan", self.elements)
        self.assertIn("saveDossierNow", self.js)
        self.assertIn("/api/investigations/save-now", self.js)
        self.assertIn("reattachInvestigation", self.js)
        self.assertIn("/api/investigate/status", self.js)
        self.assertIn("stopLiveScan", self.js)
        self.assertIn("/api/spiderfoot/stop", self.js)

    def test_investigation_enrichment_polls_until_tracked_terminal_state(self):
        runner_path = HUB_DIR / "static" / "js" / "07b-search-runner.js"
        tracking_paths = sorted((HUB_DIR / "static" / "js").glob("*enrichment-tracking.js"))
        tracking = tracking_paths[0].read_text(encoding="utf-8") if tracking_paths else runner_path.read_text(encoding="utf-8")
        runner = runner_path.read_text(encoding="utf-8")
        if tracking_paths:
            scripts = re.findall(r'<script\s+src="/static/js/([^"]+)"', self.index_html)
            self.assertLess(scripts.index("07a-investigation-outcome.js"), scripts.index(tracking_paths[0].name))
            self.assertLess(scripts.index(tracking_paths[0].name), scripts.index(runner_path.name))
        self.assertIn("async function pollInvestigationEnrichmentStatus(jobId, options = {})", tracking)
        self.assertIn("/api/investigate/status?job_id=' + encodeURIComponent(jobId)", tracking)
        self.assertIn("function trackedJobNeedsPolling(job)", tracking)
        polling_start = tracking.index("function trackedJobNeedsPolling(job)")
        polling_end = tracking.index("\nfunction ", polling_start + 1)
        polling_function = tracking[polling_start:polling_end]
        self.assertIn("['pending', 'running']", polling_function)
        self.assertIn("function trackedJobIsTerminal(job)", tracking)
        self.assertRegex(
            tracking,
            r"function trackedJobIsTerminal\(job\)[\s\S]{0,500}\['complete',\s*'failed'\]",
        )
        self.assertIn("function trackInvestigationEnrichment(response)", tracking)
        track_start = tracking.index("function trackInvestigationEnrichment(response)")
        track_end = tracking.index("\nfunction ", track_start + 1)
        track_function = tracking[track_start:track_end]
        self.assertIn("if (trackedJobNeedsPolling(job))", track_function)
        self.assertIn("pollInvestigationEnrichmentStatus(id)", track_function)
        # A completed POST schedules tracking; it cannot itself mark the tracked job complete.
        self.assertIn("trackInvestigationEnrichment(res);", runner)
        self.assertNotRegex(
            runner,
            r"trackInvestigationEnrichment\(res\);[\s\S]{0,100}tracked_enrichment_status\s*=\s*['\"]complete",
        )

    def test_reload_during_main_post_reattaches_when_legacy_status_later_exposes_job_id(self):
        runner_path = HUB_DIR / "static" / "js" / "07b-search-runner.js"
        tracking_paths = sorted((HUB_DIR / "static" / "js").glob("*enrichment-tracking.js"))
        self.assertTrue(tracking_paths, "enrichment tracker script is required")
        tracking_path = tracking_paths[0]
        if not shutil.which("node"):
            runner = runner_path.read_text(encoding="utf-8")
            self.assertIn("reattachEnrichmentJobFromMainStatus", runner)
            self.assertIn("status.enrichment_job_id", runner)
            self.assertIn("pollInvestigateUntilDone", runner)
            return

        job_id = "opaqueReloadFixture123"
        script = f"""
const fs = require('fs');
const vm = require('vm');
const tracker = fs.readFileSync({json.dumps(str(tracking_path))}, 'utf8');
const runner = fs.readFileSync({json.dumps(str(runner_path))}, 'utf8');
const stored = new Map();
const timerCallbacks = new Map();
let trackerPoll = null;
let mainPollCount = 0;
let jobPollCount = 0;
let lastProgress = null;
const apiCalls = [];
const mainStatuses = [
  {{ok: true, status: {{running: true, target: 'SYNTHETIC_TARGET_MARKER', inv_id: 'SYNTHETIC_INV_MARKER'}}}},
  {{ok: true, status: {{running: true, target: 'SYNTHETIC_TARGET_MARKER', inv_id: 'SYNTHETIC_INV_MARKER', enrichment_job_id: {json.dumps(job_id)}}}}},
  {{ok: true, status: {{running: false, target: 'SYNTHETIC_TARGET_MARKER', inv_id: 'SYNTHETIC_INV_MARKER', enrichment_job_id: {json.dumps(job_id)}}}}},
];
const sandbox = {{
  document: {{getElementById: () => null, querySelector: () => null}},
  window: {{scrollTo: () => undefined}},
  sessionStorage: {{
    getItem: key => stored.has(key) ? stored.get(key) : null,
    setItem: (key, value) => stored.set(key, value),
  }},
  HubState: {{searchRunning: null, invId: '', engines: {{}}, executedQueries: new Set()}},
  NAV_STATE: {{activeTab: 'flux'}},
  api: async path => {{
    apiCalls.push(path);
    if (path === '/api/investigate/status') {{
      mainPollCount++;
      return mainStatuses.shift() || {{ok: true, status: {{running: false}}}};
    }}
    if (path === '/api/investigate/status?job_id=' + encodeURIComponent({json.dumps(job_id)})) {{
      jobPollCount++;
      const state = jobPollCount === 1 ? 'running' : 'complete';
      return {{
        ok: true,
        enrichment_job_id: {json.dumps(job_id)},
        tracked_enrichment_status: state,
        enrichment_tasks: [{{name: 'person_enrich', status: state, scheduled: 1, completed: state === 'complete' ? 1 : 0, failed: 0}}],
        autonomous_monitors: {{spiderfoot_requested: false, autopivot_requested: false}},
      }};
    }}
    throw new Error('unexpected synthetic API path');
  }},
  renderInvestigationProgress: progress => {{lastProgress = progress;}},
  renderSearchStatus: () => undefined,
  refreshHealth: () => undefined,
  loadFluxFeed: async () => undefined,
  toast: () => undefined,
  _markTabActivity: () => undefined,
  clearRegisteredTimer: key => timerCallbacks.delete(key),
  registerTimer: (key, callback) => {{timerCallbacks.set(key, callback); return key;}},
  setTimeout: callback => {{trackerPoll = callback; return 1;}},
  clearTimeout: () => undefined,
  Date,
  console: {{error: () => undefined}},
}};
vm.createContext(sandbox);
vm.runInContext(tracker + '\\n' + runner, sandbox);
(async () => {{
  await sandbox.reattachInvestigation();
  const firstStored = stored.get('xdptdr_enrichment_job_ids_v1') || '[]';
  const mainPoll = timerCallbacks.get('reattachInvestigate');
  await mainPoll();
  await new Promise(resolve => setImmediate(resolve));
  const runningBeforeTerminal = lastProgress && lastProgress.jobs && lastProgress.jobs.some(job => job.id === {json.dumps(job_id)} && job.tracked_enrichment_status === 'running');
  const storedWhileRunning = JSON.parse(stored.get('xdptdr_enrichment_job_ids_v1') || '[]');
  await mainPoll();
  if (trackerPoll) await trackerPoll();
  const storedAfterTerminal = JSON.parse(stored.get('xdptdr_enrichment_job_ids_v1') || '[]');
  const job = lastProgress && lastProgress.jobs && lastProgress.jobs.find(item => item.id === {json.dumps(job_id)});
  globalThis.__result = {{
    main_poll_count: mainPollCount,
    job_poll_count: jobPollCount,
    id_recovered_after_empty_first_status: mainPollCount >= 2 && storedWhileRunning.includes({json.dumps(job_id)}),
    only_opaque_id_persisted: storedWhileRunning.length === 1 && storedWhileRunning[0] === {json.dumps(job_id)} && !firstStored.includes('SYNTHETIC'),
    running_observed_before_terminal: !!runningBeforeTerminal,
    terminal_complete_observed: !!job && job.tracked_enrichment_status === 'complete',
    storage_cleared_after_terminal: !storedAfterTerminal.includes({json.dumps(job_id)}),
    main_monitor_stopped: !timerCallbacks.has('reattachInvestigate'),
    no_unexpected_api_call: apiCalls.every(path => path === '/api/investigate/status' || path === '/api/investigate/status?job_id=' + encodeURIComponent({json.dumps(job_id)})),
  }};
}})().then(() => process.stdout.write(JSON.stringify(globalThis.__result))).catch(error => {{
  process.stderr.write(error && error.stack ? error.stack : String(error));
  process.exitCode = 1;
}});
"""
        completed = subprocess.run(
            ["node", "-e", script],
            check=False,
            capture_output=True,
            text=True,
            timeout=5,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        result = json.loads(completed.stdout)
        self.assertTrue(result["id_recovered_after_empty_first_status"], result)
        self.assertTrue(result["only_opaque_id_persisted"], result)
        self.assertTrue(result["running_observed_before_terminal"], result)
        self.assertTrue(result["terminal_complete_observed"], result)
        self.assertTrue(result["storage_cleared_after_terminal"], result)
        self.assertTrue(result["main_monitor_stopped"], result)
        self.assertTrue(result["no_unexpected_api_call"], result)

    def test_terminal_reattach_resets_main_badge_and_global_progress_to_complete(self):
        runner_path = HUB_DIR / "static" / "js" / "07b-search-runner.js"
        tracker_paths = sorted((HUB_DIR / "static" / "js").glob("*enrichment-tracking.js"))
        self.assertTrue(tracker_paths, "enrichment tracker script is required")
        tracker_path = tracker_paths[0]
        outcome_path = HUB_DIR / "static" / "js" / "07a-investigation-outcome.js"
        if not shutil.which("node"):
            self.assertIn("Recherche au repos", runner_path.read_text(encoding="utf-8"))
            self.assertIn("Suivi des tâches demandées", outcome_path.read_text(encoding="utf-8"))
            return

        job_id = "opaqueTerminalFixture456"
        script = f"""
const fs = require('fs');
const vm = require('vm');
class FakeElement {{
  constructor(tagName = 'div') {{
    this.tagName = tagName;
    this.children = [];
    this.parentNode = null;
    this.dataset = {{}};
    this.style = {{}};
    this.attributes = {{}};
    this.className = '';
    this.hidden = false;
    this.disabled = false;
    this.type = '';
    this._text = '';
    this._html = '';
    this.classList = {{
      add: name => {{ const names = new Set(this.className.split(/\\s+/).filter(Boolean)); names.add(name); this.className = Array.from(names).join(' '); }},
      contains: name => this.className.split(/\\s+/).includes(name),
    }};
  }}
  append(...nodes) {{ nodes.forEach(node => this._append(node)); }}
  _append(node) {{ if (node == null) return; if (typeof node === 'string') node = new FakeText(node); node.parentNode = this; this.children.push(node); }}
  prepend(...nodes) {{ nodes.reverse().forEach(node => {{ if (node == null) return; if (typeof node === 'string') node = new FakeText(node); node.parentNode = this; this.children.unshift(node); }}); }}
  after(node) {{ if (!this.parentNode) return; const siblings = this.parentNode.children; const index = siblings.indexOf(this); if (index >= 0) {{ node.parentNode = this.parentNode; siblings.splice(index + 1, 0, node); }} }}
  remove() {{ if (!this.parentNode) return; const siblings = this.parentNode.children; const index = siblings.indexOf(this); if (index >= 0) siblings.splice(index, 1); this.parentNode = null; }}
  setAttribute(name, value) {{ this.attributes[name] = String(value); }}
  addEventListener() {{}}
  set innerHTML(value) {{
    this._html = String(value); this.children = []; this._text = '';
    const classes = Array.from(this._html.matchAll(/class="([^"]+)"/g), match => match[1]);
    classes.forEach(className => {{ const child = new FakeElement('div'); child.className = className; this._append(child); }});
  }}
  get innerHTML() {{ return this._html; }}
  set textContent(value) {{ this._text = String(value); this._html = ''; this.children = []; }}
  get textContent() {{ return this._text + this.children.map(node => node.textContent || '').join(''); }}
  querySelector(selector) {{
    const matches = node => selector.startsWith('.')
      ? String(node.className || '').split(/\\s+/).includes(selector.slice(1))
      : selector === '[data-action="refresh-enrichment-status"]'
        ? node.dataset && node.dataset.action === 'refresh-enrichment-status'
        : /^[A-Za-z][A-Za-z0-9-]*$/.test(selector)
          ? String(node.tagName || '').toLowerCase() === selector.toLowerCase()
          : false;
    const visit = node => {{
      for (const child of node.children || []) {{
        if (matches(child)) return child;
        const found = visit(child);
        if (found) return found;
      }}
      return null;
    }};
    return visit(this);
  }}
}}
class FakeText {{ constructor(value) {{ this.textContent = String(value); this.parentNode = null; }} }}
const elements = new Map();
['search-outcome-summary', 'search-contact-results', 'search-contact-list', 'search-contact-heading', 'search-contact-help', 'search-status-banner', 'btn-flux-complete', 'live-scan-badge', 'live-scan-console', 'live-scan-meta', 'btn-stop-live-scan'].forEach(id => elements.set(id, new FakeElement(id)));
const summary = elements.get('search-outcome-summary');
const mainBadge = elements.get('live-scan-badge');
const stored = new Map();
const timers = new Map();
let trackerPoll = null;
let mainPollCount = 0;
let jobPollCount = 0;
let apiDuringJobPoll = null;
const sandbox = {{
  document: {{getElementById: id => elements.get(id) || null, querySelector: () => null, createElement: tag => new FakeElement(tag), createTextNode: value => new FakeText(value)}},
  window: {{scrollTo: () => undefined}},
  sessionStorage: {{getItem: key => stored.has(key) ? stored.get(key) : null, setItem: (key, value) => stored.set(key, value)}},
  HubState: {{searchRunning: null, invId: '', engines: {{}}}},
  NAV_STATE: {{activeTab: 'flux'}},
  currentLinkedSfId: null,
  api: async path => {{
    if (path === '/api/investigate/status') {{
      mainPollCount++;
      return mainPollCount === 1
        ? {{ok: true, status: {{running: true, target: 'SYNTHETIC_TARGET_MARKER', enrichment_job_id: {json.dumps(job_id)}}}}}
        : {{ok: true, status: {{running: false, target: 'SYNTHETIC_TARGET_MARKER', enrichment_job_id: {json.dumps(job_id)}}}}};
    }}
    if (path === '/api/investigate/status?job_id=' + encodeURIComponent({json.dumps(job_id)})) {{
      jobPollCount++;
      const state = jobPollCount === 1 ? 'running' : 'complete';
      apiDuringJobPoll = {{
        ok: true,
        enrichment_job_id: {json.dumps(job_id)},
        tracked_enrichment_status: state,
        enrichment_tasks: [{{name: 'person_enrich', status: state, scheduled: 1, completed: state === 'complete' ? 1 : 0, failed: 0}}],
        autonomous_monitors: {{spiderfoot_requested: false, autopivot_requested: false}},
      }};
      return apiDuringJobPoll;
    }}
    throw new Error('unexpected synthetic API path');
  }},
  clearRegisteredTimer: key => timers.delete(key),
  registerTimer: (key, callback) => {{timers.set(key, callback); return key;}},
  setTimeout: callback => {{trackerPoll = callback; return 1;}},
  clearTimeout: () => undefined,
  renderTopbarRunningBanner: () => undefined,
  renderStopIdle: () => undefined,
  refreshHealth: () => undefined,
  loadFluxFeed: async () => undefined,
  toast: () => undefined,
  _markTabActivity: () => undefined,
  esc: value => String(value == null ? '' : value),
  Date,
  console: {{error: () => undefined}},
}};
vm.createContext(sandbox);
vm.runInContext(fs.readFileSync({json.dumps(str(outcome_path))}, 'utf8') + '\\n' + fs.readFileSync({json.dumps(str(tracker_path))}, 'utf8') + '\\n' + fs.readFileSync({json.dumps(str(runner_path))}, 'utf8'), sandbox);
let lastProgress = null;
const actualRenderProgress = sandbox.renderInvestigationProgress;
sandbox.renderInvestigationProgress = progress => {{lastProgress = progress; return actualRenderProgress(progress);}};
(async () => {{
  sandbox.renderInvestigationOutcome({{
    ok: true,
    search_status: 'complete',
    enrichment_status: 'pending',
    pending_enrichments: ['synthetic_source_check'],
  }}, 'complete');
  const mainResponseNodeIndex = summary.children.findIndex(node => String(node.className || '').split(/\\s+/).includes('outcome-enrichment-results'));
  // Reload while the main POST is active; the status endpoint provides its opaque job ID.
  await sandbox.reattachInvestigation();
  const badgeWhileActive = mainBadge.textContent;
  const pollMain = timers.get('reattachInvestigate');
  await pollMain(); // legacy no-ID status now says running=false, while the child job is still tracked
  const badgeAfterMainTerminal = mainBadge.textContent;
  const pendingHeading = summary.querySelector('.outcome-tracking-heading');
  const pendingLine = summary.querySelector('.outcome-tracking-summary');
  const pendingBadge = pendingHeading && pendingHeading.querySelector('.badge');
  const trackingGroup = summary.querySelector('.outcome-tracking');
  const progressWhileEnrichmentsRun = {{
    heading: pendingHeading && pendingHeading.querySelector('strong') && pendingHeading.querySelector('strong').textContent,
    badge: pendingBadge && pendingBadge.textContent,
    line: pendingLine && pendingLine.textContent,
  }};
  const storedWhileRunning = JSON.parse(stored.get('xdptdr_enrichment_job_ids_v1') || '[]');
  if (trackerPoll) await trackerPoll(); // child GET transitions running -> complete; monitors are false
  const heading = summary.querySelector('.outcome-tracking-heading');
  const line = summary.querySelector('.outcome-tracking-summary');
  const globalBadge = heading && heading.querySelector('.badge');
  const terminalHeading = heading && heading.querySelector('strong') ? heading.querySelector('strong').textContent : '';
  const terminalStatus = globalBadge ? globalBadge.textContent : '';
  const terminalLine = line ? line.textContent : '';
  const terminalStorage = JSON.parse(stored.get('xdptdr_enrichment_job_ids_v1') || '[]');
  const terminalJob = {{
    id: {json.dumps(job_id)},
    tracked_enrichment_status: 'complete',
    enrichment_tasks: [{{name: 'person_enrich', status: 'complete', scheduled: 1, completed: 1, failed: 0}}],
    autonomous_monitors: {{spiderfoot_requested: false, autopivot_requested: false}},
    monitor_statuses: {{}},
  }};
  const terminalProgress = {{jobs: [terminalJob], untracked_monitor_states: {{}}}};
  sandbox.renderInvestigationProgress(terminalProgress); // absent optional field
  const absentFieldHasNoCount = !summary.querySelector('.outcome-tracking-summary').textContent.includes('suivi(s) actif(s) ou indisponible(s)');
  sandbox.renderInvestigationProgress(Object.assign({{}}, terminalProgress, {{untracked_enrichment_status: null}}));
  const nullFieldHasNoCount = !summary.querySelector('.outcome-tracking-summary').textContent.includes('suivi(s) actif(s) ou indisponible(s)');
  sandbox.renderInvestigationProgress(Object.assign({{}}, terminalProgress, {{untracked_enrichment_status: ''}}));
  const emptyFieldHasNoCount = !summary.querySelector('.outcome-tracking-summary').textContent.includes('suivi(s) actif(s) ou indisponible(s)');
  sandbox.renderInvestigationProgress(Object.assign({{}}, terminalProgress, {{untracked_enrichment_status: 'unknown'}}));
  const explicitUnknownLine = summary.querySelector('.outcome-tracking-summary').textContent;
  const explicitUnknownBadge = summary.querySelector('.outcome-tracking-heading').querySelector('.badge').textContent;
  globalThis.__result = {{
    active_badge_seen: badgeWhileActive === 'EN COURS',
    explicit_idle_badge: badgeAfterMainTerminal === 'Recherche au repos',
    main_badge_not_stale: badgeAfterMainTerminal !== 'EN COURS',
    main_idle_while_enrichment_runs: badgeAfterMainTerminal === 'Recherche au repos' &&
      progressWhileEnrichmentsRun.badge === 'Enrichissements en cours',
    pending_enrichment_state: progressWhileEnrichmentsRun,
    main_response_precedes_tracking_group: mainResponseNodeIndex >= 0 && summary.children.indexOf(trackingGroup) > mainResponseNodeIndex,
    tracking_heading_is_inside_group: !!trackingGroup && !!pendingHeading && pendingHeading.parentNode === trackingGroup,
    main_response_has_pending_enrichment_copy: summary.innerHTML.includes('La réponse signale des tâches à suivre'),
    global_heading: terminalHeading,
    global_status: terminalStatus,
    outcome_line: terminalLine,
    no_incomplete_count: !!line && !terminalLine.includes('suivi(s) actif(s) ou indisponible(s)'),
    empty_session_storage_after_terminal: JSON.stringify(terminalStorage) === '[]',
    both_monitors_false: !!apiDuringJobPoll && apiDuringJobPoll.autonomous_monitors.spiderfoot_requested === false && apiDuringJobPoll.autonomous_monitors.autopivot_requested === false,
    job_terminal: !!apiDuringJobPoll && apiDuringJobPoll.tracked_enrichment_status === 'complete',
    final_job_state: lastProgress && lastProgress.jobs && lastProgress.jobs.map(job => ({{status: job.tracked_enrichment_status, tasks: job.enrichment_tasks, monitors: job.autonomous_monitors, monitor_states: job.monitor_statuses}})),
    id_was_persisted_while_active: storedWhileRunning.length === 1 && storedWhileRunning[0] === {json.dumps(job_id)},
    absent_null_empty_fields_have_no_count: absentFieldHasNoCount && nullFieldHasNoCount && emptyFieldHasNoCount,
    explicit_unknown_has_nonterminal_count: explicitUnknownLine.includes('1 suivi(s) actif(s) ou indisponible(s)'),
    explicit_unknown_status_is_nonterminal: explicitUnknownBadge === 'Suivi des enrichissements indisponible',
    no_extra_api_route: mainPollCount === 2 && jobPollCount === 2,
  }};
}})().then(() => process.stdout.write(JSON.stringify(globalThis.__result))).catch(error => {{
  process.stderr.write(error && error.stack ? error.stack : String(error));
  process.exitCode = 1;
}});
"""
        completed = subprocess.run(
            ["node", "-e", script],
            check=False,
            capture_output=True,
            text=True,
            timeout=5,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        result = json.loads(completed.stdout)
        self.assertTrue(result["active_badge_seen"], result)
        self.assertTrue(result["explicit_idle_badge"], result)
        self.assertTrue(result["main_badge_not_stale"], result)
        self.assertTrue(result["main_idle_while_enrichment_runs"], result)
        self.assertEqual(result["pending_enrichment_state"]["heading"], "Suivi des tâches demandées", result)
        self.assertIn("Enrichissements en cours", result["pending_enrichment_state"]["line"], result)
        self.assertTrue(result["main_response_precedes_tracking_group"], result)
        self.assertTrue(result["tracking_heading_is_inside_group"], result)
        self.assertTrue(result["main_response_has_pending_enrichment_copy"], result)
        self.assertEqual(result["global_heading"], "Suivi des tâches demandées", result)
        self.assertEqual(result["global_status"], "Enrichissements terminés", result)
        self.assertIn("Enrichissements terminés", result["outcome_line"], result)
        self.assertTrue(result["no_incomplete_count"], result)
        self.assertTrue(result["empty_session_storage_after_terminal"], result)
        self.assertTrue(result["both_monitors_false"], result)
        self.assertTrue(result["job_terminal"], result)
        self.assertTrue(result["id_was_persisted_while_active"], result)
        self.assertTrue(result["absent_null_empty_fields_have_no_count"], result)
        self.assertTrue(result["explicit_unknown_has_nonterminal_count"], result)
        self.assertTrue(result["explicit_unknown_status_is_nonterminal"], result)
        self.assertTrue(result["no_extra_api_route"], result)

    def test_mobile_bottom_navigation_reserves_safe_area_and_scroll_clearance(self):
        self.assertIn("bottom-bar", self.elements)
        self.assertIn("inv-block-personal", self.elements)
        self.assertTrue(
            re.search(r"--mobile-safe-area-bottom\s*:\s*env\(safe-area-inset-bottom(?:,\s*0px)?\)", self.css),
            "The device safe area must be made available to the mobile navigation.",
        )
        self.assertTrue(
            re.search(r"--mobile-bottom-nav-height\s*:\s*calc\([^;]*var\(--mobile-safe-area-bottom\)", self.css),
            "The fixed navigation height must include the device safe area.",
        )
        self.assertTrue(
            re.search(r"--mobile-content-clearance\s*:\s*calc\([^;]*var\(--mobile-bottom-nav-height\)", self.css),
            "Scroll clearance must account for the complete fixed navigation height.",
        )
        bottom_bar_rules = re.findall(r"\.bottom-bar\s*\{([^}]*)\}", self.css)
        self.assertTrue(
            any(re.search(r"height\s*:\s*var\(--mobile-bottom-nav-height\)", rule) for rule in bottom_bar_rules),
            "The visible bottom bar and its reserved height must share one value.",
        )
        panel_rules = re.findall(r"(?:\.main-col\s+)?\.tab-panel[^{}]*\{([^}]*)\}", self.css)
        self.assertTrue(
            any(re.search(r"padding(?:-bottom)?\s*:[^;{}]*var\(--mobile-content-clearance\)", rule) for rule in panel_rules),
            "Scrollable tab content needs room below the final focusable content.",
        )
        self.assertTrue(
            any(re.search(r"scroll-margin-(?:bottom|block-end)\s*:\s*var\(--mobile-content-clearance\)", rule) for rule in panel_rules),
            "A focused/targeted panel must scroll clear of the fixed navigation.",
        )
        self.assertRegex(
            self.css,
            r"(?:html|body)[^{}]*\{[^}]*scroll-padding-(?:bottom|block-end)\s*:\s*var\(--mobile-content-clearance\)",
            "Document scrolling should leave the same clearance for keyboard focus.",
        )
        self.assertRegex(self.index_html, r'<meta\s+name="viewport"\s+content="[^"]*viewport-fit=cover')

    def test_mobile_navigation_and_journal_controls_have_accessible_names(self):
        bottom_nav = re.search(r'<nav\b(?=[^>]*\bid="bottom-bar")[^>]*>([\s\S]*?)</nav>', self.index_html)
        self.assertIsNotNone(bottom_nav)
        buttons = re.findall(r'<button\b([^>]*)>([\s\S]*?)</button>', bottom_nav.group(1))
        self.assertEqual(len(buttons), 4, "Each primary mobile navigation action must remain discoverable.")
        for attributes, content in buttons:
            aria_label = re.search(r'\baria-label="([^"]+)"', attributes)
            visible_text = re.sub(r'<[^>]+>', ' ', content)
            visible_text = re.sub(r'\s+', ' ', visible_text).strip()
            self.assertTrue(
                (aria_label and aria_label.group(1).strip()) or visible_text,
                f"Mobile navigation control has no accessible name: {attributes}",
            )
            for glyph in re.findall(r'<span\b([^>]*class="[^"]*\bric\b[^"]*"[^>]*)>', content):
                self.assertRegex(glyph, r'\baria-hidden="true"', "Decorative mobile glyphs must be hidden from assistive technology.")

        self.assertRegex(
            self.index_html,
            r'<button\b(?=[^>]*class="[^"]*live-console-toggle")(?=[^>]*aria-label="[^"]+")[^>]*>',
            "The journal toggle needs an explicit action name.",
        )
        self.assertRegex(self.index_html, r'<button\b(?=[^>]*id="btn-mobile-more")(?=[^>]*aria-label="[^"]+")[^>]*>')

    def test_completed_search_and_pending_enrichment_use_distinct_contextual_labels(self):
        outcome_path = HUB_DIR / "static" / "js" / "07a-investigation-outcome.js"
        if not shutil.which("node"):
            outcome = outcome_path.read_text(encoding="utf-8")
            self.assertRegex(outcome, r"complete:\s*'(?:Recherche terminée|Résultats reçus)'")
            self.assertIn("Enrichissements en cours", outcome)
            return

        script = f"""
const fs = require('node:fs');
const vm = require('node:vm');
class Element {{
  constructor(id) {{ this.id = id; this.hidden = false; this.dataset = {{}}; this.innerHTML = ''; this.textContent = ''; }}
}}
const elements = new Map(['search-outcome-summary', 'search-contact-results', 'search-contact-list', 'search-contact-heading', 'search-contact-help']
  .map(id => [id, new Element(id)]));
const context = {{
  document: {{getElementById: id => elements.get(id) || null}},
  window: {{location: {{href: 'http://127.0.0.1:37123/'}}}},
  HubState: {{invId: ''}},
  esc: value => String(value == null ? '' : value),
}};
vm.createContext(context);
vm.runInContext(fs.readFileSync({json.dumps(str(outcome_path))}, 'utf8'), context);
context.renderInvestigationOutcome({{
  ok: true,
  search_status: 'complete',
  enrichment_status: 'pending',
  pending_enrichments: ['synthetic_source_check'],
}}, 'complete');
const summary = elements.get('search-outcome-summary');
process.stdout.write(JSON.stringify({{
  search_status: summary.dataset.searchStatus,
  enrichment_status: summary.dataset.enrichmentStatus,
  html: summary.innerHTML,
}}));
"""
        completed = subprocess.run(
            ["node", "-e", script], check=False, capture_output=True, text=True, timeout=5,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        result = json.loads(completed.stdout)
        self.assertEqual(result["search_status"], "complete", result)
        self.assertEqual(result["enrichment_status"], "pending", result)
        self.assertRegex(result["html"], r"Recherche principale</strong><span[^>]*>(?:Recherche terminée|Résultats reçus)</span>")
        self.assertIn("La réponse signale des tâches à suivre", result["html"])

    def test_stop_control_accessible_name_matches_idle_and_running_states(self):
        self.assertIn("btn-stop-live-scan", self.elements)
        _, initial_stop = self.elements["btn-stop-live-scan"]
        self.assertIn("disabled", initial_stop)
        self.assertEqual(initial_stop.get("aria-label"), "Aucune recherche ni scan SpiderFoot actif à arrêter")
        idle_markup = re.search(r'<button\b(?=[^>]*id="btn-stop-live-scan")([^>]*)>([\s\S]*?)</button>', self.index_html)
        self.assertIsNotNone(idle_markup)
        self.assertIn("Aucune recherche active", idle_markup.group(2))

        health_path = HUB_DIR / "static" / "js" / "02-health-sentinel.js"
        runner_path = HUB_DIR / "static" / "js" / "07b-search-runner.js"
        if not shutil.which("node"):
            health = health_path.read_text(encoding="utf-8")
            runner = runner_path.read_text(encoding="utf-8")
            self.assertIn("stopBtn.setAttribute('aria-label', 'Aucune recherche ni scan SpiderFoot actif à arrêter')", health)
            self.assertIn("stopBtn.setAttribute('aria-label', 'Aucun scan SpiderFoot actif à arrêter')", runner)
            self.assertIn("stopBtn.setAttribute('aria-label', 'Arrêter le scan SpiderFoot associé à cette recherche')", runner)
            return

        script = f"""
const fs = require('node:fs');
const vm = require('node:vm');
class Element {{
  constructor() {{ this.disabled = false; this.textContent = ''; this.title = ''; this.attributes = {{}}; this.style = {{}}; this.className = ''; }}
  setAttribute(name, value) {{ this.attributes[name] = String(value); }}
}}
const elements = new Map(['btn-stop-live-scan', 'search-status-banner', 'btn-flux-complete', 'live-scan-badge', 'live-scan-console', 'live-scan-meta']
  .map(id => [id, new Element()]));
const consoleToggle = new Element();
elements.get('live-scan-console').classList = {{
  names: new Set(),
  add(name) {{ this.names.add(name); }},
  contains(name) {{ return this.names.has(name); }},
}};
const document = {{
  getElementById: id => elements.get(id) || null,
  querySelector: selector => selector === '.live-console-toggle' ? consoleToggle : null,
}};
const context = {{
  document,
  HubState: {{searchRunning: null}},
  currentLinkedSfId: null,
  clearRegisteredTimer: () => undefined,
  registerTimer: () => undefined,
  renderTopbarRunningBanner: () => undefined,
  Date,
  esc: value => String(value == null ? '' : value),
}};
vm.createContext(context);
vm.runInContext(fs.readFileSync({json.dumps(str(health_path))}, 'utf8') + '\\n' + fs.readFileSync({json.dumps(str(runner_path))}, 'utf8'), context);
const stop = elements.get('btn-stop-live-scan');
const state = () => ({{disabled: stop.disabled, text: stop.textContent, label: stop.attributes['aria-label']}});
context.renderStopIdle();
const idle = state();
context.HubState.searchRunning = {{target: 'SYNTHETIC_TARGET', startedAt: Date.now()}};
context.currentLinkedSfId = null;
context.renderSearchStatus();
const runningWithoutSpiderFoot = state();
context.currentLinkedSfId = 'synthetic-scan';
context.renderSearchStatus();
const runningWithSpiderFoot = state();
process.stdout.write(JSON.stringify({{idle, runningWithoutSpiderFoot, runningWithSpiderFoot}}));
"""
        completed = subprocess.run(
            ["node", "-e", script], check=False, capture_output=True, text=True, timeout=5,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        result = json.loads(completed.stdout)
        self.assertTrue(result["idle"]["disabled"], result)
        self.assertIn("Aucune recherche active", result["idle"]["text"], result)
        self.assertEqual(result["idle"]["label"], "Aucune recherche ni scan SpiderFoot actif à arrêter", result)
        self.assertTrue(result["runningWithoutSpiderFoot"]["disabled"], result)
        self.assertEqual(result["runningWithoutSpiderFoot"]["label"], "Aucun scan SpiderFoot actif à arrêter", result)
        self.assertFalse(result["runningWithSpiderFoot"]["disabled"], result)
        self.assertEqual(result["runningWithSpiderFoot"]["label"], "Arrêter le scan SpiderFoot associé à cette recherche", result)

    def test_enrichment_resume_storage_contains_only_bounded_opaque_ids(self):
        runner_path = HUB_DIR / "static" / "js" / "07b-search-runner.js"
        tracking_paths = sorted((HUB_DIR / "static" / "js").glob("*enrichment-tracking.js"))
        tracking = tracking_paths[0].read_text(encoding="utf-8") if tracking_paths else runner_path.read_text(encoding="utf-8")
        self.assertIn("const ENRICHMENT_JOB_STORAGE_KEY = 'xdptdr_enrichment_job_ids_v1'", tracking)
        self.assertIn("const MAX_TRACKED_ENRICHMENT_JOBS = 128", tracking)
        self.assertIn("function validEnrichmentJobId(value)", tracking)
        self.assertIn("/^[A-Za-z0-9_-]+$/", tracking)

        start = tracking.index("function persistTrackedEnrichmentJobIds()")
        end = tracking.index("function createTrackedEnrichmentJob(", start)
        persist = tracking[start:end]
        self.assertIn(".map(job => job.id)", persist)
        self.assertIn(".slice(-MAX_TRACKED_ENRICHMENT_JOBS)", persist)
        self.assertIn("sessionStorage.setItem(ENRICHMENT_JOB_STORAGE_KEY, JSON.stringify(activeIds))", persist)
        for forbidden in ("job.target", "job.query", "job.contact", "job.results", "job.profile"):
            self.assertNotIn(forbidden, persist)

        self.assertIn("function restoreTrackedInvestigationEnrichments()", tracking)
        self.assertIn("const ids = readStoredEnrichmentJobIds()", tracking)
        self.assertIn("ids.forEach(id => pollInvestigationEnrichmentStatus(id))", tracking)

    def test_enrichment_cap_preserves_active_jobs_and_evicts_only_terminal_jobs(self):
        tracking_paths = sorted((HUB_DIR / "static" / "js").glob("*enrichment-tracking.js"))
        tracking_path = tracking_paths[0] if tracking_paths else HUB_DIR / "static" / "js" / "07b-search-runner.js"
        source = tracking_path.read_text(encoding="utf-8")
        if not shutil.which("node"):
            self.assertRegex(
                source,
                r"find\([^\n]*trackedJobIsTerminal|find\(\(\[,\s*job\]\)\s*=>\s*trackedJobIsTerminal\(job\)\)",
                "Without Node, require the cap path to select terminal jobs explicitly.",
            )
            return

        script = f"""
const fs = require('fs');
const vm = require('vm');
const source = fs.readFileSync({json.dumps(str(tracking_path))}, 'utf8');
const stored = new Map();
const sandbox = {{
  sessionStorage: {{
    getItem: key => stored.get(key) || null,
    setItem: (key, value) => stored.set(key, value),
  }},
  lastProgress: null,
  setTimeout: () => 1,
  clearTimeout: () => undefined,
}};
sandbox.renderInvestigationProgress = progress => {{ sandbox.lastProgress = progress; }};
vm.createContext(sandbox);
vm.runInContext(source + `
  createTrackedEnrichmentJob('old-running', {{tracked_enrichment_status: 'running'}});
  createTrackedEnrichmentJob('newer-terminal', {{tracked_enrichment_status: 'complete'}});
  createTrackedEnrichmentJob('old-unknown', {{tracked_enrichment_status: 'unknown'}});
  for (let index = 0; index < 125; index++) {{
    createTrackedEnrichmentJob('active-' + index, {{tracked_enrichment_status: 'running'}});
  }}
  createTrackedEnrichmentJob('incoming-active', {{tracked_enrichment_status: 'running'}});
  const persisted = JSON.parse(sessionStorage.getItem(ENRICHMENT_JOB_STORAGE_KEY));
  trackInvestigationEnrichment({{enrichment_job_id: 'overflow-active', tracked_enrichment_status: 'running'}});
  const afterOverflow = JSON.parse(sessionStorage.getItem(ENRICHMENT_JOB_STORAGE_KEY));
  const result = {{
    running_retained: _trackedEnrichmentJobs.has('old-running'),
    unknown_retained: _trackedEnrichmentJobs.has('old-unknown'),
    terminal_evicted: !_trackedEnrichmentJobs.has('newer-terminal'),
    incoming_added: _trackedEnrichmentJobs.has('incoming-active'),
    running_persisted: persisted.includes('old-running'),
    unknown_persisted: persisted.includes('old-unknown'),
    terminal_not_persisted: !persisted.includes('newer-terminal'),
    incoming_persisted: persisted.includes('incoming-active'),
    persisted_count: persisted.length,
    overflow_rejected: !_trackedEnrichmentJobs.has('overflow-active'),
    overflow_left_active_jobs_unchanged: afterOverflow.length === 128 && afterOverflow.includes('old-running'),
    overflow_visible_unknown: lastProgress.untracked_enrichment_status === 'unknown',
  }};
  globalThis.__result = result;
`, sandbox);
process.stdout.write(JSON.stringify(sandbox.__result));
"""
        completed = subprocess.run(
            ["node", "-e", script],
            check=False,
            capture_output=True,
            text=True,
            timeout=5,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        result = json.loads(completed.stdout)
        self.assertTrue(result["running_retained"], result)
        self.assertTrue(result["unknown_retained"], result)
        self.assertTrue(result["terminal_evicted"], result)
        self.assertTrue(result["incoming_added"], result)
        self.assertTrue(result["running_persisted"], result)
        self.assertTrue(result["unknown_persisted"], result)
        self.assertTrue(result["terminal_not_persisted"], result)
        self.assertTrue(result["incoming_persisted"], result)
        self.assertEqual(result["persisted_count"], 128)
        self.assertTrue(result["overflow_rejected"], result)
        self.assertTrue(result["overflow_left_active_jobs_unchanged"], result)
        self.assertTrue(result["overflow_visible_unknown"], result)

    def test_unknown_or_pending_enrichment_never_renders_as_complete(self):
        outcome = (HUB_DIR / "static" / "js" / "07a-investigation-outcome.js").read_text(encoding="utf-8")
        runner = (HUB_DIR / "static" / "js" / "07b-search-runner.js").read_text(encoding="utf-8")
        self.assertIn("'pending', 'running', 'unknown'", outcome)
        self.assertIn("const isNonFinal = allStates.some(status => ['pending', 'running', 'unknown'].includes(status))", outcome)
        self.assertIn("function renderInvestigationProgress(progress = {})", outcome)
        self.assertIn("title.textContent = 'Suivi des tâches demandées'", outcome)
        self.assertIn("<strong>Recherche principale</strong>", outcome)
        self.assertIn("delete summary.dataset.enrichmentSignature;", outcome)
        self.assertIn('class="outcome-note"', outcome)
        stale_note_clear = "const staleNote = summary.querySelector('.outcome-note');"
        signature_guard = "if (summary.dataset.enrichmentSignature === signature) return;"
        self.assertIn(stale_note_clear, outcome)
        self.assertIn("if (staleNote) staleNote.remove();", outcome)
        self.assertLess(outcome.index(stale_note_clear), outcome.index(signature_guard))
        self.assertIn("refresh.textContent = 'Actualiser le suivi'", outcome)
        self.assertIn("refreshInvestigationEnrichmentStatuses()", outcome)
        tracking_paths = sorted((HUB_DIR / "static" / "js").glob("*enrichment-tracking.js"))
        tracking = tracking_paths[0].read_text(encoding="utf-8") if tracking_paths else (HUB_DIR / "static" / "js" / "07b-search-runner.js").read_text(encoding="utf-8")
        self.assertIn("requested[`${name}_requested`] === true", tracking)
        self.assertIn("monitorStatuses[name] = restored ? 'unknown' : 'pending'", tracking)
        runner = (HUB_DIR / "static" / "js" / "07b-search-runner.js").read_text(encoding="utf-8")
        flux_new = runner[runner.index("function fluxNew()") :]
        self.assertRegex(flux_new, r"renderInvestigationOutcome\([\s\S]{0,180}renderTrackedInvestigationProgress\(\)")

        operations = (HUB_DIR / "static" / "js" / "03c-operations-tools.js").read_text(encoding="utf-8")
        autopivot_poll = operations[operations.index("async function pollAutoPivot(") :]
        self.assertIn("const completeStates = ['complete', 'completed', 'finished', 'done', 'success', 'succeeded']", autopivot_poll)
        self.assertIn("st.finished_at || completeStates.includes(rawState) ? 'complete' : 'unknown'", autopivot_poll)
        self.assertIn("if (monitorStatus === 'unknown')", autopivot_poll)
        self.assertIn("setTimeout(() => pollAutoPivot(invId, enrichmentJobId), 2500)", autopivot_poll)

    def test_mobile_focus_and_reduced_motion_contracts_are_present(self):
        self.assertRegex(self.index_html, r'<meta\s+name="viewport"\s+content="width=device-width')
        self.assertRegex(
            self.css,
            r"@media\s*\(max-width:\s*\d+px\)[\s\S]{0,400}\.triage-grid[\s\S]{0,120}grid-template-columns:\s*1fr",
        )
        self.assertIn(":focus-visible", self.css)
        self.assertRegex(self.css, r"@media\s*\(prefers-reduced-motion:\s*reduce\)")
        self.assertRegex(self.css, r"prefers-reduced-motion:[\s\S]{0,500}(?:animation|transition|scroll-behavior)")

    def test_mobile_dossier_actions_are_constrained_and_remain_visible(self):
        layout_css = (HUB_DIR / "static" / "css" / "02-layout.css").read_text(encoding="utf-8")
        mobile_rules = re.search(r"@media\s*\(max-width:\s*767px\)\s*\{([\s\S]*?)\n\s*\}", layout_css)
        self.assertIsNotNone(mobile_rules)
        rules = mobile_rules.group(1)
        self.assertRegex(rules, r"\.dossier-card[^{}]*\{[^}]*min-width:\s*0[^}]*max-width:\s*100%")
        self.assertRegex(rules, r"\.dossier-head\s*\{[^}]*flex-direction:\s*column")
        self.assertRegex(rules, r"\.dossier-actions\s*\{[^}]*width:\s*100%[^}]*flex-wrap:\s*wrap")
        self.assertRegex(rules, r"\.dossier-actions\s*\{[^}]*min-width:\s*0")
        self.assertRegex(rules, r"\.dossier-actions\s*>\s*button\s*\{[^}]*min-height:\s*44px")
        self.assertNotRegex(rules, r"\.dossier-actions\s*\{[^}]*display:\s*none")


class TestSentinelMobileLayoutContract(unittest.TestCase):
    """Check the actual inline Sentinel layout rules at narrow viewport widths.

    This is a deterministic CSS contract test, not a browser layout measurement. The
    exploratory BrowserOS review is responsible for confirming the rendered result.
    """

    @classmethod
    def setUpClass(cls):
        source = SENTINEL_WEBUI.read_text(encoding="utf-8")
        module = ast.parse(source, filename=str(SENTINEL_WEBUI))
        assignment = next(
            node for node in module.body
            if isinstance(node, ast.Assign)
            and any(isinstance(target, ast.Name) and target.id == "HTML_PAGE" for target in node.targets)
        )
        cls.html = ast.literal_eval(assignment.value)
        style = re.search(r"<style>([\s\S]*?)</style>", cls.html)
        if style is None:
            raise AssertionError("Sentinel HTML_PAGE must contain its inline style block")
        cls.css = style.group(1)

    @classmethod
    def css_properties(cls, selector):
        rule = re.search(rf"(?m)^\s*{re.escape(selector)}\s*\{{([^}}]*)\}}", cls.css)
        if rule is None:
            raise AssertionError(f"Missing Sentinel CSS rule for {selector}")
        return {
            name.strip(): value.strip()
            for declaration in rule.group(1).split(";")
            if ":" in declaration
            for name, value in [declaration.split(":", 1)]
        }

    def test_grid_and_node_form_constraints_fit_320px_and_280px_viewports(self):
        self.assertRegex(self.html, r'<meta\s+name="viewport"\s+content="width=device-width')
        global_rules = self.css_properties("*")
        self.assertEqual(global_rules.get("box-sizing"), "border-box")

        body = self.css_properties("body")
        padding = re.fullmatch(r"(\d+)px", body.get("padding", ""))
        self.assertIsNotNone(padding, body)
        body_padding = int(padding.group(1))

        grid = self.css_properties(".grid")
        template = re.fullmatch(
            r"repeat\(auto-fit,\s*minmax\(min\(100%,\s*(\d+)px\),\s*1fr\)\)",
            grid.get("grid-template-columns", ""),
        )
        self.assertIsNotNone(
            template,
            "The grid's minimum track must shrink to its available width below its preferred 280px.",
        )
        preferred_track_width = int(template.group(1))

        card = self.css_properties(".card")
        card_padding = re.fullmatch(r"(\d+)px", card.get("padding", ""))
        self.assertIsNotNone(card_padding, card)
        card_border = re.match(r"(\d+)px\s+solid\b", card.get("border", ""))
        self.assertIsNotNone(card_border, card)
        horizontal_card_inset = 2 * int(card_padding.group(1)) + 2 * int(card_border.group(1))

        row = self.css_properties(".row")
        self.assertEqual(row.get("flex-wrap"), "wrap", row)

        field = self.css_properties("input[type=text]")
        field_minimum = re.fullmatch(r"min\((\d+)px,\s*100%\)", field.get("min-width", ""))
        self.assertIsNotNone(field_minimum, field)
        preferred_field_width = int(field_minimum.group(1))
        self.assertEqual(field.get("max-width"), "100%", field)

        for viewport_width in (320, 280):
            with self.subTest(viewport_width=viewport_width):
                available_page_width = viewport_width - (2 * body_padding)
                self.assertGreater(available_page_width, 0)
                # Both test widths leave room for only one grid track. `min(100%, 280px)`
                # therefore resolves to the available page width, preventing page overflow.
                self.assertLess(available_page_width, preferred_track_width)
                rendered_track_width = min(available_page_width, preferred_track_width)
                self.assertLessEqual(rendered_track_width, available_page_width)

                card_content_width = rendered_track_width - horizontal_card_inset
                self.assertGreater(card_content_width, 0)
                # The input's min(220px, 100%) and max-width:100% let the field shrink to
                # this content width (194px at 280px viewport); flex-wrap moves its button
                # to another line instead of forcing the row wider than the card.
                rendered_input_minimum = min(preferred_field_width, card_content_width)
                self.assertLessEqual(rendered_input_minimum, card_content_width)
                self.assertLessEqual(card_content_width, rendered_track_width)

    def test_autoconnect_error_remains_announced_in_the_narrow_layout(self):
        self.assertRegex(
            self.html,
            r'<p\s+id="autoconnect-error"[^>]*role="status"[^>]*aria-live="polite"',
        )


if __name__ == "__main__":
    unittest.main()
