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
        self.assertRegex(
            tracking,
            r"function trackedJobNeedsPolling\(job\)[\s\S]{0,300}\['pending',\s*'running'\]",
        )
        self.assertIn("function trackedJobIsTerminal(job)", tracking)
        self.assertRegex(
            tracking,
            r"function trackedJobIsTerminal\(job\)[\s\S]{0,500}\['complete',\s*'failed'\]",
        )
        self.assertIn("function trackInvestigationEnrichment(response)", tracking)
        self.assertRegex(
            tracking,
            r"trackInvestigationEnrichment\(response\)[\s\S]{0,800}\['pending',\s*'running'\][\s\S]{0,180}pollInvestigationEnrichmentStatus\(id\)",
        )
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
        self.assertIn("title.textContent = 'Suivi global'", outcome)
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
