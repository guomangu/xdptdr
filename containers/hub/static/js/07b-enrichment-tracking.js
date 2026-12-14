// Poll and reattach bounded async enrichment jobs without storing search inputs or results.
const ENRICHMENT_JOB_STORAGE_KEY = 'xdptdr_enrichment_job_ids_v1';
const MAX_TRACKED_ENRICHMENT_JOBS = 128;
const _trackedEnrichmentJobs = new Map();
const _untrackedMonitorStatuses = {};
let _untrackedEnrichmentStatus = null;
let _enrichmentPollTimer = null;
let _enrichmentPollRunning = false;

function validEnrichmentJobId(value) {
  return typeof value === 'string' && value.length > 0 && value.length <= 128 && /^[A-Za-z0-9_-]+$/.test(value);
}

function readStoredEnrichmentJobIds() {
  try {
    const stored = JSON.parse(sessionStorage.getItem(ENRICHMENT_JOB_STORAGE_KEY) || '[]');
    return Array.isArray(stored) ? Array.from(new Set(stored.filter(validEnrichmentJobId))).slice(-MAX_TRACKED_ENRICHMENT_JOBS) : [];
  } catch (e) {
    return [];
  }
}

function persistTrackedEnrichmentJobIds() {
  const activeIds = Array.from(_trackedEnrichmentJobs.values())
    .filter(job => job.persist)
    .map(job => job.id)
    .slice(-MAX_TRACKED_ENRICHMENT_JOBS);
  try {
    // Store opaque IDs only. Targets, queries, results, and task details stay out of storage.
    sessionStorage.setItem(ENRICHMENT_JOB_STORAGE_KEY, JSON.stringify(activeIds));
  } catch (e) {}
}

function createTrackedEnrichmentJob(id, response = {}, restored = false) {
  const previous = _trackedEnrichmentJobs.get(id);
  const requested = response.autonomous_monitors && typeof response.autonomous_monitors === 'object'
    ? response.autonomous_monitors : (previous && previous.autonomous_monitors) || {};
  const monitorStatuses = Object.assign({}, previous && previous.monitor_statuses || {});
  ['spiderfoot', 'autopivot'].forEach(name => {
    if (requested[`${name}_requested`] === true && !monitorStatuses[name]) {
      monitorStatuses[name] = restored ? 'unknown' : 'pending';
    }
  });
  const trackedStatus = typeof response.tracked_enrichment_status === 'string'
    ? response.tracked_enrichment_status
    : (response.ok === true ? 'unknown' : ((previous && previous.tracked_enrichment_status) || (restored ? 'unknown' : 'pending')));
  const record = {
    id,
    tracked_enrichment_status: trackedStatus,
    enrichment_tasks: Array.isArray(response.enrichment_tasks) ? response.enrichment_tasks : (previous && previous.enrichment_tasks) || [],
    autonomous_monitors: requested,
    monitor_statuses: monitorStatuses,
    persist: true,
    restored: restored || !!(previous && previous.restored),
  };
  if (!_trackedEnrichmentJobs.has(id) && _trackedEnrichmentJobs.size >= MAX_TRACKED_ENRICHMENT_JOBS) {
    const terminalJob = Array.from(_trackedEnrichmentJobs.values()).find(trackedJobIsTerminal);
    if (!terminalJob) {
      _untrackedEnrichmentStatus = 'unknown';
      return null;
    }
    _trackedEnrichmentJobs.delete(terminalJob.id);
  }
  _trackedEnrichmentJobs.set(id, record);
  renderTrackedInvestigationProgress();
  refreshTrackedEnrichmentPersistence();
  return record;
}

function trackedJobIsTerminal(job) {
  const state = typeof normalizedEnrichmentState === 'function'
    ? normalizedEnrichmentState(job.tracked_enrichment_status) : String(job.tracked_enrichment_status || '').toLowerCase();
  if (!['complete', 'failed'].includes(state)) return false;
  if (Array.isArray(job.enrichment_tasks) && job.enrichment_tasks.some(task => {
    const taskState = typeof normalizedEnrichmentState === 'function'
      ? normalizedEnrichmentState(task && task.status) : String(task && task.status || '').toLowerCase();
    return !['complete', 'failed'].includes(taskState);
  })) return false;
  const requested = job.autonomous_monitors || {};
  return ['spiderfoot', 'autopivot'].every(name => {
    if (requested[`${name}_requested`] !== true) return true;
    const monitorState = typeof normalizedEnrichmentState === 'function'
      ? normalizedEnrichmentState(job.monitor_statuses && job.monitor_statuses[name])
      : String(job.monitor_statuses && job.monitor_statuses[name] || '').toLowerCase();
    return ['complete', 'failed'].includes(monitorState);
  });
}

function trackedJobNeedsPolling(job) {
  const trackedState = typeof normalizedEnrichmentState === 'function'
    ? normalizedEnrichmentState(job.tracked_enrichment_status) : String(job.tracked_enrichment_status || '').toLowerCase();
  const taskNeedsPolling = Array.isArray(job.enrichment_tasks) && job.enrichment_tasks.some(task => {
      const taskState = typeof normalizedEnrichmentState === 'function'
        ? normalizedEnrichmentState(task && task.status) : String(task && task.status || '').toLowerCase();
      return ['pending', 'running'].includes(taskState);
    });
  const requested = job.autonomous_monitors || {};
  const monitorNeedsPolling = ['spiderfoot', 'autopivot'].some(name => {
    if (requested[`${name}_requested`] !== true) return false;
    const monitorState = typeof normalizedEnrichmentState === 'function'
      ? normalizedEnrichmentState(job.monitor_statuses && job.monitor_statuses[name])
      : String(job.monitor_statuses && job.monitor_statuses[name] || '').toLowerCase();
    return ['pending', 'running'].includes(monitorState);
  });
  return ['pending', 'running'].includes(trackedState) || taskNeedsPolling || monitorNeedsPolling;
}

function refreshTrackedEnrichmentPersistence() {
  _trackedEnrichmentJobs.forEach(job => { job.persist = !trackedJobIsTerminal(job); });
  persistTrackedEnrichmentJobIds();
}

function renderTrackedInvestigationProgress() {
  const jobs = Array.from(_trackedEnrichmentJobs.values());
  const hasUntrackedMonitor = Object.keys(_untrackedMonitorStatuses).length > 0;
  if (!jobs.length && !hasUntrackedMonitor && !_untrackedEnrichmentStatus) return;
  renderInvestigationProgress({
    jobs,
    untracked_monitor_states: _untrackedMonitorStatuses,
    untracked_enrichment_status: _untrackedEnrichmentStatus,
  });
}

function scheduleEnrichmentPolling(delay = 3000) {
  if (_enrichmentPollTimer) clearTimeout(_enrichmentPollTimer);
  const hasPollableJob = Array.from(_trackedEnrichmentJobs.values()).some(trackedJobNeedsPolling);
  if (!hasPollableJob) return;
  _enrichmentPollTimer = setTimeout(pollTrackedInvestigationEnrichments, delay);
}

async function pollInvestigationEnrichmentStatus(jobId, options = {}) {
  if (!validEnrichmentJobId(jobId)) return null;
  const current = _trackedEnrichmentJobs.get(jobId) || createTrackedEnrichmentJob(jobId, {}, true);
  if (!current) return null;
  try {
    const response = await api('/api/investigate/status?job_id=' + encodeURIComponent(jobId), {timeoutMs: 10000});
    if (!response || response.ok !== true || (response.enrichment_job_id && response.enrichment_job_id !== jobId)) {
      current.tracked_enrichment_status = 'unknown';
      current.enrichment_tasks = [];
      ['spiderfoot', 'autopivot'].forEach(name => {
        if (current.autonomous_monitors && current.autonomous_monitors[`${name}_requested`] === true) current.monitor_statuses[name] = 'unknown';
      });
    } else {
      createTrackedEnrichmentJob(jobId, response, current.restored);
    }
  } catch (e) {
    current.tracked_enrichment_status = 'unknown';
  }
  renderTrackedInvestigationProgress();
  refreshTrackedEnrichmentPersistence();
  if (!options.manual) scheduleEnrichmentPolling();
  return current;
}

async function pollTrackedInvestigationEnrichments() {
  if (_enrichmentPollRunning) return;
  _enrichmentPollRunning = true;
  _enrichmentPollTimer = null;
  try {
    const ids = Array.from(_trackedEnrichmentJobs.values())
      .filter(trackedJobNeedsPolling)
      .map(job => job.id);
    for (const id of ids) await pollInvestigationEnrichmentStatus(id, {manual: true});
  } finally {
    _enrichmentPollRunning = false;
    scheduleEnrichmentPolling();
  }
}

async function refreshInvestigationEnrichmentStatuses() {
  const ids = Array.from(_trackedEnrichmentJobs.values()).filter(job => job.persist).map(job => job.id);
  for (const id of ids) await pollInvestigationEnrichmentStatus(id, {manual: true});
  scheduleEnrichmentPolling(0);
}

function trackInvestigationEnrichment(response) {
  const id = response && response.enrichment_job_id;
  if (!validEnrichmentJobId(id)) return;
  const job = createTrackedEnrichmentJob(id, response);
  if (!job) {
    renderTrackedInvestigationProgress();
    return;
  }
  renderTrackedInvestigationProgress();
  if (trackedJobNeedsPolling(job)) {
    pollInvestigationEnrichmentStatus(id);
  }
}

function updateInvestigationMonitorStatus(name, status, jobId = null) {
  if (!['spiderfoot', 'autopivot'].includes(name)) return;
  const state = ['pending', 'running', 'complete', 'failed', 'unknown'].includes(String(status || '').toLowerCase())
    ? String(status).toLowerCase() : 'unknown';
  if (validEnrichmentJobId(jobId)) {
    const target = _trackedEnrichmentJobs.get(jobId);
    if (!target) return;
    target.monitor_statuses[name] = state;
  } else {
    const matched = Array.from(_trackedEnrichmentJobs.values()).filter(job => job.autonomous_monitors && job.autonomous_monitors[`${name}_requested`] === true);
    if (matched.length) matched.forEach(job => { job.monitor_statuses[name] = state; });
    else _untrackedMonitorStatuses[name] = state;
  }
  renderTrackedInvestigationProgress();
  refreshTrackedEnrichmentPersistence();
}

function restoreTrackedInvestigationEnrichments() {
  const ids = readStoredEnrichmentJobIds();
  ids.forEach(id => createTrackedEnrichmentJob(id, {}, true));
  persistTrackedEnrichmentJobIds();
  if (ids.length) {
    renderTrackedInvestigationProgress();
    ids.forEach(id => pollInvestigationEnrichmentStatus(id));
  }
}
