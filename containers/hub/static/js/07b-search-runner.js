// À chaque clic sur « Rechercher », SEULE la saisie neuve de #flux-input est parsée
// et ajoutée en tags validés (jamais les tokens déjà exclus/refusés de la barre).
const ENRICHMENT_JOB_STORAGE_KEY = 'xdptdr_enrichment_job_ids_v1';
const MAX_TRACKED_ENRICHMENT_JOBS = 128;
const _trackedEnrichmentJobs = new Map();
const _untrackedMonitorStatuses = {};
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
    const oldestId = _trackedEnrichmentJobs.keys().next().value;
    if (oldestId) _trackedEnrichmentJobs.delete(oldestId);
  }
  _trackedEnrichmentJobs.set(id, record);
  refreshTrackedEnrichmentPersistence();
  return record;
}

function trackedJobIsTerminal(job) {
  const state = typeof normalizedEnrichmentState === 'function'
    ? normalizedEnrichmentState(job.tracked_enrichment_status) : String(job.tracked_enrichment_status || '').toLowerCase();
  if (!['complete', 'failed'].includes(state)) return false;
  if (Array.isArray(job.enrichment_tasks) && job.enrichment_tasks.some(task => !['complete', 'failed'].includes(String(task && task.status || '').toLowerCase()))) return false;
  const requested = job.autonomous_monitors || {};
  return ['spiderfoot', 'autopivot'].every(name => requested[`${name}_requested`] !== true || ['complete', 'failed'].includes(job.monitor_statuses && job.monitor_statuses[name]));
}

function trackedJobNeedsPolling(job) {
  return ['pending', 'running'].includes(String(job.tracked_enrichment_status || '').toLowerCase()) ||
    (Array.isArray(job.enrichment_tasks) && job.enrichment_tasks.some(task => ['pending', 'running'].includes(String(task && task.status || '').toLowerCase())));
}

function refreshTrackedEnrichmentPersistence() {
  _trackedEnrichmentJobs.forEach(job => { job.persist = !trackedJobIsTerminal(job); });
  persistTrackedEnrichmentJobIds();
}

function renderTrackedInvestigationProgress() {
  const jobs = Array.from(_trackedEnrichmentJobs.values());
  const hasUntrackedMonitor = Object.keys(_untrackedMonitorStatuses).length > 0;
  if (!jobs.length && !hasUntrackedMonitor) return;
  renderInvestigationProgress({jobs, untracked_monitor_states: _untrackedMonitorStatuses});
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
  renderTrackedInvestigationProgress();
  if (['pending', 'running'].includes(String(job.tracked_enrichment_status || '').toLowerCase())) {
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

async function fluxSyncSearchedTags(target) {
  const inp = document.getElementById('flux-input');
  const rawPhrase = inp ? inp.value.trim().replace(/^["']|["']$/g, '') : '';
  if (!rawPhrase) return;
  let added = 0;
  try {
    const r = await api('/api/parse-target?q=' + encodeURIComponent(rawPhrase) + '&preset=general');
    const p = r && r.parsed;
    if (p) {
      if (p.core_entity) {
        if (p.kind === 'person') { fluxAddToken(String(p.core_entity), 'unique', 'person', null, false); added++; }
        else { fluxAddToken(String(p.core_entity), 'common', fluxInferKind(String(p.core_entity)), null, false); added++; }
      }
      (p.qualifiers || []).forEach(q => {
        if (q && q.value) {
          const v = String(q.value);
          if (q.type === 'keyword' && rawPhrase.toLowerCase().indexOf(v.toLowerCase()) >= 0) return;
          fluxAddToken(v, 'common', fluxQualKind(q.type), null, false); added++;
        }
      });
      if (rawPhrase && !HubState.tokens.some(t => normMatchKey(t.token) === normMatchKey(rawPhrase))) {
        fluxAddToken(rawPhrase, 'common', fluxInferKind(rawPhrase), null, false); added++;
      }
    }
  } catch (e) {}
  if (!added && inp && inp.value.trim()) fluxAddInputToken();
  if (inp) inp.value = '';
}

async function fluxComplete(forceRelaunch = false) {
  // Fiabilité : UNE seule recherche à la fois, et son état est TOUJOURS affiché (bannière + bouton + journal)
  if (HubState.searchRunning) {
    toast('Une recherche est déjà en cours (1 max à la fois) — elle est affichée dans la bannière en haut de page.');
    renderSearchStatus();
    window.scrollTo({top: 0, behavior: 'smooth'});
    return;
  }
  const target = fluxComposeTarget();
  if (!target) { toast('Ajoutez au moins une information ou une cible dans la barre…'); return; }
  await fluxSyncSearchedTags(target);
  const newTokens = HubState.tokens
    .filter(t => t.mode !== 'exclude' && HubState.appliedTokens.indexOf(t.token) < 0)
    .map(t => t.token);
  const engSig = Object.keys(HubState.engines || {}).filter(k => HubState.engines[k]).sort().join(',');
  const qSig = `${HubState.invId || ''}|${normMatchKey(target)}|${engSig}`;
  if (!forceRelaunch && HubState.invId && !newTokens.length && HubState.executedQueries && HubState.executedQueries.has(qSig)) {
    toast('Cette requête a déjà été exécutée pour ce dossier (filtrée pour éviter les doublons).');
    pushCmdLog(`[SKIP] requête déjà exécutée : "${target}"`);
    return;
  }
  HubState.searchRunning = {target, startedAt: Date.now(), invId: HubState.invId || ''};
  renderInvestigationOutcome({search_status: 'running', enrichment_status: 'pending', pending_enrichments: []}, 'running');
  renderSearchStatus();
  pushCmdLog(`investigate --target "${target}" --inv ${HubState.invId || 'nouveau'} --append ${newTokens.join(' + ') || '-'}`);

  // Helper tolérant aux erreurs : lance Deep Web et Dark Web en parallèle sans jamais bloquer les autres moteurs
  const launchSideEngines = (invIdForSide) => {
    if (!invIdForSide) return;
    if (HubState.engines.deep) {
      api('/api/deep/enrich', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({source: 'all', query: target, inv_id: invIdForSide, target})})
        .then(r => {
          pushCmdLog(`deep-web -> ${r && r.ok ? (r.message || 'lancé') : (r && r.error || 'erreur')}`);
          fluxWatchTick(true);
        })
        .catch(e => pushCmdLog(`[WARN] deep-web : ${e && e.message ? e.message : e}`));
    }
    if (HubState.engines.darkweb) {
      api('/api/darkweb/search', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({query: target, inv_id: invIdForSide, target})})
        .then(r => {
          const n = (r && r.results && r.results.length) || 0;
          pushCmdLog(`darkweb (${(r && r.engine) || 'ahmia'}) -> ${n} résultat(s)${r && r.warning ? ' · ' + r.warning : ''}`);
          if (r && !r.ok && r.error) toast('🕶️ Dark Web : ' + r.error);
          else if (n > 0) loadFluxFeed();
          fluxWatchTick(true);
        })
        .catch(e => pushCmdLog(`[WARN] darkweb : ${e && e.message ? e.message : e}`));
    }
  };
  let sideLaunched = false;
  if (HubState.invId) {
    // Dossier déjà connu : Deep Web + Dark Web démarrent en PARALLÈLE avec /api/investigate !
    sideLaunched = true;
    launchSideEngines(HubState.invId);
  }

  try {
    const res = await api('/api/investigate', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({
        target,
        inv_id: HubState.invId || undefined,
        append_tokens: newTokens,
        run_searxng: HubState.engines.web,
        run_spiderfoot: HubState.engines.spiderfoot,
        run_socmint: !!HubState.engines.social,
        auto_archive: HubState.engines.archives,
        auto_forensics: false,
        dork_preset: 'general',
        sf_usecase: 'passive',
        autopivot_depth: HubState.autopivotDepth || 0,
      })
    });
    if (res.busy) {
      // Le serveur confirme qu'une recherche tourne déjà : on la ré-affiche au lieu de l'ignorer
      toast(res.error || 'Une recherche est déjà en cours.');
      pushCmdLog('[WARN] recherche rejetée : une recherche est déjà en cours côté serveur');
      const rs = res.running || {};
      HubState.searchRunning = {target: rs.target || target, startedAt: Date.parse(rs.started_at) || Date.now(), invId: rs.inv_id || HubState.invId};
      renderSearchStatus();
      pollInvestigateUntilDone();
      return;
    }
    if (!res.ok) {
      renderInvestigationOutcome({...res, search_status: res.search_status || 'degraded', enrichment_status: res.enrichment_status || 'degraded'}, 'degraded');
      toast(res.error || 'Erreur lors de la recherche.');
      pushCmdLog(`[WARN] ${res.error || 'erreur'}`);
      return;
    }
    // Erreurs isolées côté serveur : la recherche a continué malgré tout (dossier sauvegardé)
    if (Array.isArray(res.errors) && res.errors.length) {
      pushCmdLog(`[WARN] ${res.errors.length} erreur(s) isolée(s), recherche poursuivie : ${res.errors.join(' | ')}`);
      toast(`Recherche poursuivie malgré ${res.errors.length} erreur(s) isolée(s) — voir le journal.`);
    }
    const inv = res.investigation || {};
    const isDelta = !!res.delta;
    HubState.invId = inv.id || HubState.invId;
    HubState.invTarget = inv.target || target;
    _activeInv = {id: HubState.invId, target: HubState.invTarget, searxng_results: inv.searxng_results || []};
    renderInvestigationOutcome(res);
    trackInvestigationEnrichment(res);
    HubState.tokens.forEach(t => { if (t.mode !== 'exclude' && HubState.appliedTokens.indexOf(t.token) < 0) HubState.appliedTokens.push(t.token); });
    const inp = document.getElementById('flux-input');
    if (inp) inp.value = '';
    updateFluxInvLabel();
    loadRailDossiers();
    renderCorrelationsBanner('search-correlations-banner', res.correlations || []);
    if (isDelta && res.delta) {
      fluxNotifyNew(res.delta.new_findings || 0, 'via +' + (res.delta.append_tokens || []).join(' +'));
      toast(`Complément de la recherche principale : +${res.delta.new_findings || 0} source(s) nouvelle(s), ${res.delta.reclassified || 0} re-scorées.`);
      pushCmdLog(`investigate-main-done -> delta +${res.delta.new_findings || 0} source(s) (${res.delta.reclassified || 0} re-scorées)`);
    } else {
      toast('Recherche lancée — dossier ' + (HubState.invId || ''));
      pushCmdLog(`investigate-main-done -> dossier ${HubState.invId}`);
    }
    if (res.searxng) {
      const sk = (res.searxng.skipped_queries || []).length;
      const fb = res.searxng.fallback_used ? ' · repli sans guillemets' : '';
      const dr = res.searxng.dropped_name_collisions || 0;
      const drTxt = dr ? ` · ${dr} homonyme(s) écarté(s)` : '';
      pushCmdLog(`searxng-done -> ${res.searxng.count || 0} résultat(s) dédupliqué(s)${sk ? ` (${sk} requête(s) déjà effectuée(s) ignorée(s))` : ''}${fb}${drTxt}`);
    }
    if (HubState.executedQueries) {
      const doneSig = `${HubState.invId || ''}|${normMatchKey(target)}|${engSig}`;
      HubState.executedQueries.add(doneSig);
    }
    if (!sideLaunched && HubState.invId) {
      sideLaunched = true;
      launchSideEngines(HubState.invId);
    }
    await loadFluxFeed();
    const sf = res.spiderfoot || {};
    const scanId = inv.spiderfoot_scan_id || (sf.ok && sf.scan_id) || null;
    if (scanId) {
      currentLinkedSfId = scanId;
      refreshLinkedSf();
      startLiveScanMonitor(scanId, target, res.enrichment_job_id || null);
      pushCmdLog(`spiderfoot-running --id ${scanId} --target ${target}`);
    } else if (res.autonomous_monitors && res.autonomous_monitors.spiderfoot_requested === true) {
      updateInvestigationMonitorStatus('spiderfoot', 'failed', res.enrichment_job_id || null);
      if (HubState.engines.spiderfoot && sf && sf.ok === false && !(Array.isArray(res.errors) && res.errors.some(e => String(e).startsWith('spiderfoot:')))) {
        pushCmdLog(`[WARN] spiderfoot non démarré : ${sf.error || 'service indisponible (profil full requis)'}`);
      }
    }
    if (res.autopivot && res.autopivot.started && HubState.invId) {
      pushCmdLog(`autopivot-auto --inv ${HubState.invId} --depth ${HubState.autopivotDepth} (pivot automatique sur tous les termes)`);
      pollAutoPivot(HubState.invId, res.enrichment_job_id || null);
    } else if (res.autonomous_monitors && res.autonomous_monitors.autopivot_requested === true) {
      updateInvestigationMonitorStatus('autopivot', 'failed', res.enrichment_job_id || null);
      if (HubState.autopivotDepth > 0 && HubState.invId) {
        pushCmdLog(`[WARN] autopivot non démarré (profondeur demandée : ${HubState.autopivotDepth})`);
      }
    }
    refreshHealth();
  } catch (err) {
    renderInvestigationOutcome({search_status: 'degraded', enrichment_status: 'degraded', errors: [err && err.message ? err.message : String(err)]}, 'degraded');
    pushCmdLog(`[WARN] Erreur réseau temporaire : ${err.message || err}`);
    toast('Erreur réseau temporaire — réessayez.');
  } finally {
    HubState.searchRunning = null;
    renderSearchStatus();
  }
}

function fluxNew() {
  HubState.invId = null;
  renderInvestigationOutcome({search_status: 'not_run', enrichment_status: 'not_run'});
  renderTrackedInvestigationProgress();
  HubState.invTarget = '';
  _termBrowserKind = 'flux';
  renderTermBrowserBar();
  HubState.tokens = [];
  HubState.skippedTokens = new Set();
  HubState.feed = [];
  HubState.appliedTokens = [];
  HubState.localFilterTags = [];
  HubState.confBefore = {};
  HubState.pendingNewCount = 0;
  HubState.lastTotalFindings = 0;
  HubState.treeData = null;
  HubState.termGroups = {};
  const inp = document.getElementById('flux-input');
  if (inp) inp.value = '';
  const nfq = document.getElementById('native-filter-q');
  if (nfq) nfq.value = '';
  renderPersonalTree();
  updateFluxInvLabel();
  renderFluxEmpty();
  document.getElementById('flux-noise').innerHTML = '';
  document.getElementById('flux-conflicts').innerHTML = '';
  document.getElementById('flux-signal').innerHTML = '';
  hideNewBanner();
  if (inp) inp.focus();
}

function updateFluxInvLabel() {
  const el = document.getElementById('flux-inv-label');
  if (!el) return;
  if (HubState.invId) {
    const shortT = String(HubState.invTarget || '').slice(0, 72) + (String(HubState.invTarget || '').length > 72 ? '…' : '');
    el.textContent = `Dossier #${HubState.invId} · ${shortT}`;
    el.title = HubState.invTarget || '';
  } else {
    el.textContent = 'Aucun dossier actif — la 1ʳᵉ recherche en crée un';
    el.title = '';
  }
}

async function loadRailDossiers() {
  const box = document.getElementById('rail-dossiers');
  if (!box) return;
  try {
    const data = await api('/api/investigations');
    const items = data.items || [];
    if (!items.length) { box.innerHTML = '<span class="muted" style="font-size:0.76rem;">Aucun dossier.</span>'; return; }
    box.innerHTML = items.slice(0, 12).map(inv => {
      const invId = String(inv.id ?? '');
      const actionId = regAction(() => fluxLoadInv(invId));
      return `<button type="button" class="rail-dossier-btn ${inv.id === HubState.invId ? 'active' : ''}" title="${esc(inv.target || '')} — ${esc(inv.created_at || '')}" data-action="run-registered" data-reg="${actionId}">• ${esc(inv.name || inv.target || inv.id)}</button>`;
    }).join('');
  } catch (e) {
    box.innerHTML = '<span class="muted" style="font-size:0.76rem;">Indisponible.</span>';
  }
}

async function fluxLoadInv(invId, opts) {
  if (!invId) return;
  const explicit = !(opts && opts.explicit === false);
  try {
    const data = await api('/api/investigations');
    const inv = (data.items || []).find(x => x.id === invId);
    if (!inv) { if (explicit) toast('Dossier introuvable.'); return; }
    HubState.invId = inv.id;
    HubState.invTarget = inv.target || '';
    NAV_STATE.activeInvId = inv.id;
    persistNavState();
    _activeInv = {id: inv.id, target: inv.target || ''};
    HubState.tokens = [];
    HubState.skippedTokens = new Set();
    HubState.rejectedDomains = new Set();
    HubState.executedQueries = new Set();
    HubState.appliedTokens = [];
    HubState.localFilterTags = [];
    HubState.confBefore = {};
    HubState.pendingNewCount = 0;
    const restored = loadPersonalTree(inv.id);
    if (typeof syncServerRejections === 'function') await syncServerRejections(inv.id);
    if (!restored) {
      await seedPersonalTreeFromTarget(HubState.invTarget);
      if (typeof syncServerRejections === 'function') await syncServerRejections(inv.id);
    }
    // Marquer les tokens déjà présents dans le dossier comme appliqués (évite de tout ré-envoyer en append_tokens)
    HubState.appliedTokens = HubState.tokens.filter(t => t.mode !== 'exclude').map(t => t.token);
    if (typeof syncExecutedQueries === 'function') syncExecutedQueries(inv.id);
    if (typeof renderInvestigationOutcome === 'function') renderInvestigationOutcome({search_status: 'not_run', enrichment_status: 'not_run'});
    renderTrackedInvestigationProgress();
    if (typeof loadContactReviews === 'function') await loadContactReviews(inv.id);
    const inp = document.getElementById('flux-input');
    if (inp) inp.value = '';
    const nfq = document.getElementById('native-filter-q');
    if (nfq) nfq.value = '';
    _nativeFilterQ = '';
    updateFluxInvLabel();
    if (explicit) switchTab('flux', {explicit: true});
    renderPersonalTree();
    await loadFluxFeed();
    loadRailDossiers();
    if (typeof connectSseStream === 'function') connectSseStream(inv.id);
  } catch (e) { if (explicit) toast('Erreur de chargement du dossier.'); }
}


// ---- Fiabilité : 1 recherche max à la fois, et son état est TOUJOURS affiché ----
function renderSearchStatus() {
  const b = document.getElementById('search-status-banner');
  const btn = document.getElementById('btn-flux-complete');
  const badge = document.getElementById('live-scan-badge');
  clearRegisteredTimer('searchStatus');
  if (typeof renderTopbarRunningBanner === 'function') renderTopbarRunningBanner();
  if (!b) return;
  if (HubState.searchRunning) {
    const r = HubState.searchRunning;
    b.style.display = 'flex';
    const paint = () => {
      const el = document.getElementById('search-elapsed');
      if (el && r.startedAt) el.textContent = Math.max(0, Math.round((Date.now() - r.startedAt) / 1000)) + 's';
    };
    b.innerHTML = `<span class="spinner">⏳</span><strong>Recherche en cours</strong><span class="ss-target">« ${esc(r.target)} »</span><span class="badge b-info">1 recherche max à la fois</span><span class="muted">depuis <span id="search-elapsed">0s</span></span><button type="button" class="sec sm" onclick="saveDossierNow()" title="Sauvegarder un dossier maintenant (reprise plus tard)">💾 Sauvegarder le dossier</button>`;
    paint();
    registerTimer('searchStatus', paint, 1000);
    if (btn) { btn.disabled = true; btn.textContent = 'Recherche en cours…'; }
    if (badge) { badge.textContent = 'EN COURS'; badge.className = 'badge b-info'; }
    const lc = document.getElementById('live-scan-console');
    if (lc) lc.classList.add('open');
    const consoleToggle = document.querySelector('.live-console-toggle');
    if (consoleToggle && lc) consoleToggle.setAttribute('aria-expanded', String(lc.classList.contains('open')));
    const meta = document.getElementById('live-scan-meta');
    if (meta) meta.textContent = `Cible : ${r.target}`;
    const stopBtn = document.getElementById('btn-stop-live-scan');
    if (stopBtn && !currentLinkedSfId) {
      stopBtn.disabled = true;
      stopBtn.textContent = 'Aucun scan SpiderFoot actif';
      stopBtn.title = 'La recherche principale ne peut pas être interrompue une fois lancée. Les recherches complémentaires et les scans SpiderFoot ont leur propre arrêt.';
    } else if (stopBtn && currentLinkedSfId) {
      stopBtn.disabled = false;
      stopBtn.textContent = 'Arrêter le scan SpiderFoot';
      stopBtn.title = 'Arrête le scan SpiderFoot lié, sans annuler la recherche principale.';
    }
  } else {
    b.style.display = 'none';
    b.innerHTML = '';
    if (btn) { btn.disabled = false; btn.textContent = 'Rechercher'; }
    // État inactif explicite : le bouton stop indique qu'aucune recherche n'est active
    if (typeof renderStopIdle === 'function') renderStopIdle();
    else {
      const stopBtn = document.getElementById('btn-stop-live-scan');
      if (stopBtn && !currentLinkedSfId) { stopBtn.disabled = true; stopBtn.textContent = '⏹️ Aucune recherche active'; }
    }
  }
}

// Sauvegarde un dossier À LA VOLÉE (bouton 💾 pendant ou hors recherche)
async function saveDossierNow() {
  const target = fluxComposeTarget() || HubState.invTarget || (HubState.searchRunning && HubState.searchRunning.target) || '';
  try {
    const res = await api('/api/investigations/save-now', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({target, inv_id: HubState.invId || '', name: ''})
    });
    if (res && res.ok && res.investigation) {
      if (!HubState.invId) {
        HubState.invId = res.investigation.id;
        HubState.invTarget = res.investigation.target || target;
        _activeInv = {id: HubState.invId, target: HubState.invTarget};
        if (typeof updateFluxInvLabel === 'function') updateFluxInvLabel();
        if (typeof loadRailDossiers === 'function') loadRailDossiers();
      }
      toast(`Dossier #${res.investigation.id} sauvegardé — reprenable plus tard${res.created ? ' (créé à la volée)' : ''}.`);
      pushCmdLog(`save-now -> dossier ${res.investigation.id} (${res.created ? 'créé' : 'mis à jour'})`);
    } else {
      toast((res && res.error) || 'Sauvegarde impossible pour le moment.');
      pushCmdLog(`[WARN] save-now : ${(res && res.error) || 'erreur inconnue'}`);
    }
  } catch (e) {
    pushCmdLog(`[WARN] save-now : ${(e && e.message) || e}`);
    toast('Erreur réseau lors de la sauvegarde — réessayez.');
  }
}

function pollInvestigateUntilDone() {
  registerTimer('reattachInvestigate', async () => {
    try {
      const res = await api('/api/investigate/status');
      const st = res.status || {};
      if (!st.running) {
        clearRegisteredTimer('reattachInvestigate');
        HubState.searchRunning = null;
        renderSearchStatus();
        refreshHealth();
        if (HubState.invId) await loadFluxFeed();
        if (NAV_STATE.activeTab !== 'flux') _markTabActivity('flux');
      } else {
        HubState.searchRunning = {target: st.target || '', invId: st.inv_id || HubState.invId, startedAt: Date.parse(st.started_at) || Date.now()};
        renderSearchStatus();
      }
    } catch (e) {}
  }, 3000);
}

async function reattachInvestigation() {
  // Au rechargement de page : réattache en arrière-plan SANS jamais forcer switchTab
  restoreTrackedInvestigationEnrichments();
  try {
    const res = await api('/api/investigate/status');
    if (res.status && res.status.running) {
      HubState.searchRunning = {target: res.status.target || '', invId: res.status.inv_id || '', startedAt: Date.parse(res.status.started_at) || Date.now()};
      renderSearchStatus();
      if (NAV_STATE.activeTab === 'flux') {
        toast('Une recherche est déjà en cours côté serveur — ré-affichée ici (1 max à la fois).');
      } else {
        _markTabActivity('flux');
      }
      pollInvestigateUntilDone();
    }
  } catch (e) {}
}

