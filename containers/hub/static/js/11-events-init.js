const _dialogReturnFocus = new WeakMap();

function showAccessibleDialog(containerOrId, initialFocusSelector) {
  const container = typeof containerOrId === 'string' ? document.getElementById(containerOrId) : containerOrId;
  if (!container) return null;
  const alreadyOpen = container.classList.contains('open');
  if (!alreadyOpen) _dialogReturnFocus.set(container, document.activeElement);
  container.removeAttribute('inert');
  container.classList.add('open');
  container.setAttribute('aria-hidden', 'false');
  const dialog = container.matches('[role="dialog"]') ? container : container.querySelector('[role="dialog"]');
  const target = (initialFocusSelector && container.querySelector(initialFocusSelector)) || dialog;
  if (target && typeof target.focus === 'function') target.focus();
  return dialog;
}

function hideAccessibleDialog(containerOrId) {
  const container = typeof containerOrId === 'string' ? document.getElementById(containerOrId) : containerOrId;
  if (!container || !container.classList.contains('open')) return;
  container.classList.remove('open');
  container.setAttribute('aria-hidden', 'true');
  container.setAttribute('inert', '');
  const returnFocus = _dialogReturnFocus.get(container);
  _dialogReturnFocus.delete(container);
  if (returnFocus && returnFocus.isConnected && typeof returnFocus.focus === 'function') returnFocus.focus();
}

function setPortraitSheetOpen(open) {
  const isOpen = !!open;
  document.body.classList.toggle('sheet-open', isOpen);
  const btn = document.getElementById('btn-portrait-sheet-toggle');
  if (btn) btn.setAttribute('aria-expanded', String(isOpen));
  if (isOpen) {
    closeMobileMore(false);
    const closeButton = document.getElementById('btn-portrait-sheet-close');
    if (closeButton) closeButton.focus();
  }
}

function togglePortraitSheet() {
  setPortraitSheetOpen(!document.body.classList.contains('sheet-open'));
}

function closePortraitSheet(restoreFocus = false) {
  if (!document.body.classList.contains('sheet-open')) return;
  setPortraitSheetOpen(false);
  if (restoreFocus) {
    const moreButton = document.getElementById('btn-mobile-more');
    if (moreButton) moreButton.focus();
  }
}

function closeMobileMore(restoreFocus = false, closeSheet = false) {
  const panel = document.getElementById('mobile-more-panel');
  const button = document.getElementById('btn-mobile-more');
  if (!panel || !button) return;
  if (closeSheet) closePortraitSheet(false);
  panel.hidden = true;
  button.setAttribute('aria-expanded', 'false');
  if (restoreFocus && panel.contains(document.activeElement)) button.focus();
}

function toggleMobileMore() {
  const panel = document.getElementById('mobile-more-panel');
  const button = document.getElementById('btn-mobile-more');
  if (!panel || !button) return;
  const opening = panel.hidden;
  panel.hidden = !opening;
  button.setAttribute('aria-expanded', String(opening));
  if (opening) {
    const first = panel.querySelector('button');
    if (first) first.focus();
  }
}

function closeDrawer() {
  const d = document.getElementById('drawer');
  if (d) hideAccessibleDialog(d);
  HubState.selectedCardId = null;
  document.querySelectorAll('.src-card.kbd-focus').forEach(c => c.classList.remove('kbd-focus'));
}

function openFluxDrawer(findingId) {
  const lf = HubState.feed.find(f => f.id === findingId);
  const d = document.getElementById('drawer');
  const titleEl = document.getElementById('drawer-title');
  const body = document.getElementById('drawer-body');
  if (!lf || !d || !body) return;
  const findingUrl = safeHttpUrl(lf.url);
  HubState.selectedCardId = findingId;
  document.querySelectorAll('.src-card.kbd-focus').forEach(c => c.classList.remove('kbd-focus'));
  const card = document.querySelector(`.src-card[data-card-id="${CSS.escape(findingId)}"]`);
  if (card) card.classList.add('kbd-focus');
  if (card && !card.hasAttribute('tabindex')) card.setAttribute('tabindex', '-1');
  if (card && document.activeElement === document.body) card.focus();
  showAccessibleDialog(d, '#drawer-close');
  if (titleEl) titleEl.textContent = '🔎 ' + (lf.title || lf.url || lf.value || findingId).slice(0, 60);
  const {pct, cls} = _fluxConfBadge(lf);
  const tagsStr = Array.isArray(lf.tags) ? lf.tags.join(' ') : (lf.tags || '');
  const chips = (lf.display_chips || []).map(c => `<button type="button" class="micro-tag tier-${esc(c.tier)}" data-action="add-token" data-token="${esc(c.token)}" data-tier="${esc(c.tier)}">${esc(c.icon)} ${esc(c.label)}</button>`).join('');
  body.innerHTML = `
    <div class="row" style="margin-bottom:8px;">
      <span class="conf-badge ${cls}">🎯 ${pct}%</span>
      <span class="badge b-info">${esc(lf.source || '')}</span>
      <span class="badge b-info">${esc(lf.family || '')}</span>
      <span class="badge b-info">${esc(lf.data_type || '')}</span>
    </div>
    ${lf.url ? `<div class="src-sub" style="margin-bottom:8px;">${findingUrl ? `<a href="${esc(findingUrl)}" target="_blank" rel="noopener noreferrer">${esc(lf.url)}</a>` : esc(lf.url)}</div>` : ''}
    ${lf.snippet ? `<p style="font-size:0.84rem;">${esc(lf.snippet)}</p>` : ''}
    ${chips ? `<div class="micro-tags" style="margin:8px 0;">${chips}</div>` : ''}
    <div class="row" style="gap:6px; margin-bottom:10px;">
      ${findingUrl ? `<button class="sec sm" data-action="archive" data-reg="${regData({url: findingUrl, title: lf.title || '', invId: lf.inv_id || HubState.invId, target: lf.target || HubState.invTarget})}">🗄️ Archiver</button>` : ''}
      ${findingUrl ? `<button class="sec sm" data-action="webcheck" data-reg="${regData({url: findingUrl, invId: lf.inv_id || HubState.invId, target: lf.target || HubState.invTarget})}">🌐 Web-Check</button>` : ''}
      <button class="sec sm" data-action="pivot-branch" data-reg="${regData(lf.value || lf.url || lf.title || '')}" title="Ajouter aux tags validés">➕ Tag</button>
    </div>
    <div id="drawer-archive-view"><p class="muted">Chargement de l'archive hors-ligne…</p></div>
  `;
  if (lf.archive_id) {
    api('/api/archives/' + encodeURIComponent(lf.archive_id) + '/view?mode=text').then(res => {
      const v = document.getElementById('drawer-archive-view');
      if (!v) return;
      if (res.ok && res.content) {
        v.innerHTML = `<h3>📖 Archive hors-ligne (scellée HMAC)</h3><pre>${esc(String(res.content).slice(0, 6000))}</pre>`;
      } else {
        v.innerHTML = '<p class="muted">Archive non disponible en texte — utilisez « 📖 Lire hors-ligne ».</p>';
      }
    }).catch(() => {
      const v = document.getElementById('drawer-archive-view');
      if (v) v.innerHTML = '<p class="muted">Archive indisponible.</p>';
    });
  } else {
    const v = document.getElementById('drawer-archive-view');
    if (v) v.innerHTML = '<p class="muted">Aucune archive hors-ligne pour cette source — cliquez « 🗄️ Archiver ».</p>';
  }
}

// Délégation d'événements unique (Spec 06 §6.2) : un seul écouteur global pour toutes les actions du flux
function fluxDelegatedClick(e) {
  try {
    const ac = document.getElementById('flux-autocomplete');
    if (ac && ac.style.display === 'block' && e.target && !(e.target.closest && e.target.closest('.flux-autocomplete')) && e.target.id !== 'flux-input') {
      ac.style.display = 'none';
      _acIndex = -1;
      const input = document.getElementById('flux-input');
      if (input) { input.setAttribute('aria-expanded', 'false'); input.removeAttribute('aria-activedescendant'); }
    }
    const km = document.getElementById('kind-menu');
    if (km && km.style.display === 'block' && e.target && !(e.target.closest && e.target.closest('#kind-menu'))) closeKindMenu();
    const el = e.target.closest('[data-action]');
    if (!el) return;
  const action = el.getAttribute('data-action');
  const reg = el.getAttribute('data-reg');
  const data = reg ? _actionStore.get(reg) : null;
  if (action === 'run-registered') {
    if (data && data.__uiAction === true && typeof data.run === 'function') data.run(el, e);
  } else if (action === 'review-contact') {
    reviewContactCandidate(el.getAttribute('data-candidate-id'), el.getAttribute('data-review-decision'), el);
  } else if (action === 'cycle-token') {
    fluxCycleToken(el.getAttribute('data-id'));
  } else if (action === 'refuse-chip') {
    fluxRefuseToken(el.getAttribute('data-id'));
  } else if (action === 'unrefuse-token') {
    fluxUnrefuseToken(el.getAttribute('data-id'));
  } else if (action === 'remove-token') {
    fluxRemoveToken(el.getAttribute('data-id'));
  } else if (action === 'set-kind') {
    fluxOpenKindMenu(el, {id: el.getAttribute('data-id') || '', token: el.getAttribute('data-token') || '', tier: el.getAttribute('data-tier') || 'common', kind: el.getAttribute('data-kind') || ''});
  } else if (action === 'pivot-info') {
    fluxPivotInfo(el.getAttribute('data-token'), el.getAttribute('data-kind'));
  } else if (action === 'filter-info') {
    fluxFilterInfo(el.getAttribute('data-token'));
  } else if (action === 'export-validated') {
    fluxExportValidated();
  } else if (action === 'enrich-result') {
    if (data) fluxEnrichResult(data, el);
  } else if (action === 'add-token') {
    fluxAddToken(el.getAttribute('data-token'), el.getAttribute('data-tier') || 'common', el.getAttribute('data-kind') || '', null, true);
  } else if (action === 'refuse-token') {
    fluxRefuseValue(el.getAttribute('data-token'), el.getAttribute('data-kind') || '');
  } else if (action === 'refuse-card') {
    fluxRefuseValue(String(data || ''), '');
  } else if (action === 'filter-local') {
    const val = data || el.getAttribute('data-token') || '';
    const tok = String(val).trim().toLowerCase();
    if (!tok) return;
    const i = HubState.localFilterTags.indexOf(tok);
    if (i >= 0) HubState.localFilterTags.splice(i, 1); else HubState.localFilterTags.push(tok);
    renderFluxFeed();
  } else if (action === 'pivot-branch') {
    // Pivot manuel sur UNE seule information : ajoutée aux recherchées puis recherchée (priorité)
    const val = String(data || el.getAttribute('data-token') || '').trim();
    if (val) fluxPivotInfo(val, el.getAttribute('data-kind') || '');
  } else if (action === 'archive') {
    if (data && data.url) archiveOneUrl(data.url, data.title || '', data.invId || '', data.target || '', el, false);
  } else if (action === 'png') {
    if (data && data.url) archiveOneUrl(data.url, data.title || '', data.invId || '', data.target || '', el, true);
  } else if (action === 'webcheck') {
    if (data && data.url) runWebCheck(data.url, data.invId || '', data.target || '');
  } else if (action === 'forensics') {
    if (data && data.url) inspectDocumentForensics(data.url, data.invId || '', data.target || '', el);
  } else if (action === 'offline') {
    if (data && data.id) openOfflineArchive(data.id, data.title || '');
  } else if (action === 'inspect') {
    openFluxDrawer(el.getAttribute('data-card-id'));
  } else if (action === 'term-pick') {
    // Clic sur un terme du navigateur « Organiser par » : ajout à la barre + confirmation (boucle)
    if (data && data.term) {
      fluxAddToken(data.term, 'common', null, null, true);
      fluxConfirmTerm(data.term, data.expansion || '', data.kind || '', data.label || '');
      toast(`Terme « ${data.term} » ajouté à la recherche et confirmé pour le profil.`);
    }
  } else if (action === 'select-card') {
    HubState.selectedCardId = el.getAttribute('data-card-id');
    document.querySelectorAll('.src-card.kbd-focus').forEach(c => c.classList.remove('kbd-focus'));
    el.classList.add('kbd-focus');
  }
  } catch (err) {
    try { toast('⚠️ ' + (err && err.message ? err.message : err)); } catch (_) {}
  }
}

function fluxKeyHandler(e) {
  const tag = (e.target && e.target.tagName || '').toLowerCase();
  const typing = tag === 'input' || tag === 'textarea' || tag === 'select' || (e.target && e.target.isContentEditable);
  if (!typing && (e.key === 'Enter' || e.key === ' ') && e.target && e.target.matches && e.target.matches('[role="button"][data-action]')) {
    e.preventDefault();
    e.target.click();
    return;
  }
  if (e.key === 'Tab') {
    const container = document.querySelector('.drawer.open, .modal-backdrop.open');
    const dialog = container && (container.matches('[role="dialog"]') ? container : container.querySelector('[role="dialog"]'));
    if (dialog) {
      const focusable = Array.from(dialog.querySelectorAll('a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])'))
        .filter(el => el.getClientRects().length > 0);
      if (!focusable.length) { e.preventDefault(); dialog.focus(); return; }
      const first = focusable[0];
      const last = focusable[focusable.length - 1];
      if (e.shiftKey && (document.activeElement === first || document.activeElement === dialog)) {
        e.preventDefault(); last.focus();
      } else if (!e.shiftKey && document.activeElement === last) {
        e.preventDefault(); first.focus();
      }
    }
    return;
  }
  if (e.key === 'Escape') {
    closeMobileMore(true);
    closeDrawer();
    closeInspectModal();
    closeApiKeysModal();
    closePortraitSheet(true);
    return;
  }
  if (typing) return;
  if (!document.body.classList.contains('view-flux')) return;
  if (e.key === '/') {
    e.preventDefault();
    const inp = document.getElementById('flux-input');
    if (inp) inp.focus();
  } else if (e.key === 'j' || e.key === 'k') {
    e.preventDefault();
    const cards = Array.from(document.querySelectorAll('#flux-feed .src-card, #flux-noise .src-card'));
    if (!cards.length) return;
    let idx = cards.findIndex(c => c.getAttribute('data-card-id') === HubState.selectedCardId);
    idx = e.key === 'j' ? Math.min(cards.length - 1, idx + 1) : Math.max(0, idx - 1);
    if (idx < 0) idx = 0;
    HubState.selectedCardId = cards[idx].getAttribute('data-card-id');
    cards.forEach(c => c.classList.remove('kbd-focus'));
    cards[idx].classList.add('kbd-focus');
    cards[idx].scrollIntoView({block: 'center', behavior: 'smooth'});
  } else if (e.key === 'Enter') {
    if (HubState.selectedCardId) { e.preventDefault(); openFluxDrawer(HubState.selectedCardId); }
  } else if (e.key === 'a' || e.key === 'A') {
    const lf = HubState.feed.find(f => f.id === HubState.selectedCardId);
    if (lf && lf.url) {
      e.preventDefault();
      archiveOneUrl(lf.url, lf.title || '', lf.inv_id || HubState.invId || '', lf.target || HubState.invTarget || '', null, false);
    }
  }
}

function fluxScrollHide() {
  const hdr = document.getElementById('flux-header');
  if (!hdr || !document.body.classList.contains('view-flux')) { _lastScrollY = window.scrollY; return; }
  const y = window.scrollY;
  if (y > _lastScrollY + 40 && y > 140) hdr.classList.add('hidden');
  else if (y < _lastScrollY - 20) hdr.classList.remove('hidden');
  _lastScrollY = y;
}

// ---- Plan d'amélioration §1.4 : routeur d'événements SSE `control.*` (pilotage UI par agent IA) ----
const CONTROL_VIEW_MAP = {
  dossiers: 'dossiers', vault: 'vault', graph: 'graph', timeline: 'graph',
  native_tree: 'flux', personal_tree: 'flux', health: 'sentinel',
};
function mapControlView(view) {
  const v = String(view || '').trim().toLowerCase();
  return CONTROL_VIEW_MAP[v] || v || 'flux';
}

function _controlBanner(payload) {
  const b = payload && payload.banner;
  if (!b || !b.title) return;
  const level = String(b.level || 'info');
  const msg = `[${level}] ${b.title}${b.message ? ' — ' + b.message : ''}`;
  toast(msg);
}

function handleControlSseEvent(eventType, data, lastEventId) {
  if (!data || typeof data !== 'object') return;
  const payload = data.payload || {};
  if (eventType === 'control.ui.navigate') {
    const view = mapControlView(payload.view || (data.ui && data.ui.active_view));
    if (payload.inv_id) { HubState.invId = String(payload.inv_id); }
    switchTab(view, {explicit: true});
  } else if (eventType === 'control.ui.focus_node') {
    const nodeId = String(payload.node_id || '');
    const view = mapControlView(payload.view || 'graph');
    if (nodeId) {
      HubState.selectedCardId = nodeId;
      if (view === 'graph') {
        switchTab('graph', {explicit: true});
        if (typeof focusGraphNode === 'function') focusGraphNode(nodeId);
        if (typeof loadGraph === 'function') loadGraph();
      } else {
        switchTab('flux', {explicit: true});
        if (typeof openFluxDrawer === 'function') openFluxDrawer(nodeId);
      }
    }
    _controlBanner(payload);
  } else if (eventType === 'control.ui.insight' || eventType === 'control.ui.push_feed_insight') {
    const card = document.createElement('div');
    card.className = 'src-card control-insight';
    card.innerHTML = `<div class="src-title">🤖 ${esc(payload.title || 'Insight IA')}</div><p style="font-size:0.84rem;">${esc(payload.message || '')}</p>`;
    const feed = document.getElementById('flux-feed');
    if (feed) feed.prepend(card);
    toast('🤖 ' + String(payload.title || 'Insight IA'));
  } else if (eventType === 'control.ui.notify') {
    _controlBanner({banner: {level: payload.level || 'info', title: payload.title || '', message: payload.message || ''}});
  } else if (eventType === 'control.ui.set_search_query') {
    const inp = document.getElementById('flux-input');
    if (inp) { inp.value = String(payload.query || ''); if (typeof scheduleFluxParse === 'function') scheduleFluxParse(); }
  } else if (eventType === 'control.ui.apply_filter') {
    if (Array.isArray(payload.filters)) {
      HubState.localFilterTags = payload.filters.map(f => String(f).toLowerCase());
      if (typeof renderFluxFeed === 'function') renderFluxFeed();
    }
  } else if (eventType === 'control.ui.open_modal') {
    if (typeof openFluxDrawer === 'function' && HubState.selectedCardId) openFluxDrawer(HubState.selectedCardId);
  } else if (eventType === 'control.state.sync') {
    api('/api/v1/control/ui/ack', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({event_id: data.ack_event_id || lastEventId || 0, inv_id: HubState.invId || NAV_STATE.activeInvId || ''}),
    }).catch(() => {});
  } else if (eventType === 'job.cancel_requested') {
    const jobId = String(data.job_id || '').slice(0, 16);
    toast('⏳ Annulation demandée pour le job ' + jobId + '. Une opération déjà démarrée peut encore finir.');
  } else if (eventType === 'job.cancelled') {
    const jobId = String(data.job_id || '').slice(0, 16);
    toast('✅ Job ' + jobId + ' annulé.');
  } else if (eventType === 'job.completed' || eventType === 'job.failed') {
    toast((eventType === 'job.failed' ? '⚠️ ' : '✅ ') + 'Job ' + String(data.job_id || '').slice(0, 16) + ' ' + eventType.replace('job.', ''));
  } else if (eventType === 'connector.failed' || eventType === 'opsec.alert') {
    toast('⚠️ ' + String(data.error || data.action || 'opsec') + (data.target ? ' — ' + String(data.target).slice(0, 60) : ''));
    if (eventType === 'opsec.alert') _markTabActivity('sentinel');
  } else if (eventType === 'connector.entity_found') {
    if (NAV_STATE.activeTab !== 'flux') _markTabActivity('flux');
  }
}

let _controlSseSource = null;
function connectControlStream() {
  if (typeof EventSource === 'undefined') return;
  if (_controlSseSource && _controlSseSource.readyState !== 2) return;
  try {
    const es = new EventSource('/api/stream?inv_id=_global');
    _controlSseSource = es;
    ['control.ui.navigate', 'control.ui.focus_node', 'control.ui.insight', 'control.ui.notify',
     'control.ui.set_search_query', 'control.ui.apply_filter', 'control.ui.open_modal', 'control.state.sync',
     'job.started', 'job.progress', 'job.completed', 'job.failed', 'job.cancel_requested', 'job.cancelled',
     'connector.started', 'connector.entity_found', 'connector.completed', 'connector.failed', 'opsec.alert',
    ].forEach(evName => {
      es.addEventListener(evName, ev => {
        try { handleControlSseEvent(evName, JSON.parse(ev.data || '{}'), ev.lastEventId); } catch (e) {}
      });
    });
    es.onerror = () => { try { es.close(); } catch (e) {} _controlSseSource = null; };
  } catch (e) {}
}

// Initialisation — résiliente : restauration synchrone de la navigation AVANT tout fetch
window.addEventListener('error', ev => { try { toast('⚠️ ' + (ev.message || 'erreur JS')); } catch (e) {} });
document.addEventListener('keydown', fluxKeyHandler);
document.addEventListener('click', fluxDelegatedClick);
window.addEventListener('scroll', fluxScrollHide, {passive: true});
function _safeInit(fn) { try { fn(); } catch (e) { try { toast('⚠️ init : ' + (e && e.message ? e.message : e)); } catch (_) {} } }
_safeInit(() => { try { setTheme(localStorage.getItem('hub-theme') || 'dim'); } catch (e) { setTheme('dim'); } });
_safeInit(restoreNavStateSync);
_safeInit(renderTokenChips);
_safeInit(() => renderEngineToggles(null));
_safeInit(syncTopbarHeight);
_safeInit(renderTermBrowserBar);
_safeInit(updateFluxInvLabel);
_safeInit(renderPersonalTree);
_safeInit(renderFluxEmpty);
if (NAV_STATE.activeInvId) {
  fluxLoadInv(NAV_STATE.activeInvId, {explicit: false});
}
refreshHealth();
reattachRunningScan();
reattachInvestigation();
_safeInit(renderSearchStatus);           // état du bouton stop / bannière recherche (idle explicite)
_safeInit(() => renderStopIdle && renderStopIdle());
loadRailDossiers();
connectControlStream();
registerTimer('health', refreshHealth, 15000);
registerTimer('fluxWatch', fluxWatchTick, 15000);
