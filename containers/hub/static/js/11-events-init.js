function togglePortraitSheet() {
  document.body.classList.toggle('sheet-open');
}

function closeDrawer() {
  const d = document.getElementById('drawer');
  if (d) d.classList.remove('open');
  HubState.selectedCardId = null;
  document.querySelectorAll('.src-card.kbd-focus').forEach(c => c.classList.remove('kbd-focus'));
}

function openFluxDrawer(findingId) {
  const lf = HubState.feed.find(f => f.id === findingId);
  const d = document.getElementById('drawer');
  const titleEl = document.getElementById('drawer-title');
  const body = document.getElementById('drawer-body');
  if (!lf || !d || !body) return;
  HubState.selectedCardId = findingId;
  document.querySelectorAll('.src-card.kbd-focus').forEach(c => c.classList.remove('kbd-focus'));
  const card = document.querySelector(`.src-card[data-card-id="${CSS.escape(findingId)}"]`);
  if (card) card.classList.add('kbd-focus');
  d.classList.add('open');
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
    ${lf.url ? `<div class="src-sub" style="margin-bottom:8px;"><a href="${esc(lf.url)}" target="_blank" rel="noreferrer">${esc(lf.url)}</a></div>` : ''}
    ${lf.snippet ? `<p style="font-size:0.84rem;">${esc(lf.snippet)}</p>` : ''}
    ${chips ? `<div class="micro-tags" style="margin:8px 0;">${chips}</div>` : ''}
    <div class="row" style="gap:6px; margin-bottom:10px;">
      ${lf.url ? `<button class="sec sm" data-action="archive" data-reg="${regData({url: lf.url, title: lf.title || '', invId: lf.inv_id || HubState.invId, target: lf.target || HubState.invTarget})}">🗄️ Archiver</button>` : ''}
      ${lf.url ? `<button class="sec sm" data-action="webcheck" data-reg="${regData({url: lf.url, invId: lf.inv_id || HubState.invId, target: lf.target || HubState.invTarget})}">🌐 Web-Check</button>` : ''}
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
    }
    const km = document.getElementById('kind-menu');
    if (km && km.style.display === 'block' && e.target && !(e.target.closest && e.target.closest('#kind-menu'))) closeKindMenu();
    const el = e.target.closest('[data-action]');
    if (!el) return;
  const action = el.getAttribute('data-action');
  const reg = el.getAttribute('data-reg');
  const data = reg ? _actionStore.get(reg) : null;
  if (action === 'cycle-token') {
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
    fluxAddToken(el.getAttribute('data-token'), el.getAttribute('data-tier') || 'common', el.getAttribute('data-kind') || '');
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
      fluxAddToken(data.term, 'common');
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
  if (e.key === 'Escape') {
    closeDrawer();
    closeInspectModal();
    closeApiKeysModal();
    document.body.classList.remove('sheet-open');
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
loadRailDossiers();
registerTimer('health', refreshHealth, 15000);
registerTimer('fluxWatch', fluxWatchTick, 15000);
