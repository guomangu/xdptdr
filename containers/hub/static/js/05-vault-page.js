// --- Coffre Classé & Archives Hors-Ligne ---
let _vaultCat = 'all';
let _activeTreeAxis = 'profiles';

function setVaultCategory(cat) {
  _vaultCat = cat;
  loadVault();
}

function setTreeAxis(axis) {
  _activeTreeAxis = axis || 'profiles';
  const bar = document.getElementById('vault-axis-bar');
  if (bar) {
    bar.querySelectorAll('button').forEach(b => b.classList.toggle('active', b.getAttribute('data-axis') === _activeTreeAxis));
  }
  loadVault();
}

async function confirmProfileHyp(invId, findingId, profilePath, action) {
  const res = await api('/api/vault/profiles/confirm', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({inv_id: invId, finding_id: findingId, profile_path: profilePath, action}),
  });
  if (res.ok) {
    toast(action === 'confirm' ? '✓ Hypothèse confirmée dans ce sous-profil' : '✕ Hypothèse écartée');
    if (document.getElementById('tab-vault').classList.contains('active')) loadVault();
    if (document.getElementById('tab-flux') && document.getElementById('tab-flux').classList.contains('active') && HubState.invId) loadFluxFeed();
  } else {
    toast('❌ ' + (res.error || 'Erreur confirmation'));
  }
}

let _vaultFacetsOpen = false;
let _vaultFindingsCache = [];
let _vaultFindingsShown = 30;
let _vaultArchivesCache = [];
let _vaultHasLoaded = false;
let _vaultLoadSequence = 0;

function renderVaultLoadStatus(state) {
  const box = document.getElementById('vault-load-status');
  if (!box) return;
  if (state === 'success') {
    box.hidden = true;
    box.removeAttribute('data-state');
    return;
  }
  const failed = state === 'error';
  const stale = failed && _vaultHasLoaded;
  box.hidden = false;
  box.dataset.state = failed ? (stale ? 'warning' : 'error') : 'loading';
  box.setAttribute('role', failed && !stale ? 'alert' : 'status');
  box.setAttribute('aria-live', failed && !stale ? 'assertive' : 'polite');
  const message = failed
    ? (stale
      ? 'Impossible d’actualiser le coffre. Les résultats précédents restent affichés et peuvent être anciens.'
      : 'Impossible de charger le coffre. Vérifiez que le Hub est joignable, puis réessayez.')
    : (_vaultHasLoaded ? 'Actualisation du coffre…' : 'Chargement du coffre…');
  box.innerHTML = failed
    ? `<span class="view-load-message">${message}</span><span class="view-load-actions"><button type="button" class="sec sm" onclick="loadVault()">Réessayer</button></span>`
    : `<span class="view-load-message">${message}</span>`;
}

function markVaultInitialLoadFailed() {
  const countIds = ['vault-f-count', 'vault-a-count'];
  countIds.forEach(id => {
    const el = document.getElementById(id);
    if (el) el.textContent = '—';
  });
  ['vault-tree-view', 'vault-findings-list', 'vault-archives-list'].forEach(id => {
    const el = document.getElementById(id);
    if (el) el.textContent = 'Chargement impossible. Réessayez depuis le message ci-dessus.';
  });
  const signalBar = document.getElementById('vault-signal-bar');
  if (signalBar) signalBar.textContent = '';
}

function toggleVaultFacets() {
  _vaultFacetsOpen = !_vaultFacetsOpen;
  const bar = document.getElementById('vault-tax-bar');
  if (bar) bar.style.display = (_vaultFacetsOpen && bar.innerHTML.trim()) ? 'flex' : 'none';
  const btn = document.getElementById('btn-vault-facets');
  if (btn) btn.classList.toggle('active', _vaultFacetsOpen);
}

function renderVaultFindingsPage(reset = false) {
  if (reset) _vaultFindingsShown = 30;
  const box = document.getElementById('vault-findings-list');
  if (!box) return;
  const loadStatus = document.getElementById('vault-load-status');
  if (!_vaultHasLoaded && loadStatus && loadStatus.dataset.state === 'error') return;
  const findings = _vaultFindingsCache || [];
  if (!findings.length) {
    box.innerHTML = '<p class="muted">Aucune découverte classée pour ce filtre. Lancez une investigation ou synchronisez un scan SpiderFoot.</p>';
    return;
  }
  const slice = findings.slice(0, _vaultFindingsShown);
  const more = findings.length - slice.length;
  box.innerHTML = slice.map(f => {
    const sourceUrl = safeHttpUrl(f.url);
    const offlineAction = regAction(() => openOfflineArchive(f.archive_id || '', f.title || f.url || ''));
    const archiveAction = regAction((el) => archiveOneUrl(sourceUrl, f.title || '', f.inv_id || '', f.target || '', el, false));
    const webcheckAction = regAction(() => runWebCheck(sourceUrl, f.inv_id || '', f.target || ''));
    const forensicAction = regAction((el) => inspectDocumentForensics(sourceUrl, f.inv_id || '', f.target || '', el));
    const pivotAction = regAction(() => pivotTarget(f.value || f.target || ''));
    const validateAction = regAction((el) => setTriageV2(f.inv_id || '', f.id || '', 'validated', el));
    const rejectAction = regAction((el) => setTriageV2(f.inv_id || '', f.id || '', 'rejected', el));
    const confPct = Math.round((f.confidence ?? 0.85) * 100);
    const confCls = confPct >= 85 ? 'b-ok' : (confPct >= 60 ? 'b-info' : 'b-warn');
    return `
      <div class="result-item">
        <div class="row" style="justify-content:space-between; gap:8px;">
          <strong style="flex:1; min-width:0; word-break:break-word;">${sourceUrl ? `<a href="${esc(sourceUrl)}" target="_blank" rel="noopener noreferrer">${esc(f.title || f.url)}</a>` : esc(f.title || f.value)}</strong>
          <div class="row" style="gap:4px; flex-shrink:0;">
            <span class="badge ${confCls}">${confPct}%</span>
            <span class="badge b-info">${esc(CAT_LABELS[f.category] || f.category || '')}</span>
          </div>
        </div>
        ${f.url ? `<div class="url">${esc(f.url)}</div>` : `<div class="url">${esc(f.value)}</div>`}
        ${f.snippet ? `<div class="snippet" style="display:-webkit-box;-webkit-line-clamp:2;-webkit-box-orient:vertical;overflow:hidden;">${esc(f.snippet)}</div>` : ''}
        ${f.shared_infrastructure ? `<div style="margin:4px 0;padding:4px 8px;border:1px solid var(--warn,#b58900);border-radius:6px;color:var(--warn,#b58900);font-size:0.8rem;">⚠️ Infrastructure partagée/générique${f.warning_reason ? ' — ' + esc(f.warning_reason) : ''}</div>` : ''}
        ${Array.isArray(f.correlations) && f.correlations.length ? `<div style="margin:4px 0;padding:4px 8px;border:1px solid var(--ok,#2ea043);border-radius:6px;font-size:0.8rem;">🔗 Corrélation déterministe : ${f.correlations.map(c => esc(c.evidence || c.rule || '')).join(' · ')}</div>` : ''}
        <div class="meta">
          <span class="badge b-info">${esc(f.source)}</span>
          ${f.data_type ? `<span class="tree-tag-mini">${esc(f.data_type)}</span>` : ''}
          ${f.data_domain ? `<span class="tree-tag-mini">${esc(f.data_domain)}</span>` : ''}
          <span class="muted">${esc(String(f.observed_at || f.created_at || '').slice(0, 16))}</span>
          ${f.archive_id
            ? `<button type="button" class="sm" data-action="run-registered" data-reg="${offlineAction}">Lire hors-ligne</button>`
            : (sourceUrl ? `<button type="button" class="sec sm" data-action="run-registered" data-reg="${archiveAction}">Archiver</button>` : '')}
          ${sourceUrl ? `<button type="button" class="sec sm" data-action="run-registered" data-reg="${webcheckAction}">Web-Check</button>` : ''}
          ${(f.category === 'document' && sourceUrl) ? `<button type="button" class="sec sm" data-action="run-registered" data-reg="${forensicAction}">Forensics</button>` : ''}
          <button type="button" class="sec sm" data-action="run-registered" data-reg="${pivotAction}">Pivoter</button>
          <button type="button" class="sec sm" style="color:var(--ok,#2ea043);border-color:var(--ok,#2ea043);" data-action="run-registered" data-reg="${validateAction}">✓ Valider</button>
          <button type="button" class="sec sm" style="color:var(--bad,#f85149);border-color:var(--bad,#f85149);" data-action="run-registered" data-reg="${rejectAction}">✕ Refuser</button>
        </div>
      </div>
    `;
  }).join('') + (more > 0
    ? `<div class="load-more-bar"><button class="sec sm" onclick="_vaultFindingsShown+=40;renderVaultFindingsPage(false)">Afficher +40 suivants (${more} restant(s) sur ${findings.length})</button></div>`
    : '');
}

function renderVaultArchivesFiltered() {
  const box = document.getElementById('vault-archives-list');
  if (!box) return;
  const loadStatus = document.getElementById('vault-load-status');
  if (!_vaultHasLoaded && loadStatus && loadStatus.dataset.state === 'error') return;
  const fq = (document.getElementById('vault-archive-filter') ? document.getElementById('vault-archive-filter').value.trim().toLowerCase() : '');
  const list = (_vaultArchivesCache || []).filter(a => {
    if (!fq) return true;
    const hay = `${a.title || ''} ${a.url || ''} ${a.target || ''} ${a.text_excerpt || ''}`.toLowerCase();
    return hay.includes(fq);
  });
  document.getElementById('vault-a-count').textContent = fq ? `${list.length}/${_vaultArchivesCache.length}` : _vaultArchivesCache.length;
  box.innerHTML = list.length
    ? list.map(a => {
        const shortTarget = String(a.target || '').slice(0, 46) + (String(a.target || '').length > 46 ? '…' : '');
        const sealLabel = typeof archiveStoredSealLabel === 'function'
          ? archiveStoredSealLabel(a)
          : (a.hmac_seal ? 'HMAC présente · version inconnue' : 'HMAC absente · non vérifiée');
        return `
        <div class="result-item">
          <div class="title">${esc(a.title || a.url)}</div>
          <div class="url">${esc(a.url)}</div>
          ${a.text_excerpt ? `<div class="snippet" style="display:-webkit-box;-webkit-line-clamp:2;-webkit-box-orient:vertical;overflow:hidden;">${esc(a.text_excerpt)}</div>` : ''}
          <div class="meta">
            <span class="badge b-info" title="${esc(a.target || '')}">${esc(shortTarget)}</span>
            <span class="muted">${esc(String(a.captured_at || '').slice(0, 16))} · ${Math.round((a.size_bytes || 0) / 1024)} Ko · <code>${esc((a.sha256 || '').slice(0, 10))}…</code></span>
            <span class="badge b-info" aria-label="Scellement déclaré : ${esc(sealLabel)}; présence seule non vérifiée">${esc(sealLabel)}</span>
            <button type="button" class="sm" data-action="run-registered" data-reg="${regAction(() => openOfflineArchive(a.id, a.title || a.url || ''))}">Lire hors-ligne</button>
            <a href="/api/archives/${encodeURIComponent(a.id)}/view?mode=html" target="_blank"><button class="sec sm" type="button">HTML ↗</button></a>
            ${a.screenshot_path ? `<a href="/api/archives/${encodeURIComponent(a.id)}/view?mode=png" target="_blank"><button class="sec sm" type="button">PNG ↗</button></a>` : ''}
            <button type="button" class="sec sm" data-action="run-registered" data-reg="${regAction((el) => verifyArchiveIntegrity(a.id, el))}">Vérifier</button>
          </div>
        </div>
      `;
      }).join('')
    : '<p class="muted">Aucune page web archivée pour ce filtre.</p>';
}

async function loadVault() {
  const sequence = ++_vaultLoadSequence;
  const panel = document.getElementById('tab-vault');
  if (panel) panel.setAttribute('aria-busy', 'true');
  renderVaultLoadStatus('loading');
  if (!_vaultHasLoaded) {
    ['vault-f-count', 'vault-a-count'].forEach(id => {
      const el = document.getElementById(id);
      if (el) el.textContent = '—';
    });
  }
  const sel = document.getElementById('vault-inv-select');
  let invId = (sel && sel.value) || (typeof NAV_STATE !== 'undefined' && NAV_STATE.activeInvId) || (typeof HubState !== 'undefined' && HubState.invId) || '';
  try {
    if (sel) {
      const invs = await api('/api/investigations', {requireHttpOk: true});
      if (sequence !== _vaultLoadSequence) return false;
      if (!invs || invs.ok !== true || !Array.isArray(invs.items)) throw new Error('invalid investigations response');
      const items = invs.items || [];
      sel.innerHTML = '<option value="">Tous les dossiers</option>' +
        items.map(i => {
          const nm = String(i.name || i.target || i.id).slice(0, 48);
          return `<option value="${esc(i.id)}">${esc(nm)}</option>`;
        }).join('');
      if (invId && items.some(i => i.id === invId)) sel.value = invId;
      invId = sel.value;
    }
    const q = (document.getElementById('vault-q') ? document.getElementById('vault-q').value.trim() : '');
    const minSplit = document.getElementById('vault-min-split') ? document.getElementById('vault-min-split').value : '6';
    const tagsParam = Array.from(_vaultSelectedTags).join(',');

    const qsBase = (invId ? '&inv_id=' + encodeURIComponent(invId) : '') + (tagsParam ? '&tags=' + encodeURIComponent(tagsParam) : '');
    const [data, treeData, tagsData] = await Promise.all([
      api('/api/vault/search?q=' + encodeURIComponent(q) + '&category=' + encodeURIComponent(_vaultCat) + qsBase, {requireHttpOk: true}),
      api('/api/vault/tree?q=' + encodeURIComponent(q) + '&min_split=' + encodeURIComponent(minSplit) + '&axis=' + encodeURIComponent(_activeTreeAxis) + qsBase, {requireHttpOk: true}),
      api('/api/vault/tags' + (invId ? '?inv_id=' + encodeURIComponent(invId) : ''), {requireHttpOk: true}),
    ]);
    if (sequence !== _vaultLoadSequence) return false;
    const isRecord = value => value && typeof value === 'object' && !Array.isArray(value);
    if (!isRecord(data) || data.ok !== true || !Array.isArray(data.findings) || !Array.isArray(data.archives)
      || !isRecord(treeData) || treeData.ok === false || !Array.isArray(treeData.tree)
      || !isRecord(tagsData) || tagsData.ok !== true) {
      throw new Error('invalid vault response');
    }

    const stats = data.stats || {findings: data.findings.length, archives: data.archives.length, by_category: {}};
    const byCat = stats.by_category || {};
    renderCorrelationsBanner('vault-correlations-banner', data.correlations || []);

    // Barre bi-axiale Domaines / Types (repliée par défaut sauf si filtres actifs)
    renderBiaxialFilterBar('vault-tax-bar', tagsData, _vaultSelectedTags, 'toggleVaultTag', 'clearVaultTags');
    const taxBar = document.getElementById('vault-tax-bar');
    if (taxBar && !_vaultFacetsOpen && _vaultSelectedTags.size === 0) taxBar.style.display = 'none';
    const fcnt = document.getElementById('vault-facets-cnt');
    if (fcnt) fcnt.textContent = _vaultSelectedTags.size ? `(${_vaultSelectedTags.size})` : '';

    renderSignalBar('vault-signal-bar', treeData.stats || {});

    document.getElementById('vault-cat-bar').innerHTML = Object.keys(CAT_LABELS).map(k => {
      const cnt = k === 'all' ? stats.findings : (byCat[k] || 0);
      return `<button type="button" class="${k === _vaultCat ? '' : 'sec'} sm" data-action="run-registered" data-reg="${regAction(() => setVaultCategory(k))}">${esc(CAT_LABELS[k] || k)} (${esc(cnt)})</button>`;
    }).join('');

    const treeStats = treeData.stats || {};
    renderRecursiveTree('vault-tree-view', treeData.tree, {
      invId,
      target: treeData.target || '',
      context: 'vault',
    });

    _vaultFindingsCache = data.findings;
    document.getElementById('vault-f-count').textContent = _vaultViewMode === 'tree'
      ? (treeStats.total_findings ?? _vaultFindingsCache.length)
      : _vaultFindingsCache.length;
    renderVaultFindingsPage(true);
    setVaultViewMode(_vaultViewMode);

    _vaultArchivesCache = data.archives;
    renderVaultArchivesFiltered();
    _vaultHasLoaded = true;
    renderVaultLoadStatus('success');
    return true;
  } catch (e) {
    if (sequence !== _vaultLoadSequence) return false;
    renderVaultLoadStatus('error');
    if (!_vaultHasLoaded) markVaultInitialLoadFailed();
    return false;
  } finally {
    if (sequence === _vaultLoadSequence && panel) panel.removeAttribute('aria-busy');
  }
}

async function openOfflineArchive(archId, title) {
  const card = document.getElementById('offline-viewer-card');
  card.style.display = 'block';
  document.getElementById('offline-viewer-title').textContent = '📖 Archive hors-ligne : ' + title;
  document.getElementById('offline-viewer-html').href = '/api/archives/' + encodeURIComponent(archId) + '/view?mode=html';
  document.getElementById('offline-viewer-body').textContent = 'Chargement de l\'archive locale...';
  card.scrollIntoView({behavior: 'smooth'});
  const r = await fetch('/api/archives/' + encodeURIComponent(archId) + '/view?mode=text');
  document.getElementById('offline-viewer-body').textContent = await r.text();
}


// --- Spec V2 §2 : triage binaire strict (pending/validated/rejected) via triage_service ---
async function setTriageV2(invId, findingId, status, btn) {
  if (!findingId) { toast('⚠️ Nœud sans id'); return null; }
  if (btn && btn.classList) btn.classList.add('is-loading');
  try {
    const res = await api('/api/vault/triage/set', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({inv_id: invId, finding_id: findingId, status}),
    });
    if (res && res.ok) {
      toast(status === 'validated' ? '✓ Validé — pivots débloqués' : (status === 'rejected' ? '✕ Refusé — exclu de la file' : '⏳ En attente'));
      if (typeof renderPersonalTree === 'function') renderPersonalTree();
      if (document.getElementById('tab-vault') && document.getElementById('tab-vault').classList.contains('active')) loadVault();
      if (document.getElementById('tab-flux') && document.getElementById('tab-flux').classList.contains('active') && HubState.invId) loadFluxFeed();
    } else {
      toast('❌ ' + (res && res.error ? res.error : 'triage impossible'));
    }
    return res;
  } catch (err) {
    toast('❌ triage : ' + (err && err.message ? err.message : err));
    return null;
  } finally {
    if (btn && btn.classList) btn.classList.remove('is-loading');
  }
}
