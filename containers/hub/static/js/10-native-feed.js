// ===== BLOC 3 : ARBRE D'INFORMATION NATIF (ordonné par rareté, paginé, filtrable) =====
let _nativeMode = 'rarity';          // 'rarity' | 'source' | 'server' | 'terms'
let _nativeStatusFilter = 'pending'; // 'pending' | 'all' | 'validated' | 'rejected' | 'signal'
let _nativeFilterQ = '';
let _nativeTierLimits = {unique: 20, rare: 20, characteristic: 20, common: 20};
let _nativeSourcesLimit = 20;

function setNativeMode(mode) {
  _nativeMode = mode || 'rarity';
  document.querySelectorAll('#native-mode-bar button').forEach(b => b.classList.toggle('active', b.getAttribute('data-nmode') === _nativeMode));
  const srvBar = document.getElementById('native-server-axes');
  const termBar = document.getElementById('term-browser-bar');
  const termBox = document.getElementById('flux-term-browser');
  const feedEl = document.getElementById('flux-feed');
  const noiseEl = document.getElementById('flux-noise');
  const toolbarEl = document.getElementById('native-toolbar');
  if (srvBar) srvBar.style.display = _nativeMode === 'server' ? 'block' : 'none';
  if (termBar) termBar.style.display = _nativeMode === 'terms' ? 'block' : 'none';
  if (toolbarEl) toolbarEl.style.display = _nativeMode === 'terms' ? 'none' : 'flex';
  if (_nativeMode === 'terms') {
    if (feedEl) feedEl.style.display = 'none';
    if (noiseEl) noiseEl.style.display = 'none';
    renderTermBrowserBar();
    setTermBrowser(_termBrowserKind === 'flux' ? 'location' : _termBrowserKind);
  } else {
    if (termBox) { termBox.style.display = 'none'; termBox.innerHTML = ''; }
    if (feedEl) feedEl.style.display = '';
    if (noiseEl) noiseEl.style.display = '';
    renderFluxFeed();
  }
}

function setNativeStatusFilter(status) {
  _nativeStatusFilter = status || 'pending';
  document.querySelectorAll('#native-status-pills button').forEach(b => b.classList.toggle('active', b.getAttribute('data-nf') === _nativeStatusFilter));
  _nativeTierLimits = {unique: 20, rare: 20, characteristic: 20, common: 20};
  _nativeSourcesLimit = 20;
  renderFluxFeed();
}

function onNativeFilterInput() {
  const inp = document.getElementById('native-filter-q');
  _nativeFilterQ = inp ? inp.value.trim().toLowerCase() : '';
  _nativeTierLimits = {unique: 20, rare: 20, characteristic: 20, common: 20};
  _nativeSourcesLimit = 20;
  renderFluxFeed();
}

function nativeLoadMoreTier(tierKey) {
  _nativeTierLimits[tierKey] = (_nativeTierLimits[tierKey] || 20) + 25;
  renderFluxFeed();
}

function nativeLoadMoreSources() {
  _nativeSourcesLimit += 25;
  renderFluxFeed();
}

function _renderNativeInfoRow(c, valSet, rejSet) {
  const key = normMatchKey(c.token);
  const isVal = valSet.has(key);
  const isRej = rejSet.has(key);
  const tier = _normTier(c.tier);
  const rk = regData(c);
  const validateAction = regAction(() => triageValidate(rk));
  const rejectAction = regAction(() => triageReject(rk));
  const socialUrl = safeHttpUrl(c.socialPivot && c.socialPivot.profileUrl);
  const valListHtml = typeof renderValidatedLinksListHtml === 'function' ? renderValidatedLinksListHtml(c.matchedValidatedTokens) : '';
  const citesHtml = typeof renderLinkedCitationsHtml === 'function'
    ? renderLinkedCitationsHtml(c.linkedCitations, 3)
    : (c.citation ? `<div class="pt-card-quote">« ${esc(c.citation)} »</div>` : '');
  return `<div class="native-info-row${isVal ? ' is-val' : (isRej ? ' is-rej' : '')}">
    <div class="native-info-main">
      <div class="row" style="gap:6px; align-items:center;">
        <span class="chip-kind" data-action="set-kind" data-token="${esc(c.token)}" data-tier="${tier}" data-kind="${esc(c.kind || '')}" title="Changer le type">${esc(fluxKindLabel(c.kind))}</span>
        <strong style="font-size:0.88rem; word-break:break-word;">${esc(c.label)}</strong>
        ${socialUrl ? `<a class="lc-pivot" href="${esc(socialUrl)}" target="_blank" rel="noopener noreferrer" title="Compte pivot identifié">👤 ${esc(c.socialPivot.account || c.socialPivot.platform)} ↗</a>` : ''}
        ${c.evidence ? `<span class="badge b-ok" style="font-size:0.68rem;">★${esc(c.evidence)}</span>` : ''}
        ${isVal ? `<span class="badge b-ok" style="font-size:0.68rem;">✓ Validé</span>` : ''}
        ${isRej ? `<span class="badge b-err" style="font-size:0.68rem;">✕ Refusé</span>` : ''}
      </div>
      ${valListHtml}
      ${citesHtml}
    </div>
    <div class="native-info-acts">
      ${!isVal ? `<button type="button" class="btn-ok" style="padding:4px 9px; font-size:0.74rem;" data-action="run-registered" data-reg="${validateAction}" title="Valider et ajouter à l'Arbre Personnel">✓ Valider</button>` : ''}
      ${!isRej ? `<button type="button" class="btn-rej" style="padding:4px 9px; font-size:0.74rem;" data-action="run-registered" data-reg="${rejectAction}" title="Refuser et déplacer dans l'Arbre Refusé">✕ Refuser</button>` : ''}
      <button type="button" class="btn-ghost" data-action="pivot-info" data-token="${esc(c.token)}" data-kind="${esc(c.kind || '')}" title="Pivoter sur cette info">Pivoter</button>
      <button type="button" class="btn-ghost" data-action="filter-info" data-token="${esc(c.token)}" title="Voir les sources contenant cette info">Sources</button>
    </div>
  </div>`;
}

function renderFluxFeed() {
  const feedEl = document.getElementById('flux-feed');
  const noiseEl = document.getElementById('flux-noise');
  const miniStats = document.getElementById('flux-inv-stats-mini');
  if (!feedEl) return;
  const _snapFeed = typeof captureDomState === 'function' ? captureDomState(feedEl) : null;

  // Toujours synchroniser l'Arbre Personnel (Bloc 2) avec les dernières découvertes
  renderPersonalTree();

  const all = (HubState.feed || []).filter(_fluxCardMatchesLocalFilter);
  if (miniStats) {
    miniStats.textContent = all.length ? `${all.length} source(s) · ${_lastAggregatedInfos.length} info(s) décomposées` : '';
  }
  if (!all.length) {
    feedEl.innerHTML = `<div class="feed-empty" style="padding:32px 16px;">
      <strong>Aucune découverte dans l'Arbre Natif</strong>
      <p class="muted" style="margin:6px auto 12px; max-width:520px; font-size:0.84rem;">Ajoutez une ou plusieurs informations initiales dans le bloc 1 ci-dessus puis cliquez sur <strong>Rechercher</strong>, ou sélectionnez un dossier existant dans la colonne de gauche.</p>
      <button onclick="document.getElementById('flux-input').focus()">Saisir une information</button>
    </div>`;
    if (noiseEl) noiseEl.innerHTML = '';
    return;
  }

  const valSet = new Set(HubState.tokens.filter(t => t.mode !== 'exclude').map(t => normMatchKey(t.token)));
  const rejSet = new Set(HubState.tokens.filter(t => t.mode === 'exclude').map(t => normMatchKey(t.token)));
  const rejDomains = HubState.rejectedDomains || new Set();
  const isQuiet = lf => (lf.family || '').startsWith('family:homonym') || (lf.family || '').startsWith('family:noise');

  // Filtrage texte + statut + exclusion des refusés, puis tri prioritaire par liens validés
  const matchesQ = (txt) => !_nativeFilterQ || String(txt || '').toLowerCase().includes(_nativeFilterQ);
  const _vl = lf => (typeof countValidatedLinksForFinding === 'function' ? countValidatedLinksForFinding(lf).count : 0);
  const filteredFindings = all.filter(lf => {
    const rd = extractRootDomain(lf.url || '');
    if (_nativeStatusFilter !== 'rejected' && (lf.triage_state === 'rejected' || (rd && rejDomains.has(rd)))) return false;
    if (_nativeStatusFilter === 'signal' && isQuiet(lf)) return false;
    if (_nativeFilterQ) {
      const hay = `${lf.title || ''} ${lf.url || ''} ${lf.snippet || ''} ${lf.source || ''} ${lf.value || ''} ${(lf.display_chips || []).map(c => c.token + ' ' + c.label).join(' ')}`;
      if (!matchesQ(hay)) return false;
    }
    return true;
  }).sort((a, b) => (_vl(b) - _vl(a)) || ((b.validated_count || 0) - (a.validated_count || 0)) || ((b.confidence || 0) - (a.confidence || 0)));

  let html = '';
  if (HubState.localFilterTags.length) {
    html += `<div class="conflict-banner" style="margin:0 0 10px;">Filtre actif : ${HubState.localFilterTags.map(t => `<span class="badge b-info">${esc(t)}</span>`).join(' ')} <button class="sec sm" onclick="HubState.localFilterTags=[];renderFluxFeed()">✕ Retirer</button></div>`;
  }

  if (_nativeMode === 'rarity') {
    // Arbre d'Information Natif : ne repropose JAMAIS les informations déjà validées (sauf filtre explicite 'validated')
    const infos = _aggregateChips(filteredFindings)
      .sort((a, b) => _compareInfosByPriority(a, b, Math.max(1, filteredFindings.length)))
      .filter(c => {
        const k = normMatchKey(c.token);
        if (_nativeStatusFilter === 'validated') return valSet.has(k);
        if (_nativeStatusFilter === 'rejected') return rejSet.has(k);
        // Par défaut (pending / all / signal) : masquer ce qui est déjà validé ou refusé
        if (valSet.has(k) || rejSet.has(k)) return false;
        if (_nativeFilterQ) {
          const hay = `${c.token} ${c.label} ${c.kind} ${c.citation || ''} ${(c.sources || []).map(s => s.host + ' ' + s.url).join(' ')}`;
          if (!matchesQ(hay)) return false;
        }
        return true;
      });

    const branchesHtml = _RARITY_TIERS.map((tierObj, idx) => {
      const group = infos.filter(c => _normTier(c.tier) === tierObj.key);
      if (!group.length) return '';
      const limit = _nativeTierLimits[tierObj.key] || 20;
      const shown = group.slice(0, limit);
      const more = group.length - shown.length;
      const openByDefault = idx < 2 || !!_nativeFilterQ;
      return `<details class="native-branch tier-${tierObj.key}"${openByDefault ? ' open' : ''}>
        <summary>
          <div class="row" style="gap:8px;">
            <span class="tier-pill tier-${tierObj.key}">${tierObj.label}</span>
            <span>${group.length} information(s)</span>
            <span class="muted" style="font-weight:500; font-size:0.75rem;">— ${tierObj.desc}</span>
          </div>
          <span class="muted" style="font-size:0.74rem;">▾</span>
        </summary>
        <div class="native-branch-body">
          ${shown.map(c => _renderNativeInfoRow(c, valSet, rejSet)).join('')}
          ${more > 0 ? `<div class="load-more-bar"><button type="button" class="sec sm" data-action="run-registered" data-reg="${regAction(() => nativeLoadMoreTier(tierObj.key))}">Afficher +25 suivants (${more} restant(s))</button></div>` : ''}
        </div>
      </details>`;
    }).join('');

    html += branchesHtml || `<div class="muted" style="padding:14px 4px; font-size:0.84rem;">Aucune information ne correspond à ce filtre dans l'Arbre Natif. Essayez le filtre <strong>Tous</strong>.</div>`;

    // Sources brutes paginées en dessous (pour inspection détaillée)
    const srcShown = filteredFindings.slice(0, _nativeSourcesLimit);
    const srcMore = filteredFindings.length - srcShown.length;
    html += `<details class="native-branch" data-tree-path="native:raw-sources" style="margin-top:14px;">
      <summary>
        <div class="row" style="gap:8px;">
          <strong>Sources &amp; Résultats bruts</strong>
          <span class="badge b-info">${filteredFindings.length} résultat(s)</span>
          <span class="muted" style="font-weight:500; font-size:0.75rem;">triés par combinaisons validées puis confiance</span>
        </div>
        <span class="muted" style="font-size:0.74rem;">▾</span>
      </summary>
      <div class="native-branch-body">
        ${srcShown.map(renderFluxCard).join('')}
        ${srcMore > 0 ? `<div class="load-more-bar"><button type="button" class="sec sm" onclick="nativeLoadMoreSources()">Afficher +25 sources suivantes (${srcMore} restante(s))</button></div>` : ''}
      </div>
    </details>`;
  } else if (_nativeMode === 'source') {
    const groups = _groupBySource(filteredFindings);
    const gShown = groups.slice(0, _nativeSourcesLimit);
    const gMore = groups.length - gShown.length;
    html += gShown.map((g, i) => renderSourceCard(g.key, g.items, i < 2)).join('') +
      (gMore > 0 ? `<div class="load-more-bar"><button type="button" class="sec sm" onclick="nativeLoadMoreSources()">Afficher +25 domaines suivants (${gMore} restant(s))</button></div>` : '');
  } else if (_nativeMode === 'server') {
    const roots = (HubState.treeData && HubState.treeData.tree) || [];
    const mainRoots = roots.filter(r => _nativeStatusFilter !== 'signal' || (!String(r.key || '').startsWith('family:homonym') && !String(r.key || '').startsWith('family:noise')));
    const clusters = [];
    mainRoots.forEach(r => { if ((r.children || []).length) clusters.push(...r.children); else clusters.push(r); });
    clusters.sort((a, b) => ((b.max_confidence ?? 0) - (a.max_confidence ?? 0)) || ((b.total_leaves || 0) - (a.total_leaves || 0)));
    html += clusters.length
      ? clusters.slice(0, _nativeSourcesLimit).map(renderClusterCard).join('')
      : '<p class="muted">Aucun cluster serveur pour cet axe.</p>';
  }

  feedEl.innerHTML = html;
  if (noiseEl) noiseEl.innerHTML = '';
  if (typeof restoreDomState === 'function') restoreDomState(feedEl, _snapFeed);
}

function _fluxConfBadge(lf) {
  const pct = Math.round((lf.confidence ?? lf.anchor_score ?? 0.5) * 100);
  const cls = pct >= 85 ? 'conf-high' : (pct >= 60 ? 'conf-mid' : 'conf-low');
  return {pct, cls};
}

// Carte source propre et lisible (tags sur 1 ligne, snippet sur 2 lignes, actions hiérarchisées)
function renderFluxCard(lf) {
  const id = lf.id || '';
  const sourceUrl = safeHttpUrl(lf.url);
  const {pct, cls} = _fluxConfBadge(lf);
  const host = extractRootDomain(lf.url || '');
  const vlinks = typeof countValidatedLinksForFinding === 'function' ? countValidatedLinksForFinding(lf) : {count: 0, matchedTokens: []};
  const tagsStr = Array.isArray(lf.tags) ? lf.tags.join(' ') : (lf.tags || '');
  const isDelta = tagsStr.indexOf('qual:delta_new') >= 0;
  const validated = Math.max(lf.validated_count || 0, vlinks.count);
  const matched = lf.matched_qualifiers || [];
  const chips = lf.display_chips || [];
  const searched = new Set(HubState.tokens.filter(t => t.mode !== 'exclude').map(t => normMatchKey(t.token)));
  const rejected = new Set(HubState.tokens.filter(t => t.mode === 'exclude').map(t => normMatchKey(t.token)));
  const correlated = chips.filter(c => searched.has(normMatchKey(c.token)));
  const remaining = chips.filter(c => {
    const k = normMatchKey(c.token);
    return k && !searched.has(k) && !rejected.has(k);
  }).slice(0, 8);
  const ak = regData({url: lf.url || '', title: lf.title || '', invId: lf.inv_id || HubState.invId, target: lf.target || HubState.invTarget});
  const pk = regData(lf.value || lf.url || lf.title || '');
  const ok = regData({id: lf.archive_id || '', title: lf.title || lf.url || ''});
  const isDoc = lf.category === 'document' || /\.pdf($|\?)/i.test(lf.url || '');
  const ek = regData({url: lf.url || '', title: lf.title || '', value: lf.value || '', host, invId: lf.inv_id || HubState.invId, target: lf.target || HubState.invTarget, tokens: chips.slice(0, 8).map(c => c.token)});
  const corrBadges = [
    ...matched.map(m => `<span class="badge b-ok">✓ ${esc(m)}</span>`),
    ...correlated.map(c => `<span class="badge b-ok">✓ ${esc(c.label || c.token)}</span>`),
  ].join('');
  const remainingHtml = remaining.map(c => renderInfoChip(Object.assign({count: 1}, c))).join('');
  return `<div class="src-card ${HubState.selectedCardId === id ? 'kbd-focus' : ''}" data-card-id="${esc(id)}" data-action="select-card">
    <div class="src-title-row">
      <span class="src-title" style="flex:1; min-width:0;">${sourceUrl ? `<a href="${esc(sourceUrl)}" target="_blank" rel="noopener noreferrer">${esc(lf.title || lf.url)}</a>` : esc(lf.title || lf.value || '—')}</span>
      <span class="conf-badge ${cls}" title="Confiance C(v)">${pct}%</span>
    </div>
    ${lf.url
      ? `<div class="src-sub" style="overflow:hidden; text-overflow:ellipsis; white-space:nowrap;">${sourceUrl ? `<a href="${esc(sourceUrl)}" target="_blank" rel="noopener noreferrer">${esc(host || lf.url)} ↗</a>` : `<span>${esc(lf.url)}</span>`}${lf.engine || lf.source ? ' · ' + esc(lf.engine || lf.source) : ''}${lf.observed_at ? ' · ' + esc(String(lf.observed_at).slice(0, 16)) : ''}</div>`
      : `<div class="src-sub">${esc(lf.value || '')}</div>`}
    ${lf.snippet ? `<div class="src-snippet">${esc(lf.snippet)}</div>` : ''}
    ${(corrBadges || validated >= 2 || isDelta) ? `<div class="corr-row">${corrBadges}${validated >= 2 ? `<span class="corr-badge" style="margin-top:0;">✓ ${validated} combinées</span>` : ''}${isDelta ? `<span class="delta-badge" style="margin-top:0;">Nouveau</span>` : ''}</div>` : ''}
    ${remainingHtml ? `<div class="micro-tags">${remainingHtml}${chips.length > remaining.length + correlated.length ? `<span class="muted" style="font-size:0.72rem; align-self:center;">+${chips.length - remaining.length - correlated.length}</span>` : ''}</div>` : ''}
    <div class="src-actions">
      <button type="button" class="btn-ghost" data-action="pivot-branch" data-reg="${pk}">Pivoter</button>
      <button type="button" class="btn-rej" style="padding:3px 8px; font-size:0.74rem;" data-action="refuse-card" data-reg="${pk}">✕ Rejeter</button>
      ${lf.archive_id ? `<button type="button" class="btn-ok" style="padding:3px 8px; font-size:0.74rem;" data-action="offline" data-reg="${ok}">Lire hors-ligne</button>` : (sourceUrl ? `<button type="button" class="btn-ghost" data-action="archive" data-reg="${ak}">Archiver</button>` : '')}
      ${sourceUrl ? `<button type="button" class="btn-ghost" data-action="webcheck" data-reg="${ak}">Web-Check</button>` : ''}
      ${sourceUrl ? `<button type="button" class="btn-ghost" data-action="png" data-reg="${ak}">PNG</button>` : ''}
      ${isDoc && sourceUrl ? `<button type="button" class="btn-ghost" data-action="forensics" data-reg="${ak}">Forensics</button>` : ''}
      <button type="button" class="btn-ghost" data-action="enrich-result" data-reg="${ek}">Enrichir</button>
      <button type="button" class="btn-ghost" data-action="inspect" data-card-id="${esc(id)}" style="margin-left:auto;">Inspecter ↗</button>
    </div>
  </div>`;
}

function renderFluxRails(portrait, tagsData) {
  const keysEl = document.getElementById('flux-keys');
  const uk = (portrait && portrait.unique_keys) || {};
  const keyVals = [
    ...(uk.emails || []).slice(0, 4).map(v => ['✉️', v]),
    ...(uk.phones || []).slice(0, 2).map(v => ['📞', v]),
    ...(uk.domains || []).slice(0, 3).map(v => ['🌐', v]),
    ...(uk.ssh_keys || []).slice(0, 2).map(v => ['🔐', v.slice(0, 24) + '…']),
    ...(uk.pgp_keys || []).slice(0, 2).map(v => ['🗝️', v.slice(0, 20) + '…']),
  ];
  if (keysEl) {
    keysEl.innerHTML = keyVals.length
      ? keyVals.map(([ic, v]) => `<button type="button" class="micro-tag tier-unique" data-action="add-token" data-token="${esc(v)}" data-tier="unique" title="Ajouter à la barre">${ic} ${esc(v)}</button>`).join('')
      : '<span class="muted" style="font-size:0.76rem;">Aucune clé unique.</span>';
  }
  const tagsEl = document.getElementById('flux-top-tags');
  if (tagsEl && tagsData) {
    const labels = (tagsData.labels && tagsData.labels.types) || {};
    const top = Object.entries(tagsData.by_type || {}).slice(0, 8);
    const topArt = Object.entries(tagsData.by_art || {}).slice(0, 3);
    const artLabels = (tagsData.labels && tagsData.labels.arts) || {};
    tagsEl.innerHTML = (top.length || topArt.length)
      ? [...top.map(([k, n]) => ({k, n, l: labels[k] || k})), ...topArt.map(([k, n]) => ({k, n, l: artLabels[k] || k}))]
          .map(x => `<button type="button" class="micro-tag" data-action="add-token" data-token="${esc(x.k)}" data-tier="characteristic" title="${esc(x.n)} source(s) — ajouter à la barre">${esc(x.l)} <span style="opacity:.6;">${esc(x.n)}</span></button>`).join('')
      : '<span class="muted" style="font-size:0.76rem;">—</span>';
  }
}

function renderFluxOpsec(h) {
  const el = document.getElementById('flux-opsec');
  if (!el || !h || !h.services) return;
  const s = h.services;
  const sent = s.sentinel || {};
  const vpnUp = (sent.interfaces || []).length > 0;
  const ks = sent.killswitch && sent.killswitch.active;
  const ip = sent.public_ip ? sent.public_ip.ip : 'Inconnue';
  const microUp = [s.socmint && s.socmint.up, s.renderer && s.renderer.up, s.forensics && s.forensics.up, s.tor && s.tor.up].filter(Boolean).length;
  el.innerHTML = `<h4>État VPN / OpSec</h4>
    <div class="row" style="gap:6px; flex-wrap:wrap;">
      <span class="pill"><span class="dot ${vpnUp ? 'ok' : 'err'}"></span> VPN ${vpnUp ? 'ACTIF' : 'OFF'}</span>
      <span class="pill"><span class="dot ${ks ? 'ok' : 'err'}"></span> Kill Switch ${ks ? 'ON' : 'OFF'}</span>
      <span class="pill">${esc(ip)}</span>
      <span class="pill"><span class="dot ${microUp === 4 ? 'ok' : 'warn'}"></span> Micro-services ${microUp}/4</span>
    </div>
    ${vpnUp ? '' : '<div class="muted" style="margin-top:6px; font-size:0.74rem;">Aucun tunnel : lancez l\'Auto-VPN avant toute investigation sensible.</div>'}`;
}

function fluxNotifyNew(n, via) {
  if (!n) return;
  HubState.pendingNewCount += n;
  const b = document.getElementById('flux-new-banner');
  if (b) {
    b.style.display = 'block';
    b.textContent = `↑ ${HubState.pendingNewCount} nouvelle(s) source(s) découverte(s) ${via || ''} — cliquer pour intégrer`;
  }
}

function hideNewBanner() {
  HubState.pendingNewCount = 0;
  const b = document.getElementById('flux-new-banner');
  if (b) { b.style.display = 'none'; b.textContent = ''; }
}

async function fluxConsumeNew() {
  hideNewBanner();
  await loadFluxFeed();
  const cards = document.querySelectorAll('#flux-feed .src-card');
  cards.forEach((c, i) => { if (i < 8) { c.classList.add('flash'); setTimeout(() => c.classList.remove('flash'), 1700); } });
}

async function fluxWatchTick(force) {
  if (!document.body.classList.contains('view-flux') || !HubState.invId) return;
  try {
    const res = await api('/api/vault/tree?inv_id=' + encodeURIComponent(HubState.invId) + '&axis=identity');
    const total = (res.stats && res.stats.total_findings) || 0;
    if (HubState.lastTotalFindings && total > HubState.lastTotalFindings) {
      fluxNotifyNew(total - HubState.lastTotalFindings, '(enrichissement arrière-plan)');
    }
    HubState.lastTotalFindings = total || HubState.lastTotalFindings;
  } catch (e) {}
}

