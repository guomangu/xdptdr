// --- Navigateur « Organiser par : » adossé aux catégories de termes auto-enrichies (Spec 06) ---
const _TERM_GROUPS = [
  ['flux', '📋 Flux'],
  ['location', '📍 Lieux & zones'],
  ['postal_code', '🏷️ Codes postaux'],
  ['role', '💼 Métiers'],
  ['year', '📅 Années'],
  ['name', '👤 Noms'],
];
const _TERM_KIND_LABEL = {location: '📍 Lieux & zones', postal_code: '🏷️ Codes postaux', role: '💼 Métiers', year: '📅 Années', name: '👤 Noms (nom+prénom)'};
let _termBrowserKind = 'flux';

function renderTermBrowserBar() {
  const el = document.getElementById('term-browser-bar');
  if (!el) return;
  el.innerHTML = `<div class="row" style="gap:8px; align-items:center; flex-wrap:wrap;">
    <span class="muted" style="font-size:0.76rem; font-weight:700;">Organiser par :</span>
    <div class="axis-seg">${_TERM_GROUPS.map(([k, l]) => `<button type="button" class="${_termBrowserKind === k ? 'active' : ''}" data-action="run-registered" data-reg="${regAction(() => setTermBrowser(k))}">${esc(l)}</button>`).join('')}</div>
  </div>`;
}

async function setTermBrowser(kind) {
  _termBrowserKind = kind || 'flux';
  renderTermBrowserBar();
  const browser = document.getElementById('flux-term-browser');
  const feed = document.getElementById('flux-feed');
  const noise = document.getElementById('flux-noise');
  if (_termBrowserKind === 'flux') {
    if (browser) { browser.style.display = 'none'; browser.innerHTML = ''; }
    if (feed) feed.style.display = '';
    if (noise) noise.style.display = '';
    return;
  }
  if (!HubState.invId) { toast('Ouvrez d\'abord un dossier pour voir ses termes enrichis.'); _termBrowserKind = 'flux'; renderTermBrowserBar(); return; }
  if (feed) feed.style.display = 'none';
  if (noise) noise.style.display = 'none';
  if (browser) { browser.style.display = 'block'; browser.innerHTML = '<p class="muted">Chargement des termes du dossier…</p>'; }
  try {
    const res = await api('/api/terms?inv_id=' + encodeURIComponent(HubState.invId));
    const groups = res.groups || {};
    const kindSel = _termBrowserKind;
    const items = groups[kindSel] || [];
    if (!browser) return;
    if (!items.length) {
      const all = Object.entries(groups).filter(([, v]) => v.length);
      browser.innerHTML = `<p class="muted">Aucun terme « ${esc(_TERM_KIND_LABEL[kindSel] || kindSel)} » détecté dans ce dossier pour le moment.</p>` +
        (all.length ? `<p class="muted" style="font-size:0.78rem;">Catégories disponibles : ${all.map(([k, v]) => `<button type="button" class="hint-pill" data-action="run-registered" data-reg="${regAction(() => setTermBrowser(k))}">${esc(_TERM_KIND_LABEL[k] || k)} (${esc(v.length)})</button>`).join(' ')}</p>` : '');
      return;
    }
    browser.innerHTML = `<div class="term-group">
      <h5>${esc(_TERM_KIND_LABEL[kindSel] || kindSel)} <span class="cnt">— ${items.length} terme(s) auto-enrichi(s), triés par fréquence puis preuve ; clic = ajouter à la recherche + confirmer</span></h5>
      <div>${items.map(t => {
        const rk = regData({term: t.term, kind: t.kind, label: t.label, expansion: (t.expansions || [])[0] || ''});
        return `<button type="button" class="term-chip" data-action="term-pick" data-reg="${rk}" title="${esc(t.label)} — cliquer : ajouter à la barre Token-Chip et confirmer (preuve +1)">
          ${esc(t.label)} <span class="n">×${esc(t.count)}</span>
          ${(t.expansions && t.expansions.length) ? `<span class="exp">${esc(t.expansions.slice(0, 3).map(e => '→ ' + e).join(' '))}</span>` : ''}
          ${t.evidence ? `<span class="ev">★${esc(t.evidence)}</span>` : ''}
        </button>`;
      }).join('')}</div>
    </div>`;
  } catch (e) {
    if (browser) browser.innerHTML = '<p class="muted">Termes indisponibles.</p>';
  }
}

function fluxRefresh() {
  loadRailDossiers();
  renderTermBrowserBar();
  if (_termBrowserKind !== 'flux') { setTermBrowser(_termBrowserKind); return; }
  if (HubState.invId) loadFluxFeed();
  else renderFluxEmpty();
}

function renderFluxEmpty() {
  const el = document.getElementById('flux-feed');
  if (!el) return;
  el.innerHTML = `<div class="feed-empty">
    <span class="big">🔍</span>
    <strong>Votre première recherche</strong><br>
    <div style="max-width:600px; margin:10px auto 14px; text-align:left; font-size:0.88rem;" class="muted">
      <div style="margin-bottom:6px;"><strong style="color:var(--text);">①</strong> Saisissez un nom ou un indice connu, par exemple <code>Aster Example</code> ou <code>contact@example.invalid</code>. Les propositions de saisie se parcourent avec ↑/↓ puis Entrée.</div>
      <div style="margin-bottom:6px;"><strong style="color:var(--text);">②</strong> Cliquez sur <em>Rechercher</em>. Le résumé indique l’état des sources et précise si des enrichissements sont encore en cours ou incomplets.</div>
      <div><strong style="color:var(--text);">③</strong> Ouvrez la source d’une piste avant de la garder ou de la refuser. Un nom visible dans une page ne prouve pas qu’elle concerne la personne recherchée. Sauvegardez le dossier pour le reprendre plus tard.</div>
    </div>
    <button onclick="document.getElementById('flux-input').focus()">✏️ Commencer à taper</button>
  </div>`;
  document.getElementById('flux-noise').innerHTML = '';
}

function fluxSkeletons() {
  const el = document.getElementById('flux-feed');
  if (!el) return;
  el.innerHTML = [0, 1, 2].map(() => `<div class="skeleton-card">
    <div style="display:flex; gap:10px; align-items:center; margin-bottom:10px;">
      <div class="skeleton" style="width:40px; height:40px; border-radius:50%;"></div>
      <div style="flex:1;"><div class="skeleton" style="height:14px; width:55%; margin-bottom:6px;"></div>
      <div class="skeleton" style="height:12px; width:44px;"></div></div>
    </div>
    <div class="skeleton" style="height:12px; width:92%; margin-bottom:6px;"></div>
    <div class="skeleton" style="height:12px; width:70%;"></div>
  </div>`).join('');
}

// ===== Page Investigation : helpers, rareté, regroupement par source, statut recherche =====
let _clusterAxis = 'source';
let _acIndex = -1;

async function setClusterAxis(axis) {
  _clusterAxis = axis || 'source';
  document.querySelectorAll('#flux-axis-bar button').forEach(b => b.classList.toggle('active', b.getAttribute('data-axis') === _clusterAxis));
  await loadFluxFeed();
}

// Navigation clavier dans l'autocomplétion de la barre de recherche
function fluxAcNav(dir) {
  const box = document.getElementById('flux-autocomplete');
  if (!box || box.style.display !== 'block') return;
  const items = Array.from(box.querySelectorAll('.ac-item'));
  if (!items.length) return;
  _acIndex = Math.min(items.length - 1, Math.max(0, _acIndex + dir));
  items.forEach((it, i) => {
    const active = i === _acIndex;
    it.classList.toggle('ac-active', active);
    it.setAttribute('aria-selected', String(active));
  });
  const t = items[_acIndex] && items[_acIndex].getAttribute('data-term');
  if (t) {
    const inp = document.getElementById('flux-input');
    if (inp) {
      inp.setAttribute('aria-activedescendant', items[_acIndex].id);
      const parts = inp.value.trim().split(/\s+/);
      parts[parts.length - 1] = t;
      inp.value = parts.join(' ') + ' ';
    }
  }
}

function fluxInputEnter() {
  const box = document.getElementById('flux-autocomplete');
  if (box && box.style.display === 'block' && _acIndex >= 0) {
    const it = box.querySelectorAll('.ac-item')[_acIndex];
    const t = it && it.getAttribute('data-term');
    if (t) { fluxPickSuggestion(t); return; }
  }
  fluxAddInputToken();
}

// Pivot sur UNE seule information : elle est ajoutée aux informations recherchées, puis recherchée (priorité manuelle)
async function fluxPivotInfo(token, kind) {
  token = String(token || '').trim();
  if (!token) return;
  if (HubState.searchRunning) {
    toast('Une recherche est déjà en cours (1 max à la fois) — elle est affichée dans la bannière en haut de page.');
    renderSearchStatus();
    window.scrollTo({top: 0, behavior: 'smooth'});
    return;
  }
  fluxAddToken(token, 'rare', kind || fluxInferKind(token), null, true);
  fluxConfirmTerm(token, '', kind || '', '');
  toast(`Pivot sur « ${token} » — information ajoutée aux recherchées.`);
  await fluxComplete();
}


// ---- Regroupement par SOURCE (domaine racine eTLD+1, jamais sous-domaine) ----
function _sourceKey(lf) {
  const rd = extractRootDomain(lf.url || '');
  if (rd) return rd;
  const m = String(Array.isArray(lf.tags) ? lf.tags.join(' ') : (lf.tags || '')).match(/domain:([a-z0-9._-]+)/i);
  if (m) return extractRootDomain(m[1]) || m[1];
  return String(lf.source || 'hub').toLowerCase();
}
function _sourceIcon(key) {
  const k = String(key || '').toLowerCase();
  if (k.includes('facebook')) return '📘';
  if (k.includes('linkedin')) return '💼';
  if (k.includes('github')) return '🐙';
  if (k.includes('twitter') || k.includes('x.com')) return '🐦';
  if (k.includes('instagram')) return '📸';
  if (k.includes('reddit')) return '🤖';
  if (k.includes('youtube')) return '📺';
  if (k.includes('telegram') || k.includes('t.me')) return '✈️';
  return _SRC_AVATAR[Object.keys(_SRC_AVATAR).find(x => k.includes(x))] || '🌐';
}
function _groupBySource(items) {
  const groups = new Map();
  (items || []).forEach(lf => {
    const k = _sourceKey(lf);
    if (!groups.has(k)) groups.set(k, []);
    groups.get(k).push(lf);
  });
  const _vl = lf => (typeof countValidatedLinksForFinding === 'function' ? countValidatedLinksForFinding(lf).count : 0);
  return Array.from(groups.entries()).map(([key, its]) => {
    const sorted = its.slice().sort((a, b) => (_vl(b) - _vl(a)) || ((b.validated_count || 0) - (a.validated_count || 0)) || ((b.confidence || 0) - (a.confidence || 0)));
    return {key, items: sorted, best: sorted[0], maxLinks: _vl(sorted[0])};
  }).sort((a, b) => (b.maxLinks - a.maxLinks) || ((b.best.validated_count || 0) - (a.best.validated_count || 0)) || ((b.best.confidence || 0) - (a.best.confidence || 0)) || (b.items.length - a.items.length));
}
function renderSourceCard(key, items, open) {
  const icon = _sourceIcon(key);
  const best = items.reduce((a, b) => (((b.validated_count || 0) - (a.validated_count || 0)) || ((b.confidence || 0) - (a.confidence || 0))) >= 0 ? b : a, items[0] || {});
  const bestValRaw = Number(best.validated_count);
  const bestVal = Number.isFinite(bestValRaw) ? Math.max(0, bestValRaw) : 0;
  const bestConf = Math.round((best.confidence ?? best.anchor_score ?? 0) * 100);
  const confCls = bestConf >= 85 ? 'conf-high' : (bestConf >= 60 ? 'conf-mid' : 'conf-low');
  return `<details class="cluster-card source-card"${open ? ' open' : ''}>
    <summary class="cluster-hdr">
      <span class="src-avatar">${icon}</span>
      <strong class="cluster-label">${esc(key)}</strong>
      <span class="badge b-info">${items.length} résultat(s)</span>
      ${bestVal >= 2 ? `<span class="corr-badge" title="Quantité de combinaisons d'informations validées de la recherche — ordre d'affichage">✓ ${bestVal} infos validées combinées</span>` : ''}
      <span class="conf-badge ${confCls}" title="Confiance du meilleur résultat">🎯 ${bestConf}%</span>
      <span class="tree-caret">▸</span>
    </summary>
    <div class="source-results">${items.map(renderFluxCard).join('')}</div>
  </details>`;
}
function renderClusterCard(node) {
  const leaves = _walkLeaves(node).filter(_fluxCardMatchesLocalFilter);
  const total = leaves.length || 1;
  const chips = _aggregateChips(leaves).sort((a, b) => _rarityScore(b, total) - _rarityScore(a, total)).slice(0, 24);
  const confPct = Math.round((node.max_confidence ?? 0) * 100);
  const confCls = confPct >= 85 ? 'conf-high' : (confPct >= 60 ? 'conf-mid' : 'conf-low');
  const chanceRaw = Number(node.chance_pct);
  const chance = (node.chance_pct !== undefined && node.chance_pct !== null && Number.isFinite(chanceRaw))
    ? `<span class="badge b-info" title="Chance cible estimée">🎯 ${Math.min(100, Math.max(0, chanceRaw))}%</span>`
    : `<span class="conf-badge ${confCls}">🎯 ${confPct}%</span>`;
  const rel = node.reliability;
  const reliabilityRaw = Number(rel && rel.reliability_pct);
  const reliabilityPct = Number.isFinite(reliabilityRaw) ? Math.min(100, Math.max(0, reliabilityRaw)) : null;
  return `<div class="cluster-card">
    <div class="cluster-hdr">
      <span class="cluster-lvl">${esc(node.level_label || node.node_type || 'cluster')}</span>
      <strong class="cluster-label">${esc(node.label || 'Cluster')}</strong>
      <span class="badge b-info">${esc(node.total_leaves || leaves.length)} source(s)</span>
      ${chance}
      ${reliabilityPct !== null ? `<span class="badge b-ok" title="Fiabilité de la chaîne tags → sources → profil">🔗 ${reliabilityPct}%</span>` : ''}
    </div>
    ${chips.length ? `<div class="micro-tags cluster-infos" title="Informations extraites et croisées de ce cluster — triées par rareté">${chips.map(renderInfoChip).join('')}</div>` : '<div class="muted" style="font-size:0.76rem;">Aucune information décomposée dans ce cluster.</div>'}
    ${leaves.length ? `<details class="cluster-sources"><summary>📄 ${leaves.length} source(s) de ce cluster</summary>${leaves.slice(0, 40).map(renderFluxCard).join('')}</details>` : ''}
  </div>`;
}

async function loadFluxFeed() {
  if (!HubState.invId) { renderFluxEmpty(); return; }
  fluxSkeletons();
  try {
    const inv = HubState.invId;
    const [search, treeData, tagsData, portrait, conflicts, terms] = await Promise.all([
      api('/api/vault/search?inv_id=' + encodeURIComponent(inv)),
      api('/api/vault/tree?inv_id=' + encodeURIComponent(inv) + '&axis=' + encodeURIComponent(_clusterAxis === 'source' ? 'identity' : _clusterAxis)),
      api('/api/vault/tags?inv_id=' + encodeURIComponent(inv)),
      api('/api/investigations/' + encodeURIComponent(inv) + '/portrait'),
      api('/api/vault/conflicts?inv_id=' + encodeURIComponent(inv)),
      api('/api/terms?inv_id=' + encodeURIComponent(inv)),
    ]);
    // Ordre des résultats = quantité de combinaisons d'informations validées de la recherche, puis confiance
    HubState.feed = (search.findings || []).slice().sort((a, b) =>
      ((b.validated_count || 0) - (a.validated_count || 0)) || ((b.confidence || 0) - (a.confidence || 0)));
    HubState.treeData = treeData;
    HubState.termGroups = (terms && terms.groups) || {};
    HubState.lastTotalFindings = (treeData.stats && treeData.stats.total_findings) || HubState.feed.length;
    renderFluxSignal(treeData.stats || {});
    renderFluxConflicts(conflicts.conflicts || []);
    renderFluxRarity(HubState.feed);
    renderFluxFeed();
    renderFluxRails(portrait, tagsData);
  } catch (e) {
    const el = document.getElementById('flux-feed');
    if (el) el.innerHTML = '<div class="feed-empty"><span class="big">⚠️</span>Impossible de charger les résultats — <button class="sec sm" onclick="loadFluxFeed()">Réessayer</button></div>';
  }
}

function renderFluxSignal(stats) {
  renderSignalBar('flux-signal', stats);
  // Chaîne de fiabilité quantifiée : tags -> sources -> profils -> résultats
  const rel = stats.reliability;
  const sourcesTotal = Number(rel && rel.sources_total);
  if (rel && Number.isFinite(sourcesTotal) && sourcesTotal > 0) {
    const el = document.getElementById('flux-signal');
    if (el) {
      const reliabilityRaw = Number(rel.reliability_pct);
      const reliabilityPct = Number.isFinite(reliabilityRaw) ? Math.min(100, Math.max(0, reliabilityRaw)) : 0;
      const col = reliabilityPct >= 75 ? 'var(--ok)' : (reliabilityPct >= 45 ? 'var(--warn)' : 'var(--muted)');
      const corroborated = Number.isFinite(Number(rel.sources_corroborated)) ? Math.max(0, Number(rel.sources_corroborated)) : 0;
      const validatedSum = Number.isFinite(Number(rel.validated_sum)) ? Math.max(0, Number(rel.validated_sum)) : 0;
      const tagsSum = Number.isFinite(Number(rel.tags_sum)) ? Math.max(0, Number(rel.tags_sum)) : 0;
      el.insertAdjacentHTML('beforeend', `<div class="row" style="gap:8px; margin-top:6px; font-size:0.76rem; flex-wrap:wrap;">
        <span class="badge b-info" title="Fiabilité globale de la chaîne tags -> sources -> profils">🔗 Chaîne : <strong style="color:${col};">${reliabilityPct}%</strong></span>
        <span class="muted">${sourcesTotal} sources · ${corroborated} corroborées · ${validatedSum} tags validés · ${tagsSum} tags</span>
      </div>`);
    }
  }
}

function renderFluxConflicts(conflicts) {
  const el = document.getElementById('flux-conflicts');
  if (!el) return;
  const active = (conflicts || []).filter(c => !c.resolved);
  if (!active.length) { el.innerHTML = ''; return; }
  el.innerHTML = active.slice(0, 3).map(c => {
    const conflict = {invId: HubState.invId, src: c.src_finding_id || c.src_id, dst: c.dst_finding_id || c.dst_id};
    const confirmAction = regAction(() => fluxResolveConflict({...conflict, action: 'confirm_homonym'}));
    const mergeAction = regAction(() => fluxResolveConflict({...conflict, action: 'force_merge'}));
    return `<div class="conflict-banner">⚖️ <strong>CONFLICTS_WITH</strong> <span class="muted">${esc(c.evidence || c.relation_type || '')}</span>
      <button type="button" class="sm" data-action="run-registered" data-reg="${confirmAction}">✅ Confirmer homonyme distinct</button>
      <button type="button" class="sec sm" data-action="run-registered" data-reg="${mergeAction}">🔗 Fusionner quand même</button>
    </div>`;
  }).join('');
}

async function fluxResolveConflict(d) {
  if (!d || !d.src) return;
  const res = await api('/api/vault/conflict/resolve', {
    method: 'POST', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({inv_id: d.invId, src_id: d.src, dst_id: d.dst, action: d.action})
  });
  if (res.ok) { toast('Arbitrage enregistré.'); loadFluxFeed(); }
  else toast(res.error || 'Échec de l\'arbitrage.');
}

function _fluxCardMatchesLocalFilter(lf) {
  if (!HubState.localFilterTags.length) return true;
  const hay = ((lf.tags || '') + ' ' + (lf.title || '') + ' ' + (lf.value || '') + ' ' + (lf.url || '') + ' ' + (lf.snippet || '') + ' ' +
    (lf.display_chips || []).map(c => c.token).join(' ')).toLowerCase();
  return HubState.localFilterTags.every(t => hay.indexOf(String(t).toLowerCase()) >= 0);
}

// Un résultat est « validé » s'il corrobore la recherche : infos validées combinées, termes corrélés, ou info recherchée retrouvée
function isValidatedResult(lf) {
  if ((lf.validated_count || 0) > 0) return true;
  if ((lf.matched_qualifiers || []).length > 0) return true;
  const fam = lf.family || '';
  if (fam === 'family:direct') return true;
  const searched = new Set(HubState.tokens.filter(t => t.mode !== 'exclude').map(t => t.token.toLowerCase()));
  if (searched.size && (lf.display_chips || []).some(c => searched.has(String(c.token || '').toLowerCase()))) return true;
  return false;
}

// Cluster « Profil » : tous les résultats validés, consultables et exportables
// Ordre de rareté des informations : unique > rare > characteristic/ère > commun,
// puis priorité de type (SIREN/SIRET > UID > e-mail > … > nom > date > âge/lieu > métier > terme)
const _KIND_PRIO = {siren: 0, siret: 0, uid: 1, archive: 2, email: 3, phone: 4, handle: 5, domain: 6, ip: 7, person: 10, name: 10, date: 12, era: 13, postal: 14, location: 15, role: 16, art: 17, vitality: 18, type: 18, keyword: 20};
function _infoSortKey(c) {
  const tierW = {unique: 0, rare: 1, characteristic: 2, era: 2, common: 3}[c.tier] ?? 3;
  return tierW * 100 + (_KIND_PRIO[c.kind] ?? 19) * 10 - Math.min(c.count || 1, 9) - (c.evidence || 0);
}

// Arborescence du profil : le profil n'est que l'information PARENT ULTIME de toutes les autres
function renderProfilTree(items) {
  const evid = {};
  Object.values(HubState.termGroups || {}).forEach(arr => (arr || []).forEach(t => { evid[String(t.term || '').toLowerCase()] = t.evidence || 0; }));
  const infos = _aggregateChips(items).map(c => { c.evidence = evid[String(c.token).toLowerCase()] || 0; return c; });
  const searched = HubState.tokens.filter(t => t.mode !== 'exclude');
  let parent = searched.find(t => t.kind === 'person' || t.kind === 'name' || t.kind === 'handle')
    || infos.find(c => c.kind === 'person' || c.kind === 'name')
    || null;
  if (!parent) {
    const dom = HubState.treeData && HubState.treeData.stats && HubState.treeData.stats.dominant_profile;
    if (dom && dom.label) parent = {token: String(dom.label), label: String(dom.label), kind: 'person', tier: 'rare', count: items.length, sources: []};
  }
  if (!parent) parent = {token: HubState.invTarget || 'Profil', label: HubState.invTarget || 'Profil', kind: 'person', tier: 'rare', count: items.length, sources: []};
  const parentInfo = infos.find(c => String(c.token).toLowerCase() === String(parent.token).toLowerCase());
  if (parentInfo) { parent.count = parentInfo.count; parent.sources = parentInfo.sources; if (parentInfo.tier) parent.tier = parentInfo.tier; }
  const children = infos
    .filter(c => String(c.token).toLowerCase() !== String(parent.token).toLowerCase())
    .sort((a, b) => _infoSortKey(a) - _infoSortKey(b)); // du PLUS rare au moins rare
  const rowHtml = (c, isParent) => `<div class="info-row tier-${esc(c.tier)}${isParent ? ' info-parent' : ''}" data-action="filter-info" data-token="${esc(c.token)}"
    title="Clic : agréger les résultats contenant cette information · clic sur le type : changer le type · 🔀 pivoter · − rejeter">
    <span class="info-caret">${isParent ? '👤' : '└─'}</span>
    <span class="tag-kind" data-action="set-kind" data-token="${esc(c.token)}" data-tier="${esc(c.tier)}" data-kind="${esc(c.kind || '')}" title="Changer le type de cette information">${esc(fluxKindLabel(c.kind))}</span>
    <strong>${esc(c.icon || '🔎')} ${esc(c.label)}</strong>
    <span class="cnt">×${esc(c.count)}</span>${c.evidence ? ` <span class="ev">★${esc(c.evidence)}</span>` : ''}
    ${_infoSourcesHtml(c)}
    <span class="tag-act ok" data-action="pivot-info" data-token="${esc(c.token)}" data-kind="${esc(c.kind || '')}" title="Pivoter sur CETTE information seule (ajoutée aux recherchées)">🔀</span>
    <span class="tag-act" data-action="refuse-token" data-token="${esc(c.token)}" data-kind="${esc(c.kind || '')}" title="Rejeter cette information">−</span>
  </div>`;
  return `<div class="profil-tree">
    <div class="feed-section-title">🌳 Arborescence du profil — parent ultime 👤 ${esc(parent.label)}, enfants classés du PLUS RARE au moins rare (clic sur une info = agréger les résultats qui la contiennent)</div>
    ${rowHtml(parent, true)}
    ${children.slice(0, 80).map(c => rowHtml(c, false)).join('')}
    ${children.length > 80 ? `<div class="muted" style="font-size:0.76rem; padding:2px 0 6px 18px;">… et ${children.length - 80} autres informations</div>` : ''}
  </div>`;
}

// Clic sur une information = agrégateur : on n'affiche plus que les résultats qui la contiennent
function fluxFilterInfo(token) {
  const lt = String(token || '').toLowerCase();
  if (!lt) return;
  if (HubState.localFilterTags.length === 1 && HubState.localFilterTags[0] === lt) {
    HubState.localFilterTags = [];
  } else {
    HubState.localFilterTags = [lt];
  }
  renderFluxFeed();
  const feed = document.getElementById('flux-feed');
  if (feed) feed.scrollIntoView({behavior: 'smooth', block: 'start'});
  toast(HubState.localFilterTags.length ? `Agrégation sur l'information « ${token} » — résultats filtrés.` : 'Filtre retiré — tous les résultats réaffichés.');
}

// Cluster « Profil » : arborescence d'informations + tous les résultats validés consultables + export
function renderProfilCluster(items) {
  const totalVal = items.reduce((n, x) => n + (x.validated_count || 0), 0);
  const invId = HubState.invId || '';
  return `<div class="cluster-card profil-card">
    <div class="cluster-hdr">
      <span class="src-avatar">👤</span>
      <strong class="cluster-label">Profil — résultats validés</strong>
      <span class="badge b-ok">${items.length} résultat(s)</span>
      ${totalVal > 0 ? `<span class="corr-badge" title="Somme des combinaisons d'informations validées">✓ ${totalVal} infos validées combinées</span>` : ''}
      <button type="button" class="sec sm" data-action="export-validated" title="Exporter les résultats validés du profil (JSON)">📥 Exporter JSON</button>
      ${invId ? `<a class="sec sm" href="/api/investigations/${encodeURIComponent(invId)}/export?format=json" title="Export scellé HMAC-SHA256 du dossier complet (JSON)">📄 Dossier JSON</a>
      <a class="sec sm" href="/api/investigations/${encodeURIComponent(invId)}/export?format=md" title="Rapport Markdown scellé du dossier">📝 Rapport MD</a>` : ''}
    </div>
    ${renderProfilTree(items)}
    <details class="cluster-sources" open><summary>📄 ${items.length} résultat(s) validé(s) du profil — consultables</summary>
      <div class="source-results">${items.map(renderFluxCard).join('')}</div>
    </details>
  </div>`;
}

// Export client-side des résultats validés du profil (JSON téléchargé)
function fluxExportValidated() {
  const pool = HubState.feed.filter(_fluxCardMatchesLocalFilter);
  const validated = pool.filter(isValidatedResult);
  const payload = {
    exported_at: new Date().toISOString(),
    inv_id: HubState.invId || '',
    target: HubState.invTarget || '',
    searched_infos: HubState.tokens.filter(t => t.mode !== 'exclude').map(t => ({token: t.token, kind: t.kind, tier: t.tier})),
    rejected_infos: HubState.tokens.filter(t => t.mode === 'exclude').map(t => t.token),
    validated_results_count: validated.length,
    results: validated.map(lf => ({
      id: lf.id, title: lf.title, url: lf.url, value: lf.value, source: lf.source, engine: lf.engine,
      confidence: lf.confidence, validated_count: lf.validated_count, matched_qualifiers: lf.matched_qualifiers || [],
      infos: (lf.display_chips || []).map(c => ({token: c.token, kind: c.kind, tier: c.tier})),
      snippet: lf.snippet || '', tags: lf.tags || [],
    })),
  };
  const blob = new Blob([JSON.stringify(payload, null, 2)], {type: 'application/json'});
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = `profil_valides_${(HubState.invId || 'inv').slice(0, 8)}_${new Date().toISOString().slice(0, 10)}.json`;
  document.body.appendChild(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(a.href), 4000);
  toast(`Export : ${validated.length} résultat(s) validé(s) du profil téléchargé (JSON).`);
}

// Enrichir la base de données avec les propres informations Internet d'un résultat (deep web, crt.sh, PGP, web-check…)
async function fluxEnrichResult(d, btn) {
  if (!d || !HubState.invId) { toast("Ouvrez d'abord un dossier."); return; }
  if (btn) { btn.disabled = true; btn.textContent = '⏳ Enrichissement…'; }
  const query = [d.host, d.value, d.title, ...(d.tokens || [])].map(s => String(s || '').trim()).filter(Boolean).slice(0, 6).join(' ');
  pushCmdLog(`enrich-result --url "${d.url || ''}" --query "${query.slice(0, 90)}" (deep web + web-check -> coffre)`);
  try {
    const jobs = [api('/api/deep/enrich', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({source: 'all', query, inv_id: d.invId, target: d.target || ''})})];
    if (d.url) jobs.push(api('/api/webcheck', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({url: d.url, inv_id: d.invId, target: d.target || ''})}));
    const results = await Promise.all(jobs);
    const okN = results.filter(r => r && r.ok).length;
    toast(`Enrichissement depuis ce résultat : ${okN}/${results.length} connecteur(s) OK — infos injectées dans le dossier.`);
    await loadFluxFeed();
    fluxWatchTick(true);
  } catch (e) {
    toast('Erreur pendant l\u2019enrichissement du résultat.');
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = '🌐 Enrichir'; }
  }
}

// Réduire / agrandir l'en-tête de recherche (les résultats restent visibles)
function fluxToggleHeader() {
  const h = document.getElementById('flux-header');
  if (!h) return;
  h.classList.toggle('collapsed');
  const b = document.getElementById('btn-collapse-header');
  if (b) b.textContent = h.classList.contains('collapsed') ? '▾ Agrandir' : '▴ Réduire';
}

