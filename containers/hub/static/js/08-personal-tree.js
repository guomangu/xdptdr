function savePersonalTree() {
  if (!HubState.invId) return;
  try {
    localStorage.setItem('hub-personal-tree:' + HubState.invId, JSON.stringify({
      tokens: HubState.tokens,
      skipped: Array.from(HubState.skippedTokens || []),
    }));
  } catch (e) {}
}

function loadPersonalTree(invId) {
  if (!invId) return false;
  try {
    const raw = localStorage.getItem('hub-personal-tree:' + invId);
    if (!raw) return false;
    const parsed = JSON.parse(raw);
    if (parsed && Array.isArray(parsed.tokens) && parsed.tokens.length) {
      const byNorm = new Map();
      parsed.tokens.forEach(t => {
        const cleanTok = typeof cleanTokenStr === 'function' ? cleanTokenStr(t.token || t.label || '') : String(t.token || t.label || '').trim().replace(/^[-+~]+/, '').trim();
        if (!cleanTok || (cleanTok.length > 180 && cleanTok.split(/\s+/).length > 12)) return;
        const nk = normMatchKey(cleanTok);
        if (!nk) return;
        const wasPrefixedExcl = /^\s*-/.test(String(t.token || ''));
        const mode = (t.mode === 'exclude' || wasPrefixedExcl) ? 'exclude' : (t.mode || 'required');
        const prev = byNorm.get(nk);
        if (prev) {
          if (mode === 'exclude') prev.mode = 'exclude';
          return;
        }
        const cleanLbl = typeof cleanTokenStr === 'function' ? (cleanTokenStr(t.label || '') || cleanTok) : cleanTok;
        byNorm.set(nk, Object.assign({
          id: 'tk' + (++_fluxTokenSeq),
          label: cleanLbl,
          token: cleanTok,
          tier: _normTier(t.tier),
          kind: t.kind || fluxInferKind(cleanTok),
          mode,
          sourceUrl: t.sourceUrl || '',
          sourceHost: t.sourceHost || '',
          citation: t.citation || '',
          origin: t.origin || 'initial',
        }, t, {token: cleanTok, label: cleanLbl, mode, tier: _normTier(t.tier)}));
      });
      HubState.tokens = Array.from(byNorm.values());
      HubState.skippedTokens = new Set(parsed.skipped || []);
      return HubState.tokens.length > 0;
    }
  } catch (e) {}
  return false;
}

async function seedPersonalTreeFromTarget(target) {
  target = String(target || '').trim();
  if (!target) return;
  try {
    const r = await api('/api/parse-target?q=' + encodeURIComponent(target) + '&preset=general');
    const p = r && r.parsed;
    if (p) {
      const addSeed = (val, tier, kind, mode) => {
        val = typeof cleanTokenStr === 'function' ? cleanTokenStr(val) : String(val || '').trim().replace(/^[-+~]+/, '').trim();
        if (!val || (val.length > 180 && val.split(/\s+/).length > 12)) return;
        const nk = normMatchKey(val);
        if (!nk) return;
        const existing = HubState.tokens.find(t => normMatchKey(t.token) === nk);
        if (existing) {
          if (mode === 'exclude') existing.mode = 'exclude';
          return;
        }
        const rd = val.includes('.') ? extractRootDomain(val) : '';
        if (mode !== 'exclude' && rd && HubState.rejectedDomains && HubState.rejectedDomains.has(rd)) {
          mode = 'exclude';
        }
        HubState.tokens.push({
          id: 'tk' + (++_fluxTokenSeq), label: val, token: val,
          tier: _normTier(tier), kind: kind || fluxInferKind(val), mode: mode || 'required',
          sourceUrl: '', sourceHost: '', citation: 'Information initiale du dossier', origin: 'initial',
        });
      };
      // Exclusions en PREMIER : elles ne peuvent jamais être écrasées par un qualificateur positif
      (p.exclusions || []).forEach(ex => addSeed(ex, 'common', fluxInferKind(ex), 'exclude'));
      if (p.core_entity) addSeed(p.core_entity, p.kind === 'person' ? 'rare' : 'unique', p.kind === 'person' ? 'person' : fluxInferKind(p.core_entity), 'required');
      const tt = p.tiered_tokens || {};
      (tt.unique || []).forEach(x => addSeed(x.value, 'unique', fluxInferKind(x.value), 'required'));
      (tt.rare || []).forEach(x => addSeed(x.value, 'rare', fluxInferKind(x.value), 'required'));
      (p.qualifiers || []).forEach(q => {
        if (q && q.value) addSeed(q.value, q.weight >= 0.95 ? 'unique' : (q.weight >= 0.8 ? 'rare' : 'common'), fluxQualKind(q.type), 'required');
      });
    }
  } catch (e) {}
  savePersonalTree();
}


// ---- Agrégation des informations (tags) et système de rareté ----
function _walkLeaves(node) {
  const out = [];
  (node.leaves || []).forEach(l => out.push(l));
  (node.children || []).forEach(c => { _walkLeaves(c).forEach(l => out.push(l)); });
  return out;
}
function _aggregateChips(items) {
  const map = new Map();
  const evid = {};
  const rejDomains = HubState.rejectedDomains || new Set();
  Object.values(HubState.termGroups || {}).forEach(arr => (arr || []).forEach(t => { evid[normMatchKey(t.term)] = t.evidence || 0; }));
  (items || []).forEach(lf => {
    if (lf.triage_state === 'rejected') return;
    const host = extractRootDomain(lf.url || '');
    if (host && rejDomains.has(host)) return;
    const lfConf = lf.confidence ?? lf.anchor_score ?? 0.5;
    const vlinks = typeof countValidatedLinksForFinding === 'function' ? countValidatedLinksForFinding(lf) : {count: 0, matchedTokens: []};
    const spiv = typeof extractSocialAccountPivot === 'function' ? extractSocialAccountPivot(lf.url || '') : null;
    const dedupSrcKey = (spiv && spiv.account) ? `${spiv.platform}:${spiv.account.toLowerCase()}` : (host || lf.source || lf.url || '');
    (lf.display_chips || []).forEach(c => {
      const inferredKind = c.kind || fluxInferKind(c.token || '');
      let rawTok = String(c.token || c.label || '').trim();
      let rawLbl = String(c.label || c.token || '').trim();
      if (inferredKind === 'domain' || fluxInferKind(rawTok) === 'domain') {
        const rd = extractRootDomain(rawTok);
        if (rd) { if (rejDomains.has(rd)) return; rawTok = rd; rawLbl = rd; }
      }
      const key = normMatchKey(rawTok);
      if (!key) return;
      const tier = _normTier(c.tier);
      const cur = map.get(key) || {
        token: rawTok, label: rawLbl, icon: c.icon || '', kind: inferredKind, tier,
        count: 0, evidence: evid[key] || 0, maxConf: 0, sources: [], bestSource: null, citation: '',
        _valLinksSet: new Set(), _domainsSet: new Set(), validatedLinksCount: 0, distinctDomainsCount: 0, socialPivot: null, linkedCitations: [],
      };
      cur.count++;
      if (host) cur._domainsSet.add(host);
      if ((_TIER_RANK[tier] || 0) > (_TIER_RANK[cur.tier] || 0)) cur.tier = tier;
      if (c.kind && c.kind !== 'keyword') cur.kind = c.kind;
      if (spiv && spiv.profileUrl && !cur.socialPivot) cur.socialPivot = spiv;
      (vlinks.matchedTokens || []).forEach(mt => cur._valLinksSet.add(mt));
      cur.validatedLinksCount = cur._valLinksSet.size;
      const s = {url: lf.url || '', title: lf.title || '', source: lf.source || '', host: host || lf.source || '', snippet: lf.snippet || lf.title || '', findingId: lf.id || '', confidence: lfConf, matchedTokens: vlinks.matchedTokens || [], socialPivot: spiv, dedupSrcKey};
      if (!cur.bestSource || s.matchedTokens.length > (cur.bestSource.matchedTokens || []).length || (s.matchedTokens.length === (cur.bestSource.matchedTokens || []).length && lfConf > cur.maxConf)) {
        cur.maxConf = lfConf; cur.bestSource = s; cur.citation = lf.snippet || lf.title || '';
      }
      if (cur.sources.length < 8 && (lf.url || lf.source) && !cur.sources.some(x => x.dedupSrcKey === dedupSrcKey)) cur.sources.push(s);
      if (cur.linkedCitations.length < 6 && (s.snippet || s.title)) {
        const idx = cur.linkedCitations.findIndex(x => x.dedupSrcKey === dedupSrcKey);
        const entry = {host: s.host, url: s.url, title: s.title, snippet: s.snippet, matchedTokens: s.matchedTokens, socialPivot: spiv, dedupSrcKey};
        if (idx < 0) cur.linkedCitations.push(entry);
        else if (s.matchedTokens.length > cur.linkedCitations[idx].matchedTokens.length) cur.linkedCitations[idx] = entry;
      }
      map.set(key, cur);
    });
  });
  return Array.from(map.values()).map(cur => {
    cur.matchedValidatedTokens = Array.from(cur._valLinksSet || []);
    cur.distinctDomainsCount = Math.max(1, (cur._domainsSet || new Set()).size);
    delete cur._valLinksSet; delete cur._domainsSet;
    cur.linkedCitations.sort((a, b) => (b.matchedTokens.length - a.matchedTokens.length));
    return cur;
  });
}
const _IDENTITY_KIND_W = {person: 5, name: 5, email: 5, phone: 5, handle: 4, siren: 4, siret: 4, uid: 4, domain: 3, location: 2, role: 2, date: 2, postal: 2, keyword: 1};
function _compareInfosByPriority(a, b, total) {
  // 1. Nombre de liens validés  2. Nombre de domaines racines distincts (jamais gonflé par 38 likes FB)  3. Pertinence identité  4. Rareté
  return (b.validatedLinksCount - a.validatedLinksCount)
    || (b.distinctDomainsCount - a.distinctDomainsCount)
    || ((_IDENTITY_KIND_W[b.kind] || 1) - (_IDENTITY_KIND_W[a.kind] || 1))
    || (_rarityScore(b, total) - _rarityScore(a, total));
}
// Rareté : tier élevé + faible fréquence + preuves ★ = terme discriminant (intéressant) ; fréquent/commun = moins intéressant
function _rarityScore(c, total) {
  const tierW = {unique: 4, rare: 3, characteristic: 2, era: 2, common: 1}[_normTier(c.tier)] || 1;
  const freq = (c.count || 1) / Math.max(1, total || 1);
  return tierW * 10 - freq * 8 + (c.evidence || 0);
}
function _infoSourcesHtml(c) {
  const srcs = (c.sources || []).slice(0, 2);
  if (!srcs.length) return '';
  return `<span class="info-srcs" title="Source(s) de cette information">` + srcs.map(s => {
    const url = safeHttpUrl(s.url);
    return url
    ? `<a class="info-src" href="${esc(url)}" target="_blank" rel="noopener noreferrer" title="${esc(s.title || s.url)}">${esc(s.host || 'source')} ↗</a>`
    : `<span class="info-src" title="${esc(s.source || '')}">${esc(s.source || 'src')}</span>`;
  }).join('') + '</span>';
}
function renderInfoChip(c) {
  const tier = _normTier(c.tier);
  return `<button type="button" class="micro-tag tier-${esc(tier)}" data-action="add-token" data-token="${esc(c.token)}" data-tier="${esc(tier)}" data-kind="${esc(c.kind || '')}"
    title="Valider « ${esc(c.token)} » (${esc(fluxKindLabel(c.kind))}) — ajouter à l'Arbre Personnel Validé">
    <span class="tag-kind" data-action="set-kind" data-token="${esc(c.token)}" data-tier="${esc(tier)}" data-kind="${esc(c.kind || '')}" title="Changer le type">${esc(fluxKindLabel(c.kind))}</span>
    <span>${esc(c.label)}</span>${c.evidence ? `<span class="ev">★${esc(c.evidence)}</span>` : ''}
    <span class="tag-act ok" data-action="pivot-info" data-token="${esc(c.token)}" data-kind="${esc(c.kind || '')}" title="Pivoter sur cette info">⇄</span>
    <span class="tag-act" data-action="refuse-token" data-token="${esc(c.token)}" data-kind="${esc(c.kind || '')}" title="Refuser cette info">✕</span>
  </button>`;
}

// ===== BLOC 2 : ARBRE PERSONNEL (Triage Rapide par Rareté + Arbre Validé + Arbre Refusé) =====
const _RARITY_TIERS = [
  {key: 'unique', label: 'Unique', desc: 'Identifiants uniques (e-mail, tél., SIREN, domaine, IP, @pseudo)'},
  {key: 'rare', label: 'Rare', desc: 'Identités, dates, codes postaux, noms complets'},
  {key: 'characteristic', label: 'Caractéristique', desc: 'Sphères, époques, attributs distinctifs'},
  {key: 'common', label: 'Commun', desc: 'Lieux, métiers, mots-clés fréquents'},
];
let _personalTreeTab = 'validated'; // 'validated' | 'rejected' | 'both'
let _lastAggregatedInfos = [];

function setPersonalTreeTab(tab) {
  _personalTreeTab = tab || 'validated';
  document.querySelectorAll('#pt-view-tabs button').forEach(b => b.classList.toggle('active', b.getAttribute('data-pt') === _personalTreeTab));
  renderPersonalTree();
}

function _getPersonalProfileParent() {
  const active = HubState.tokens.filter(t => t.mode !== 'exclude');
  const person = active.find(t => t.kind === 'person' || t.kind === 'name' || t.kind === 'handle');
  if (person) return person.label || person.token;
  const dom = HubState.treeData && HubState.treeData.stats && HubState.treeData.stats.dominant_profile;
  if (dom && dom.label) return String(dom.label);
  if (HubState.invTarget) return String(HubState.invTarget).slice(0, 64) + (String(HubState.invTarget).length > 64 ? '…' : '');
  return active.length ? active[0].label : 'Profil principal';
}

function triageValidate(regId) {
  const info = _actionStore.get(regId);
  if (!info) return;
  const bs = info.bestSource || {};
  fluxAddToken(info.token, info.tier, info.kind, {
    label: info.label,
    sourceUrl: bs.url || '',
    sourceHost: bs.host || '',
    citation: info.citation || bs.snippet || bs.title || '',
    origin: 'triaged',
  }, true);
  if (HubState.invId && bs.findingId && typeof dispatchAsyncAction === 'function') {
    dispatchAsyncAction('triage_set', {finding_id: bs.findingId, triage_state: 'validated'}, {targetBlock: 'bloc-2-triage'});
  }
}

function triageReject(regId) {
  const info = _actionStore.get(regId);
  if (!info) return;
  const bs = info.bestSource || {};
  const isDom = info.kind === 'domain' || fluxInferKind(info.token || '') === 'domain';
  if (isDom) {
    const rd = extractRootDomain(info.token);
    if (rd) {
      if (!HubState.rejectedDomains) HubState.rejectedDomains = new Set();
      HubState.rejectedDomains.add(rd);
      if (HubState.invId && typeof dispatchAsyncAction === 'function') {
        dispatchAsyncAction('triage_reject_source', {domain: rd}, {targetBlock: 'bloc-2-triage'});
      }
    }
  }
  fluxRefuseValue(info.token, info.kind, {
    label: info.label,
    tier: info.tier,
    sourceUrl: bs.url || '',
    sourceHost: bs.host || '',
    citation: info.citation || bs.snippet || bs.title || '',
    origin: 'triaged',
  });
  if (HubState.invId && bs.findingId && typeof dispatchAsyncAction === 'function') {
    dispatchAsyncAction('triage_set', {finding_id: bs.findingId, triage_state: 'rejected'}, {targetBlock: 'bloc-2-triage'});
  }
}

function triageSkip(token) {
  const lt = String(token || '').toLowerCase();
  if (!lt) return;
  if (!HubState.skippedTokens) HubState.skippedTokens = new Set();
  HubState.skippedTokens.add(lt);
  savePersonalTree();
  renderPersonalTree();
}

function triageResetSkipped() {
  HubState.skippedTokens = new Set();
  savePersonalTree();
  renderPersonalTree();
  toast('File de triage réinitialisée : les éléments passés réapparaissent.');
}

function triageRejectDomain(host) {
  host = extractRootDomain(host);
  if (!host) return;
  if (!HubState.rejectedDomains) HubState.rejectedDomains = new Set();
  HubState.rejectedDomains.add(host);
  const decided = new Set(HubState.tokens.map(t => normMatchKey(t.token)));
  let n = 0;
  (_lastAggregatedInfos || []).forEach(c => {
    const key = normMatchKey(c.token);
    if (!key || decided.has(key)) return;
    const hosts = (c.sources || []).map(s => extractRootDomain(s.host || s.url || '')).filter(Boolean);
    if (hosts.length && hosts.every(h => h === host)) {
      const bs = c.bestSource || {};
      HubState.tokens.push({
        id: 'tk' + (++_fluxTokenSeq),
        label: c.label || c.token,
        token: c.token,
        tier: _normTier(c.tier),
        kind: c.kind || fluxInferKind(c.token),
        mode: 'exclude',
        sourceUrl: bs.url || '',
        sourceHost: host,
        citation: `Rejeté en lot (domaine racine ${host})`,
        origin: 'triaged',
      });
      decided.add(key);
      n++;
    }
  });
  savePersonalTree();
  renderPersonalTree();
  renderFluxFeed();
  toast(n > 0
    ? `Domaine « ${host} » refusé : ${n} élément(s) déplacé(s) dans l'Arbre Refusé.`
    : `Domaine racine « ${host} » ajouté à la liste des sources refusées.`);
  if (HubState.invId && typeof dispatchAsyncAction === 'function') {
    dispatchAsyncAction('triage_reject_source', {domain: host}, {targetBlock: 'bloc-2-triage'});
  }
}

function _renderPersonalInfoCard(t, isRejected, infoMap) {
  const info = infoMap.get(String(t.token || '').toLowerCase());
  const tier = _normTier(t.tier || (info && info.tier));
  const tierObj = _RARITY_TIERS.find(x => x.key === tier) || _RARITY_TIERS[3];
  const srcUrl = safeHttpUrl(t.sourceUrl || (info && info.bestSource && info.bestSource.url) || '');
  const srcHost = t.sourceHost || (info && info.bestSource && info.bestSource.host) || '';
  const citation = t.citation || (info && info.citation) || (t.origin === 'initial' ? 'Information initiale fournie' : '');
  const count = info ? info.count : 0;
  const m = _TOKEN_MODE_UI[t.mode] || _TOKEN_MODE_UI.required;
  return `<div class="pt-card${isRejected ? ' rejected' : ''}">
    <div class="pt-card-head">
      <span class="tier-pill tier-${esc(tier)}">${esc(tierObj.label)}</span>
      <span class="chip-kind" data-action="set-kind" data-id="${esc(t.id)}" data-kind="${esc(t.kind)}" title="Changer le type">${esc(fluxKindLabel(t.kind))}</span>
      <span class="pt-card-val">${esc(t.label)}</span>
      ${count > 0 ? `<span class="badge b-info" style="margin-left:auto; font-size:0.68rem;">×${count} src</span>` : ''}
    </div>
    ${srcUrl
      ? `<div class="pt-card-src"><a href="${esc(srcUrl)}" target="_blank" rel="noopener noreferrer" title="${esc(srcUrl)}">${esc(srcHost || srcUrl)} ↗</a></div>`
      : (srcHost ? `<div class="pt-card-src muted">Source : ${esc(srcHost)}</div>` : '')}
    ${citation ? `<div class="pt-card-quote" title="${esc(citation)}">« ${esc(citation)} »</div>` : ''}
    <div class="pt-card-foot">
      ${!isRejected
        ? `<button type="button" class="btn-ghost" data-action="cycle-token" data-id="${esc(t.id)}" title="${esc(m.tip)}">${t.mode === 'context' ? '~ Contexte' : '● Noyau'}</button>`
        : `<span class="badge b-err" style="font-size:0.68rem;">Exclu (−)</span>`}
      <div class="pt-card-acts">
        ${!isRejected ? `
          ${count > 0 ? `<button type="button" class="btn-ghost" data-action="filter-info" data-token="${esc(t.token)}" title="Filtrer les résultats natifs contenant cette info">Filtrer</button>` : ''}
          <button type="button" class="btn-ghost" data-action="pivot-info" data-token="${esc(t.token)}" data-kind="${esc(t.kind || '')}" title="Pivoter sur cette information">Pivoter</button>
          <button type="button" class="btn-rej" style="padding:3px 8px; font-size:0.72rem;" data-action="refuse-chip" data-id="${esc(t.id)}" title="Déplacer dans l'Arbre Refusé">✕</button>
        ` : `
          <button type="button" class="btn-ok" style="padding:3px 8px; font-size:0.72rem;" data-action="unrefuse-token" data-id="${esc(t.id)}" title="Réintégrer dans l'Arbre Validé">↺ Valider</button>
        `}
        <button type="button" class="btn-ghost" data-action="remove-token" data-id="${esc(t.id)}" title="Retirer définitivement">×</button>
      </div>
    </div>
  </div>`;
}

function _renderPersonalTreeList(tokens, isRejected, infoMap) {
  if (!tokens.length) {
    return `<div class="muted" style="font-size:0.8rem; padding:8px 4px;">${isRejected
      ? 'Aucune information refusée pour le moment. Les pistes écartées apparaîtront ici et pourront être réintégrées.'
      : 'Aucune information gardée pour le moment. Ajoutez une information dans la recherche ou gardez une piste à examiner ci-dessus.'}</div>`;
  }
  return _RARITY_TIERS.map(tierObj => {
    const group = tokens.filter(t => _normTier(t.tier) === tierObj.key);
    if (!group.length) return '';
    return `<div class="pt-tier-group">
      <div class="pt-tier-hdr">
        <span class="tier-pill tier-${tierObj.key}">${tierObj.label}</span>
        <span>${group.length} information(s)</span>
      </div>
      <div class="pt-cards-grid">${group.map(t => _renderPersonalInfoCard(t, isRejected, infoMap)).join('')}</div>
    </div>`;
  }).join('');
}

function renderPersonalTree() {
  const deckEl = document.getElementById('personal-triage-deck');
  const bodyEl = document.getElementById('personal-tree-body');
  const cntValEl = document.getElementById('pt-cnt-val');
  const cntRejEl = document.getElementById('pt-cnt-rej');
  if (!deckEl || !bodyEl) return;
  const _snapDeck = typeof captureDomState === 'function' ? captureDomState(deckEl) : null;
  const _snapBody = typeof captureDomState === 'function' ? captureDomState(bodyEl) : null;

  const active = HubState.tokens.filter(t => t.mode !== 'exclude');
  const rejected = HubState.tokens.filter(t => t.mode === 'exclude');
  if (cntValEl) cntValEl.textContent = active.length;
  if (cntRejEl) cntRejEl.textContent = rejected.length;

  const totalFindings = Math.max(1, (HubState.feed || []).length);
  _lastAggregatedInfos = _aggregateChips(HubState.feed || [])
    .sort((a, b) => _compareInfosByPriority(a, b, totalFindings));
  const infoMap = new Map(_lastAggregatedInfos.map(c => [normMatchKey(c.token), c]));

  const decidedSet = new Set(HubState.tokens.map(t => normMatchKey(t.token)));
  const skippedSet = HubState.skippedTokens || new Set();
  const pendingAll = _lastAggregatedInfos.filter(c => {
    const k = normMatchKey(c.token);
    return k && !decidedSet.has(k) && !skippedSet.has(k) && !skippedSet.has(String(c.token || '').toLowerCase());
  });

  // 1) File de triage rapide : 1er résultat non validé (priorisé par liens validés) de CHAQUE niveau de rareté
  if (_lastAggregatedInfos.length > 0) {
    const cardsHtml = _RARITY_TIERS.map(tierObj => {
      const queue = pendingAll.filter(c => _normTier(c.tier) === tierObj.key);
      if (!queue.length) {
        return `<div class="triage-done">
          <span><span class="tier-pill tier-${tierObj.key}">${tierObj.label}</span> · ✓ Tout est trié</span>
          <span style="font-size:0.72rem; opacity:0.8;">0 en attente</span>
        </div>`;
      }
      const first = queue[0];
      const rk = regData(first);
      const bs = first.bestSource || {};
      const validateAction = regAction(() => triageValidate(rk));
      const rejectAction = regAction(() => triageReject(rk));
      const skipAction = regAction(() => triageSkip(first.token));
      const rejectDomainAction = bs.host ? regAction(() => triageRejectDomain(bs.host)) : '';
      const socialUrl = safeHttpUrl(first.socialPivot && first.socialPivot.profileUrl);
      const valListHtml = typeof renderValidatedLinksListHtml === 'function' ? renderValidatedLinksListHtml(first.matchedValidatedTokens) : '';
      const citesHtml = typeof renderLinkedCitationsHtml === 'function'
        ? renderLinkedCitationsHtml(first.linkedCitations, 3)
        : `<div class="triage-quote">« ${esc(first.citation || bs.snippet || bs.title || '')} »</div>`;
      return `<div class="triage-card tier-${tierObj.key}">
        <div class="triage-card-top">
          <span class="tier-pill tier-${tierObj.key}">${tierObj.label}</span>
          ${first.validatedLinksCount > 0 ? `<span class="badge b-ok" title="Nombre total d'informations validées reliées">🔗 ${first.validatedLinksCount} lien(s) validé(s)</span>` : ''}
          <span class="muted">1 / ${queue.length}</span>
        </div>
        <div class="triage-val-row">
          <span class="chip-kind" data-action="set-kind" data-token="${esc(first.token)}" data-tier="${tierObj.key}" data-kind="${esc(first.kind || '')}" title="Changer le type">${esc(fluxKindLabel(first.kind))}</span>
          <span class="triage-val">${esc(first.label)}</span>
          ${socialUrl ? `<a class="lc-pivot" href="${esc(socialUrl)}" target="_blank" rel="noopener noreferrer" title="Compte social pivot (valider 1 seule fois)">👤 ${esc(first.socialPivot.account || first.socialPivot.platform)} ↗</a>` : ''}
        </div>
        ${valListHtml}
        ${citesHtml}
        <div class="triage-actions">
          <button type="button" class="btn-ok" aria-label="Garder cette information : ${esc(first.label)}" data-action="run-registered" data-reg="${validateAction}">✓ Garder</button>
          <button type="button" class="btn-rej" aria-label="Refuser cette information : ${esc(first.label)}" data-action="run-registered" data-reg="${rejectAction}">✕ Refuser</button>
          <button type="button" class="btn-ghost" data-action="run-registered" data-reg="${skipAction}" title="Afficher la piste suivante sans décider">» Passer</button>
          ${bs.host ? `<button type="button" class="btn-ghost" data-action="run-registered" data-reg="${rejectDomainAction}" title="Refuser tout le domaine racine ${esc(bs.host)}">✕ ${esc(bs.host)}</button>` : ''}
        </div>
      </div>`;
    }).join('');
    deckEl.innerHTML = `<div class="triage-deck">
      <div class="triage-deck-hdr">
      <span class="triage-deck-title">Pistes à examiner — une proposition par catégorie <span class="badge b-info" style="margin-left:4px;">${pendingAll.length} en attente</span></span>
      ${skippedSet.size > 0 ? `<button type="button" class="btn-ghost" data-action="run-registered" data-reg="${regAction(() => triageResetSkipped())}">↺ Réafficher les ${skippedSet.size} pistes passées</button>` : ''}
      </div>
      <div class="triage-grid">${cardsHtml}</div>
    </div>`;
  } else {
    deckEl.innerHTML = '';
  }

  // 2) Arbre Personnel Validé et/ou Refusé (Parent Ultime -> enfants par rareté)
  const parentName = _getPersonalProfileParent();
  const invId = HubState.invId || '';
  const parentBar = `<div class="pt-parent-node">
    <div class="row" style="gap:8px;">
      <span class="badge b-ok">PROFIL (PARENT ULTIME)</span>
      <strong style="font-size:0.95rem;">${esc(parentName)}</strong>
    </div>
    <div class="row" style="gap:6px;">
      ${invId ? `<a class="btn-ghost" href="/api/investigations/${encodeURIComponent(invId)}/export?format=json">Dossier JSON</a>
      <a class="btn-ghost" href="/api/investigations/${encodeURIComponent(invId)}/export?format=md">Rapport MD</a>` : ''}
    </div>
  </div>`;

  if (_personalTreeTab === 'validated') {
    bodyEl.innerHTML = parentBar + _renderPersonalTreeList(active, false, infoMap);
  } else if (_personalTreeTab === 'rejected') {
    bodyEl.innerHTML = `<div class="pt-parent-node" style="background:rgba(244,33,46,0.08); border-color:rgba(244,33,46,0.35);">
      <div class="row" style="gap:8px;">
        <span class="badge b-err">ARBRE REFUSÉ (FAUX POSITIFS)</span>
        <span class="muted" style="font-size:0.78rem;">Exclus automatiquement des prochaines recherches et masqués du triage.</span>
      </div>
    </div>` + _renderPersonalTreeList(rejected, true, infoMap);
  } else {
    bodyEl.innerHTML = parentBar +
      `<div style="font-size:0.76rem; font-weight:800; color:var(--ok); text-transform:uppercase; margin:8px 0 6px;">✓ Arbre Validé (${active.length})</div>` +
      _renderPersonalTreeList(active, false, infoMap) +
      `<div style="font-size:0.76rem; font-weight:800; color:var(--err); text-transform:uppercase; margin:14px 0 6px; padding-top:10px; border-top:1px dashed var(--border);">✕ Arbre Refusé (${rejected.length})</div>` +
      _renderPersonalTreeList(rejected, true, infoMap);
  }
  if (typeof restoreDomState === 'function') {
    restoreDomState(deckEl, _snapDeck);
    restoreDomState(bodyEl, _snapBody);
  }
}

function renderFluxRarity(findings) {
  // Remplacé par le Triage par Rareté (Bloc 2) + Arbre Natif par Rareté (Bloc 3)
  renderPersonalTree();
}

