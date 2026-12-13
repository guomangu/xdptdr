function toggleSearchMetaFields() {
  const box = document.getElementById('inv-search-meta-fields');
  if (!box) return;
  box.classList.toggle('open');
  const isOpen = box.classList.contains('open');
  box.hidden = !isOpen;
  const button = document.getElementById('btn-toggle-meta-fields');
  if (button) button.setAttribute('aria-expanded', String(isOpen));
  if (isOpen) {
    const s = document.getElementById('flux-input-source');
    if (s) s.focus();
  }
}

function toggleEngineDrawer() {
  const box = document.getElementById('engine-drawer');
  if (!box) return;
  box.classList.toggle('open');
  const isOpen = box.classList.contains('open');
  box.hidden = !isOpen;
  const btn = document.getElementById('btn-toggle-engines');
  if (btn) {
    btn.setAttribute('aria-expanded', String(isOpen));
    btn.textContent = isOpen ? 'Sources ▴' : 'Sources ▾';
  }
}

function _normTier(tier) {
  const t = String(tier || 'common').toLowerCase();
  if (t === 'unique' || t === 'tier:unique') return 'unique';
  if (t === 'rare' || t === 'tier:rare') return 'rare';
  if (t === 'characteristic' || t === 'era' || t === 'tier:characteristic') return 'characteristic';
  return 'common';
}


function fluxAddToken(token, tier, kind, meta = null, explicit = false) {
  token = typeof cleanTokenStr === 'function' ? cleanTokenStr(token) : String(token || '').trim().replace(/^[-+~]+/, '').trim();
  if (!token || (token.length > 180 && token.split(/\s+/).length > 12)) return;
  const normTier = _normTier(tier);
  const nk = normMatchKey(token);
  if (!nk) return;
  const rd = token.includes('.') ? extractRootDomain(token) : '';
  if (!explicit && rd && HubState.rejectedDomains && HubState.rejectedDomains.has(rd)) {
    return;
  }
  const existing = HubState.tokens.find(t => normMatchKey(t.token) === nk);
  if (existing) {
    if (existing.mode === 'exclude') {
      // Fix fiabilité : une synchro AUTOMATIQUE de recherche ne doit JAMAIS
      // « revalider » une information refusée (elle reste dans l'Arbre Refusé).
      // Seul un clic explicite de l'opérateur (explicit=true) la réintègre.
      if (!explicit) {
        return;
      }
      existing.mode = 'required';
      existing.token = token;
      existing.label = (meta && meta.label) || token;
      if (meta && meta.sourceUrl) existing.sourceUrl = meta.sourceUrl;
      if (meta && meta.sourceHost) existing.sourceHost = meta.sourceHost;
      if (meta && meta.citation) existing.citation = meta.citation;
      if (HubState.invId && typeof dispatchAsyncAction === 'function') {
        dispatchAsyncAction('unreject_term', {term: token, item_type: 'term'}, {targetBlock: 'bloc-2-triage'});
      }
      toast(`« ${token} » déplacé dans l'Arbre Validé.`);
      savePersonalTree();
      renderTokenChips();
      renderFluxFeed();
      scheduleFluxParse();
    } else {
      let changed = false;
      if (normTier && (_TIER_RANK[normTier] || 0) > (_TIER_RANK[existing.tier] || 0)) { existing.tier = normTier; changed = true; }
      if (kind && kind !== existing.kind) { existing.kind = kind; changed = true; }
      if (meta && meta.sourceUrl && !existing.sourceUrl) { existing.sourceUrl = meta.sourceUrl; existing.sourceHost = meta.sourceHost || ''; changed = true; }
      if (meta && meta.citation && !existing.citation) { existing.citation = meta.citation; changed = true; }
      if (changed) { savePersonalTree(); renderTokenChips(); scheduleFluxParse(); fluxConfirmTerm(token); }
      else if (explicit) toast('Déjà dans l\'Arbre Validé : ' + token);
    }
    return;
  }
  const srcUrl = (meta && meta.sourceUrl) || '';
  const srcHost = (meta && meta.sourceHost) || (() => { try { return srcUrl ? new URL(srcUrl).hostname.replace(/^www\./, '') : ''; } catch { return ''; } })();
  HubState.tokens.push({
    id: 'tk' + (++_fluxTokenSeq),
    label: (meta && meta.label) || token,
    token,
    tier: normTier,
    kind: kind || fluxInferKind(token),
    mode: 'required',
    sourceUrl: srcUrl,
    sourceHost: srcHost,
    citation: (meta && meta.citation) || 'Information initiale fournie',
    origin: (meta && meta.origin) || 'initial',
  });
  if (HubState.skippedTokens) HubState.skippedTokens.delete(token.toLowerCase());
  savePersonalTree();
  renderTokenChips();
  renderFluxFeed();
  scheduleFluxParse();
  fluxConfirmTerm(token);
  if (HubState.autoCompleteOnTagClick && HubState.invId) fluxComplete();
  else {
    const btn = document.getElementById('btn-flux-complete');
    if (btn) { btn.classList.add('pulse'); setTimeout(() => btn.classList.remove('pulse'), 1200); }
  }
}

function fluxAddInputToken() {
  const inp = document.getElementById('flux-input');
  const raw = (inp ? inp.value.trim() : '');
  if (!raw) return;
  const srcInp = document.getElementById('flux-input-source');
  const citInp = document.getElementById('flux-input-citation');
  const sourceUrl = srcInp ? srcInp.value.trim() : '';
  const citation = citInp ? citInp.value.trim() : '';
  const parts = [];
  const re = /"([^"]+)"|'([^']+)'|([^;|\n]+)/g;
  let m;
  while ((m = re.exec(raw)) !== null) {
    (m[1] || m[2] || m[3] || '').split(/\s{2,}|\s+et\s+/i).forEach(x => {
      const part = x.trim();
      if (part) parts.push(part);
    });
  }
  parts.forEach(part => {
    const clean = part.replace(/^[-+~]/, '').replace(/^["']|["']$/g, '');
    const kind = fluxInferKind(clean);
    const tier = (kind === 'email' || kind === 'phone' || kind === 'siren' || kind === 'siret' || kind === 'domain' || kind === 'ip' || kind === 'handle') ? 'unique' : (kind === 'date' || kind === 'postal' || kind === 'person' ? 'rare' : 'common');
    fluxAddToken(clean, tier, kind, {sourceUrl, citation: citation || 'Information initiale fournie', origin: 'initial'}, true);
  });
  inp.value = '';
  if (srcInp) srcInp.value = '';
  if (citInp) citInp.value = '';
  scheduleFluxParse();
}

function fluxCycleToken(id) {
  const t = HubState.tokens.find(x => x.id === id);
  if (!t || t.mode === 'exclude') return;
  const i = _TOKEN_MODE_CYCLE.indexOf(t.mode);
  t.mode = _TOKEN_MODE_CYCLE[i >= 0 ? (i + 1) % 2 : 0];
  savePersonalTree();
  renderTokenChips();
  scheduleFluxParse();
}

function fluxRefuseToken(id) {
  const t = HubState.tokens.find(x => x.id === id);
  if (!t) return;
  t.mode = 'exclude';
  savePersonalTree();
  renderTokenChips();
  renderFluxFeed();
  scheduleFluxParse();
  if (HubState.invId && typeof dispatchAsyncAction === 'function') {
    dispatchAsyncAction('reject_term', {term: t.token, item_type: 'term'}, {targetBlock: 'bloc-2-triage'});
  }
  toast(`« ${t.label} » déplacé dans l'Arbre Refusé (−${t.token}).`);
}

function fluxUnrefuseToken(id) {
  const t = HubState.tokens.find(x => x.id === id);
  if (!t) return;
  t.mode = 'required';
  savePersonalTree();
  renderTokenChips();
  renderFluxFeed();
  scheduleFluxParse();
  if (HubState.invId && typeof dispatchAsyncAction === 'function') {
    dispatchAsyncAction('unreject_term', {term: t.token, item_type: 'term'}, {targetBlock: 'bloc-2-triage'});
  }
  toast(`« ${t.label} » réintégré dans l'Arbre Validé.`);
}

function fluxRefuseValue(token, kind, meta = null) {
  token = String(token || '').trim();
  if (!token) return;
  const nk = normMatchKey(token);
  const normTier = _normTier(meta && meta.tier);
  const existing = HubState.tokens.find(t => normMatchKey(t.token) === nk);
  if (existing) {
    existing.mode = 'exclude';
    if (meta && meta.sourceUrl && !existing.sourceUrl) existing.sourceUrl = meta.sourceUrl;
    if (meta && meta.sourceHost && !existing.sourceHost) existing.sourceHost = extractRootDomain(meta.sourceHost) || meta.sourceHost;
    if (meta && meta.citation && !existing.citation) existing.citation = meta.citation;
  } else {
    const srcUrl = (meta && meta.sourceUrl) || '';
    const srcHost = extractRootDomain((meta && meta.sourceHost) || srcUrl) || '';
    HubState.tokens.push({
      id: 'tk' + (++_fluxTokenSeq),
      label: (meta && meta.label) || token,
      token,
      tier: normTier,
      kind: kind || fluxInferKind(token),
      mode: 'exclude',
      sourceUrl: srcUrl,
      sourceHost: srcHost,
      citation: (meta && meta.citation) || '',
      origin: (meta && meta.origin) || 'triaged',
    });
  }
  if (HubState.skippedTokens) HubState.skippedTokens.delete(token.toLowerCase());
  savePersonalTree();
  renderTokenChips();
  renderFluxFeed();
  scheduleFluxParse();
  if (HubState.invId && typeof dispatchAsyncAction === 'function') {
    dispatchAsyncAction('reject_term', {term: token, item_type: 'term'}, {targetBlock: 'bloc-2-triage'});
  }
  toast(`Information refusée : « ${token} » — ajoutée définitivement à l'Arbre Refusé.`);
}

function fluxRemoveToken(id) {
  HubState.tokens = HubState.tokens.filter(x => x.id !== id);
  savePersonalTree();
  renderTokenChips();
  renderFluxFeed();
  scheduleFluxParse();
}

function renderTokenChips() {
  renderPersonalTree();
}

function scheduleFluxParse() {
  clearTimeout(_fluxParseTimer);
  _fluxParseTimer = setTimeout(() => { fluxParsePreview(); fluxAutocomplete(); }, 180);
}

// Confirmation opérateur d'un terme : +1 preuve dans l'index (fiabilisation progressive)
function fluxConfirmTerm(term, expansion, kind, label) {
  try {
    api('/api/terms/confirm', {
      method: 'POST', headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({term: String(term || ''), expansion: expansion || '', kind: kind || '', label: label || '', inv_id: HubState.invId || ''})
    }).then(res => {
      if (res && res.ok && res.term) toast(`Terme « ${term} » confirmé — preuve ★${res.term.evidence}`);
    }).catch(() => {});
  } catch (e) {}
}

async function fluxAutocomplete() {
  const inp = document.getElementById('flux-input');
  const box = document.getElementById('flux-autocomplete');
  if (!inp || !box) return;
  const raw = inp.value.trim();
  if (raw.length < 2) { box.style.display = 'none'; box.innerHTML = ''; inp.setAttribute('aria-expanded', 'false'); inp.removeAttribute('aria-activedescendant'); return; }
  const last = raw.split(/\s+/).pop();
  try {
    const res = await api('/api/terms?q=' + encodeURIComponent(last));
    const rejSet = new Set(HubState.tokens.filter(t => t.mode === 'exclude').map(t => normMatchKey(t.token)));
    const terms = (res.terms || []).filter(t => !rejSet.has(normMatchKey(t.term)));
    if (!terms.length || inp.value.trim().split(/\s+/).pop() !== last) { box.style.display = 'none'; inp.setAttribute('aria-expanded', 'false'); inp.removeAttribute('aria-activedescendant'); return; }
    const infoByNorm = new Map((typeof _lastAggregatedInfos !== 'undefined' ? _lastAggregatedInfos : []).map(c => [normMatchKey(c.token), c]));
    box.style.display = 'block';
    inp.setAttribute('aria-expanded', 'true');
    inp.removeAttribute('aria-activedescendant');
    _acIndex = -1;
    box.innerHTML = terms.slice(0, 8).map(t => {
      const info = infoByNorm.get(normMatchKey(t.term));
      const lc = info && info.linkedCitations && info.linkedCitations[0];
      const citeHint = lc ? `<div class="muted" style="font-size:0.7rem; margin-top:2px; font-style:italic;">🔗 ${esc(lc.host || 'source')} : « ${esc(String(lc.snippet || lc.title || '').slice(0, 90))} »</div>` : '';
      const optionId = `flux-ac-option-${terms.indexOf(t)}`;
      const actionId = regAction(() => fluxPickSuggestion(t.term));
      return `<button type="button" role="option" aria-selected="false" id="${optionId}" class="ac-item" data-action="run-registered" data-reg="${actionId}" data-term="${esc(t.term)}"><span class="chip-kind">${esc(fluxKindLabel(fluxQualKind(t.kind || '')))}</span>${esc(t.label)} <span style="color:var(--muted); font-size:0.72rem; font-weight:500;">${esc((t.expansions || []).map(e => '→ ' + e).join(' '))}</span>${t.evidence ? ` <span style="color:var(--ok); font-size:0.72rem;">★${esc(t.evidence)}</span>` : ''}${citeHint}</button>`;
    }).join('');
  } catch (e) {}
}

function fluxPickSuggestion(term) {
  const inp = document.getElementById('flux-input');
  const box = document.getElementById('flux-autocomplete');
  if (box) { box.style.display = 'none'; box.innerHTML = ''; }
  if (inp) { inp.setAttribute('aria-expanded', 'false'); inp.removeAttribute('aria-activedescendant'); }
  fluxAddToken(term, 'rare', null, null, true);
  if (inp) { inp.value = ''; inp.focus(); }
}

async function fluxParsePreview() {
  const box = document.getElementById('flux-parse-preview');
  if (!box) return;
  const q = fluxComposeTarget();
  if (q.length < 3) { box.style.display = 'none'; box.innerHTML = ''; renderEngineToggles(null); return; }
  try {
    const data = await api('/api/parse-target?q=' + encodeURIComponent(q) + '&preset=general');
    if (!data.ok || !data.parsed) return;
    const p = data.parsed;
    const resv = p.resolvability || {score: 0.5, mode: 'cible'};
    const modeMap = {chirurgical: ['b-ok', '🎯 Très ciblée'], cible: ['b-info', '🔎 Ciblée'], exploration: ['b-warn', '🧭 Large']};
    const mm = modeMap[resv.mode] || ['b-info', String(resv.mode || 'Recherche')];
    const scoreRaw = Number(resv.score);
    const scorePct = Math.round((Number.isFinite(scoreRaw) ? Math.min(1, Math.max(0, scoreRaw)) : 0) * 100);
    const tt = p.tiered_tokens || {unique: [], rare: [], common: [], characteristics: []};
    const pills = [
      ...(tt.unique || []).map(x => `<button type="button" class="hint-pill" title="Unique — cliquer pour ajouter" data-action="run-registered" data-reg="${regAction(() => fluxAddToken(x.value, 'unique', null, null, true))}">🔑 ${esc(x.value)}</button>`),
      ...(tt.rare || []).map(x => `<button type="button" class="hint-pill" title="Rare — cliquer pour ajouter" data-action="run-registered" data-reg="${regAction(() => fluxAddToken(x.value, 'rare', null, null, true))}">💎 ${esc(x.value)}</button>`),
      ...(tt.common || []).map(x => `<button type="button" class="hint-pill" title="Commun — cliquer pour ajouter (clic sur la pilule = exclure)" data-action="run-registered" data-reg="${regAction(() => fluxAddToken(x.value, 'common', null, null, true))}">🏷️ ${esc(x.value)}</button>`),
      ...(tt.characteristics || []).slice(0, 4).map(x => `<span class="hint-pill" style="border-style:dashed;cursor:default;">🧩 ${esc(x.value)}</span>`),
    ].join('');
    const conns = ((p.execution_plan || {}).connectors_to_run || []).join(', ');
    const expansions = p.term_expansions || [];
    const expPills = expansions.slice(0, 5).map(e =>
      `<button type="button" class="hint-pill" title="Expansion apprise par la boucle de termes — cliquer pour ajouter" data-action="run-registered" data-reg="${regAction(() => fluxAddToken(e, 'rare', null, null, true))}">➕ ${esc(e)}</button>`
    ).join('');
    box.style.display = 'flex';
    box.innerHTML = `<span class="badge ${mm[0]}" aria-label="Précision estimée de la recherche : ${scorePct} pour cent">${esc(mm[1])} · Précision estimée ${scorePct}%</span>
      ${pills}
      ${expPills ? `<span class="muted" style="font-size:0.72rem;">Suggestions :</span>${expPills}` : ''}
      <span class="muted" style="font-size:0.72rem;">Sources prévues : ${esc(conns || 'searxng')}</span>`;
    _lastFluxPlan = p.execution_plan || {};
    renderEngineToggles(_lastFluxPlan);
  } catch (e) { /* silencieux */ }
}

function renderEngineToggles(plan) {
  const el = document.getElementById('engine-toggles');
  if (!el) return;
  _lastFluxPlan = plan || _lastFluxPlan;
  const recommended = (_lastFluxPlan && _lastFluxPlan.connectors_to_run) || ['searxng'];
  const planArg = _lastFluxPlan ? '_lastFluxPlan' : 'null';
  const defs = [
    ['web', '🔍 Web (SearXNG)', 'searxng'],
    ['social', '🧑‍💻 Social/SOCMINT', 'socmint'],
    ['archives', '🗄️ Archives', 'archivebox'],
    ['deep', '🕳️ Deep Web (Git/PGP/crt.sh)', 'deep_sources'],
    ['spiderfoot', '🕷️ SpiderFoot', 'spiderfoot'],
    ['darkweb', '🕶️ Dark Web (Ahmia passif)', 'darkweb'],
  ];
  el.innerHTML = defs.map(([key, label, conn]) => {
    const on = HubState.engines[key] ? ' on' : '';
    const reco = recommended.indexOf(conn) >= 0 ? ' ★' : '';
    return `<label class="${on}"><input type="checkbox" ${HubState.engines[key] ? 'checked' : ''} onchange="HubState.engines['${key}']=this.checked;renderEngineToggles(${planArg});">${label}${reco}</label>`;
  }).join('') + `<label class="${HubState.autopivotDepth > 0 ? 'on' : ''}">Recherches complémentaires
    <select aria-label="Nombre de recherches complémentaires" onchange="HubState.autopivotDepth=parseInt(this.value,10)||0;const _s=document.getElementById('autopivot-depth');if(_s)_s.value=String(HubState.autopivotDepth);renderEngineToggles(${planArg});">
      ${[0,1,2,3,4,5].map(d => `<option value="${d}" ${HubState.autopivotDepth === d ? 'selected' : ''}>${d} niv.</option>`).join('')}
    </select></label>`;
}

