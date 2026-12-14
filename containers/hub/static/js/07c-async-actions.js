// ---- Lot 4 : Actions asynchrones au clic, Bus SSE & Patching DOM granulaire ----
// Module <= 400 lignes, sans bundler, synchronisé avec NAV_STATE.blockSeq.

let _sseSource = null;
let _sseInvId = '';
let _sseFailCount = 0;
let _pendingActionEls = new Map(); // job_id -> Element

function nextBlockSeq(blockName) {
  const key = String(blockName || 'global');
  NAV_STATE.blockSeq[key] = (NAV_STATE.blockSeq[key] || 0) + 1;
  return NAV_STATE.blockSeq[key];
}

function isSeqFresh(blockName, clientSeq) {
  if (!clientSeq) return true;
  const cur = NAV_STATE.blockSeq[String(blockName || 'global')] || 0;
  return Number(clientSeq) >= cur;
}

async function dispatchAsyncAction(action, payload, opts) {
  const options = opts || {};
  const invId = String(options.invId || HubState.invId || NAV_STATE.activeInvId || '');
  const targetBlock = String(options.targetBlock || 'bloc-2-triage');
  const seq = nextBlockSeq(targetBlock);
  const btnEl = options.el || null;

  if (btnEl && btnEl.classList) btnEl.classList.add('is-loading');

  try {
    const res = await api('/api/actions/dispatch', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({
        inv_id: invId,
        action: String(action),
        payload: payload || {},
        client_seq: seq,
      }),
    });
    if (res && res.job_id && btnEl) {
      _pendingActionEls.set(res.job_id, btnEl);
      // Sécurité : retirer le spinner après 15 s si aucun SSE ack reçu
      setTimeout(() => {
        const el = _pendingActionEls.get(res.job_id);
        if (el && el.classList) el.classList.remove('is-loading');
        _pendingActionEls.delete(res.job_id);
      }, 15000);
    } else if (btnEl && btnEl.classList) {
      btnEl.classList.remove('is-loading');
    }
    if (res && !res.ok && res.error) {
      toast('⚠️ ' + res.error);
    }
    return res;
  } catch (err) {
    if (btnEl && btnEl.classList) btnEl.classList.remove('is-loading');
    toast('⚠️ Action asynchrone échouée : ' + (err && err.message ? err.message : err));
    return {ok: false, error: String(err)};
  }
}

function _patchFindingCardDom(findingId, patch) {
  if (!findingId) return;
  // Mettre à jour en mémoire dans HubState.feed
  const item = (HubState.feed || []).find(f => f.id === findingId);
  if (item && patch) {
    if (patch.triage_state) item.triage_state = patch.triage_state;
    if (typeof patch.confidence === 'number') item.confidence = patch.confidence;
    if (patch.family) item.family = patch.family;
    if (Array.isArray(patch.chips) && patch.chips.length) item.display_chips = patch.chips;
  }
  // Patching DOM ciblé sur la seule carte concernée
  try {
    const card = document.querySelector(`[data-finding-id="${CSS.escape(findingId)}"], .src-card[data-card-id="${CSS.escape(findingId)}"]`);
    if (!card) return;
    if (patch.triage_state) {
      card.setAttribute('data-triage-state', patch.triage_state);
      card.classList.toggle('is-validated', patch.triage_state === 'validated');
      card.classList.toggle('is-rejected', patch.triage_state === 'rejected');
    }
    if (typeof patch.confidence === 'number') {
      const badge = card.querySelector('.conf-badge');
      if (badge) {
        const pct = Math.round(patch.confidence * 100);
        badge.textContent = `🎯 ${pct}%`;
        badge.className = 'conf-badge ' + (pct >= 85 ? 'conf-high' : (pct >= 60 ? 'conf-mid' : 'conf-low'));
      }
    }
  } catch (e) {}
}

function _handleSseEvent(eventType, data, lastEventId) {
  if (!data || typeof data !== 'object') return;
  // Plan d'amélioration §1.4 : préfixes control.* / job.* / connector.* / opsec.*
  // délégués au routeur dédié (11-events-init.js) — pilotage par agent IA.
  if (eventType.startsWith('control.') || eventType.startsWith('job.') ||
      eventType.startsWith('connector.') || eventType.startsWith('opsec.')) {
    if (typeof handleControlSseEvent === 'function') {
      try { handleControlSseEvent(eventType, data, lastEventId); } catch (e) {}
    }
    return;
  }
  if (eventType === 'action.ack') {
    const el = _pendingActionEls.get(data.job_id);
    if (data.state === 'done' || data.state === 'error') {
      if (el && el.classList) el.classList.remove('is-loading');
      _pendingActionEls.delete(data.job_id);
      if (data.state === 'error' && data.error) toast('⚠️ ' + data.error);
    }
    return;
  }

  if (eventType === 'triage.updated') {
    if (!isSeqFresh('bloc-2-triage', data.client_seq)) return;
    const ids = Array.isArray(data.cascade_ids) && data.cascade_ids.length
      ? data.cascade_ids
      : (data.finding_id ? [data.finding_id] : []);
    ids.forEach(fid => {
      _patchFindingCardDom(fid, {
        triage_state: data.triage_state,
        confidence: data.confidence,
        family: data.family,
      });
    });
    if (typeof renderPersonalTree === 'function') renderPersonalTree();
    return;
  }

  if (eventType === 'finding.upserted') {
    if (!isSeqFresh('bloc-3-native', data.client_seq)) return;
    const f = data.finding || {};
    if (f.id) {
      _patchFindingCardDom(f.id, {chips: data.chips || []});
    }
    if (NAV_STATE.activeTab !== 'flux') _markTabActivity('flux');
    return;
  }

  if (eventType === 'pivot.progress') {
    const meta = document.getElementById('live-scan-meta');
    if (meta && data.current_entity) {
      meta.textContent = `Pivot : ${data.current_entity} · En attente : ${data.queue_pending || 0} · Terminés : ${data.queue_done || 0} (+${data.findings_added || 0})`;
    }
    if (data.findings_added > 0 && NAV_STATE.activeTab !== 'flux') _markTabActivity('flux');
    return;
  }

  if (eventType === 'tree.invalidated') {
    if (NAV_STATE.activeTab === 'flux' && typeof loadFluxFeed === 'function') {
      // Rechargement léger en arrière-plan sans perte de focus ni changement d'onglet
      loadFluxFeed();
    } else if (NAV_STATE.activeTab !== 'flux') {
      _markTabActivity('flux');
    }
  }

  // Spec V2 §1.2 : file de triage binaire en temps réel
  if (eventType === 'triage.item_queued') {
    if (NAV_STATE.activeTab !== 'flux') _markTabActivity('flux');
    if (data.shared_infrastructure) toast('⚠️ Élément en attente de triage : infrastructure partagée' + (data.warning_reason ? ' — ' + data.warning_reason : ''));
    return;
  }
  if (eventType === 'triage.item_resolved') {
    if (NAV_STATE.activeTab !== 'flux') _markTabActivity('flux');
    if (typeof renderPersonalTree === 'function') renderPersonalTree();
    if (NAV_STATE.activeTab === 'vault' && typeof loadVault === 'function') loadVault();
    toast(data.status === 'validated' ? '✓ Validé' : (data.status === 'rejected' ? '✕ Refusé' : '⏳ Mis en attente'));
    return;
  }
  if (eventType === 'triage.pipeline_done') {
    toast('🌐 Pipeline réseau passif terminé pour ' + String(data.domain || '').slice(0, 40) + ' (+' + (data.count || 0) + ' artefacts)');
    return;
  }
}

function disconnectSseStream() {
  if (_sseSource) {
    try { _sseSource.close(); } catch (e) {}
    _sseSource = null;
  }
  _sseInvId = '';
  clearRegisteredTimer('sseFallbackPoll');
}

function connectSseStream(invId) {
  const id = String(invId || '').trim();
  if (!id) {
    disconnectSseStream();
    return;
  }
  if (_sseSource && _sseInvId === id && _sseSource.readyState !== 2) return;
  disconnectSseStream();
  if (typeof EventSource === 'undefined') {
    _startSseFallbackPolling(id);
    return;
  }
  _sseInvId = id;
  _sseFailCount = 0;
  try {
    const es = new EventSource('/api/stream?inv_id=' + encodeURIComponent(id));
    _sseSource = es;
    const events = ['action.ack', 'finding.upserted', 'triage.updated', 'pivot.progress', 'tree.invalidated',
      'triage.item_queued', 'triage.item_resolved', 'triage.pipeline_done',
      'control.ui.navigate', 'control.ui.focus_node', 'control.ui.insight', 'control.ui.notify',
      'control.ui.set_search_query', 'control.ui.apply_filter', 'control.ui.open_modal', 'control.state.sync',
      'job.started', 'job.progress', 'job.completed', 'job.failed', 'job.cancel_requested', 'job.cancelled',
      'connector.started', 'connector.entity_found', 'connector.completed', 'connector.failed', 'opsec.alert'];
    events.forEach(evName => {
      es.addEventListener(evName, ev => {
        _sseFailCount = 0;
        try {
          _handleSseEvent(evName, JSON.parse(ev.data || '{}'), ev.lastEventId);
        } catch (e) {}
      });
    });
    es.onopen = () => {
      _sseFailCount = 0;
      clearRegisteredTimer('sseFallbackPoll');
    };
    es.onerror = () => {
      _sseFailCount += 1;
      if (_sseFailCount >= 3) {
        try { es.close(); } catch (e) {}
        _sseSource = null;
        _startSseFallbackPolling(id);
      }
    };
  } catch (e) {
    _startSseFallbackPolling(id);
  }
}

function _startSseFallbackPolling(invId) {
  registerTimer('sseFallbackPoll', () => {
    if (!HubState.invId || HubState.invId !== invId) {
      clearRegisteredTimer('sseFallbackPoll');
      return;
    }
    if (typeof fluxWatchTick === 'function') fluxWatchTick();
  }, 12000);
}

// Délégation dédiée sur #tab-flux pour les boutons data-action normalisés Lot 4
document.addEventListener('click', ev => {
  const invRoot = document.getElementById('tab-flux');
  if (!invRoot || !invRoot.contains(ev.target)) return;
  const el = ev.target.closest('[data-action]');
  if (!el) return;
  const act = el.getAttribute('data-action');
  const asyncActions = new Set([
    'pivot_entity', 'triage_set', 'triage_reject_source', 'archive_url',
    'enrich_deep', 'webcheck', 'socmint', 'forensics', 'confirm_term',
  ]);
  if (!asyncActions.has(act)) return;

  const reg = el.getAttribute('data-reg');
  const regObj = (reg && typeof _actionStore !== 'undefined') ? _actionStore.get(reg) : null;
  const payload = Object.assign({}, regObj || {});
  if (el.getAttribute('data-finding-id')) payload.finding_id = el.getAttribute('data-finding-id');
  if (el.getAttribute('data-triage-state')) payload.triage_state = el.getAttribute('data-triage-state');
  if (el.getAttribute('data-domain')) payload.domain = el.getAttribute('data-domain');
  if (el.getAttribute('data-token')) payload.entity_raw = el.getAttribute('data-token');
  if (el.getAttribute('data-entity-type')) payload.entity_type = el.getAttribute('data-entity-type');
  if (el.getAttribute('data-url')) payload.url = el.getAttribute('data-url');
  if (!payload.core_entity && HubState.invTarget) payload.core_entity = HubState.invTarget;

  dispatchAsyncAction(act, payload, {
    el,
    targetBlock: act.startsWith('triage_') ? 'bloc-2-triage' : 'bloc-3-native',
  });
});

window.addEventListener('beforeunload', disconnectSseStream);

// ---- Synchronisation serveur des refus, requêtes exécutées & calcul des liens validés ----
async function syncServerRejections(invId) {
  if (!invId) return;
  try {
    const res = await api('/api/vault/rejected?inv_id=' + encodeURIComponent(invId));
    if (!res || !res.ok) return;
    if (!HubState.rejectedDomains) HubState.rejectedDomains = new Set();
    (res.domains || []).forEach(d => {
      const dom = extractRootDomain(d.value_norm || d.value_raw || '');
      if (dom) HubState.rejectedDomains.add(dom);
    });
    // Marquer aussi comme exclus tous les tokens dont le domaine racine est refusé
    HubState.tokens.forEach(t => {
      const clean = typeof cleanTokenStr === 'function' ? cleanTokenStr(t.token) : String(t.token || '').trim().replace(/^[-+~]+/, '');
      if (clean && clean.includes('.')) {
        const rd = extractRootDomain(clean);
        if (rd && HubState.rejectedDomains.has(rd)) t.mode = 'exclude';
      }
    });
    const existingNorm = new Set(HubState.tokens.map(t => normMatchKey(t.token)));
    (res.terms || []).forEach(item => {
      const raw = (typeof cleanTokenStr === 'function' ? cleanTokenStr(item.value_raw || item.value_norm || '') : String(item.value_raw || item.value_norm || '').trim().replace(/^[-+~]+/, '').trim());
      if (!raw || (raw.length > 180 && raw.split(/\s+/).length > 12)) return;
      const nk = normMatchKey(raw);
      if (!nk) return;
      const found = HubState.tokens.find(t => normMatchKey(t.token) === nk);
      if (found) {
        found.mode = 'exclude';
        found.token = cleanTokenStr(found.token) || raw;
      } else if (!existingNorm.has(nk)) {
        HubState.tokens.push({
          id: 'tk' + (++_fluxTokenSeq),
          label: raw,
          token: raw,
          tier: 'common',
          kind: fluxInferKind(raw),
          mode: 'exclude',
          sourceUrl: '',
          sourceHost: '',
          citation: 'Refusé précédemment (persisté serveur)',
          origin: 'triaged',
        });
        existingNorm.add(nk);
      }
    });
    savePersonalTree();
  } catch (e) {}
}

async function syncExecutedQueries(invId) {
  if (!invId) return;
  try {
    const res = await api('/api/vault/executed-queries?inv_id=' + encodeURIComponent(invId));
    if (!res || !res.ok) return;
    if (!HubState.executedQueries) HubState.executedQueries = new Set();
    (res.items || []).forEach(it => {
      if (it && it.query_norm) HubState.executedQueries.add(String(it.query_norm));
    });
  } catch (e) {}
}

function countValidatedLinksForFinding(lf) {
  const valTokens = (HubState.tokens || []).filter(t => t.mode !== 'exclude');
  if (!valTokens.length || !lf) return {count: 0, matchedTokens: []};
  const chipNorms = new Set((lf.display_chips || []).map(c => normMatchKey(c.token || c.label || '')).filter(Boolean));
  const hay = normMatchKey([
    lf.title || '', lf.snippet || '', lf.value || '', lf.url || '',
    (lf.matched_qualifiers || []).join(' '),
  ].join(' '));
  const matched = [];
  const seen = new Set();
  valTokens.forEach(t => {
    const nk = normMatchKey(t.token || t.label || '');
    if (!nk || nk.length < 2 || seen.has(nk)) return;
    if (chipNorms.has(nk) || hay.includes(nk)) {
      seen.add(nk);
      matched.push(t.label || t.token);
    }
  });
  return {count: matched.length, matchedTokens: matched};
}

const _SOCIAL_NOISE_SEGMENTS = new Set([
  'posts', 'post', 'photos', 'photo', 'videos', 'video', 'watch', 'reel', 'reels',
  'story.php', 'permalink.php', 'sharer', 'share', 'likes', 'comments', 'groups',
  'events', 'marketplace', 'hashtag', 'explore', 'search', 'status', 'p', 'tv',
]);

// Repère le compte/profil pivot canonique sur un réseau social (regroupe 38 likes/posts -> 1 seul compte pivot)
function extractSocialAccountPivot(url) {
  if (!url) return null;
  try {
    const u = new URL(url);
    const rd = extractRootDomain(u.hostname);
    const segs = u.pathname.split('/').filter(Boolean);
    if (rd === 'facebook.com' || rd === 'fb.com') {
      const pid = u.searchParams.get('id');
      if ((segs[0] === 'profile.php' || segs[0] === 'people') && pid) {
        return {platform: 'facebook.com', account: 'id:' + pid, profileUrl: `https://www.facebook.com/profile.php?id=${encodeURIComponent(pid)}`};
      }
      if (segs[0] === 'people' && segs[1]) {
        const tail = segs[2] ? '/' + segs[2] : '';
        return {platform: 'facebook.com', account: segs[1], profileUrl: `https://www.facebook.com/people/${segs[1]}${tail}`};
      }
      if (segs[0] && !_SOCIAL_NOISE_SEGMENTS.has(segs[0].toLowerCase())) {
        return {platform: 'facebook.com', account: segs[0], profileUrl: `https://www.facebook.com/${segs[0]}`};
      }
      return {platform: 'facebook.com', account: '', profileUrl: ''};
    }
    if (rd === 'linkedin.com' && (segs[0] === 'in' || segs[0] === 'company') && segs[1]) {
      return {platform: 'linkedin.com', account: segs[1], profileUrl: `https://www.linkedin.com/${segs[0]}/${segs[1]}`};
    }
    if ((rd === 'instagram.com' || rd === 'x.com' || rd === 'twitter.com' || rd === 'github.com' || rd === 'tiktok.com') && segs[0] && !_SOCIAL_NOISE_SEGMENTS.has(segs[0].toLowerCase())) {
      const handle = segs[0].replace(/^@/, '');
      return {platform: rd, account: '@' + handle, profileUrl: `https://${rd}/${segs[0]}`};
    }
    if (rd === 'youtube.com' && segs[0] && (segs[0].startsWith('@') || segs[0] === 'channel' || segs[0] === 'c')) {
      const acc = segs[0].startsWith('@') ? segs[0] : (segs[1] || segs[0]);
      return {platform: 'youtube.com', account: acc, profileUrl: `https://www.youtube.com/${segs[0]}${segs[0].startsWith('@') ? '' : '/' + (segs[1] || '')}`};
    }
    if (rd === 'reddit.com' && (segs[0] === 'u' || segs[0] === 'user') && segs[1]) {
      return {platform: 'reddit.com', account: 'u/' + segs[1], profileUrl: `https://www.reddit.com/user/${segs[1]}`};
    }
  } catch (e) {}
  return null;
}

function renderValidatedLinksListHtml(matchedTokens) {
  const list = Array.isArray(matchedTokens) ? matchedTokens.filter(Boolean) : [];
  if (!list.length) return '';
  return `<div class="val-links-list" title="Toutes les informations validées reliées à cette proposition">
    <span class="muted" style="font-size:0.7rem; font-weight:700;">Liens validés (${list.length}) :</span>
    ${list.map(t => `<span class="badge b-ok" style="font-size:0.68rem;">✓ ${esc(t)}</span>`).join('')}
  </div>`;
}

function renderLinkedCitationsHtml(linkedCitations, maxItems) {
  const all = linkedCitations || [];
  if (!all.length) return '';
  const limit = maxItems || 3;
  const renderOne = lc => {
    const citationUrl = safeHttpUrl(lc.url);
    const socialUrl = safeHttpUrl(lc.socialPivot && lc.socialPivot.profileUrl);
    const tokensBadge = (lc.matchedTokens && lc.matchedTokens.length)
      ? `<span class="lc-match">🔗 ${lc.matchedTokens.map(esc).join(' · ')}</span>`
      : '';
    const linkHtml = citationUrl
      ? `<a href="${esc(citationUrl)}" target="_blank" rel="noopener noreferrer" title="${esc(lc.title || lc.url)}">${esc(lc.host || 'source')} ↗</a>`
      : `<span class="muted">${esc(lc.host || 'source')}</span>`;
    const pivHtml = socialUrl
      ? `<a class="lc-pivot" href="${esc(socialUrl)}" target="_blank" rel="noopener noreferrer" title="Compte pivot identifié">👤 ${esc(lc.socialPivot.account || lc.socialPivot.platform)} ↗</a>`
      : '';
    const quoteText = String(lc.snippet || lc.title || '').slice(0, 180);
    return `<div class="linked-citation-item"><div class="lc-hdr">${linkHtml} ${pivHtml} ${tokensBadge}</div>${quoteText ? `<div class="lc-quote">« ${esc(quoteText)} »</div>` : ''}</div>`;
  };
  const head = all.slice(0, limit).map(renderOne).join('');
  const rest = all.slice(limit);
  const moreHtml = rest.length
    ? `<details class="lc-more"><summary class="muted" style="font-size:0.7rem; cursor:pointer;">+ ${rest.length} autre(s) citation(s) liée(s)</summary>${rest.map(renderOne).join('')}</details>`
    : '';
  return `<div class="linked-citations">${head}${moreHtml}</div>`;
}
