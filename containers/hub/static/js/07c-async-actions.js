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

function _handleSseEvent(eventType, data) {
  if (!data || typeof data !== 'object') return;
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
    const events = ['action.ack', 'finding.upserted', 'triage.updated', 'pivot.progress', 'tree.invalidated'];
    events.forEach(evName => {
      es.addEventListener(evName, ev => {
        _sseFailCount = 0;
        try {
          _handleSseEvent(evName, JSON.parse(ev.data || '{}'));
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
    const existingNorm = new Set(HubState.tokens.map(t => normMatchKey(t.token)));
    (res.terms || []).forEach(item => {
      const raw = String(item.value_raw || item.value_norm || '').trim();
      const nk = normMatchKey(raw);
      if (!nk) return;
      const found = HubState.tokens.find(t => normMatchKey(t.token) === nk);
      if (found) {
        found.mode = 'exclude';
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

function renderLinkedCitationsHtml(linkedCitations, maxItems) {
  const list = (linkedCitations || []).slice(0, maxItems || 2);
  if (!list.length) return '';
  return `<div class="linked-citations">${list.map(lc => {
    const tokensBadge = (lc.matchedTokens && lc.matchedTokens.length)
      ? `<span class="lc-match">🔗 ${lc.matchedTokens.slice(0, 3).map(esc).join(' · ')}</span>`
      : '';
    const linkHtml = lc.url
      ? `<a href="${esc(lc.url)}" target="_blank" rel="noreferrer" title="${esc(lc.title || lc.url)}">${esc(lc.host || 'source')} ↗</a>`
      : `<span class="muted">${esc(lc.host || 'source')}</span>`;
    const quoteText = String(lc.snippet || lc.title || '').slice(0, 180);
    return `<div class="linked-citation-item"><div class="lc-hdr">${linkHtml} ${tokensBadge}</div>${quoteText ? `<div class="lc-quote">« ${esc(quoteText)} »</div>` : ''}</div>`;
  }).join('')}</div>`;
}
