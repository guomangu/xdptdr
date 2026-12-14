// ==============================================================================
// Moteur Graphe Relationnel & Timeline (HTML5 Canvas pur, zéro librairie externe)
// ==============================================================================
const CAT_COLORS = {
  identity: '#38bdf8',
  contact: '#a78bfa',
  infra: '#22c55e',
  document: '#f59e0b',
  leak: '#ef4444',
  web: '#94a3b8',
};

let _gNodes = [];
let _gEdges = [];
let _gTimeline = [];
let _gCam = {x: 0, y: 0, scale: 1};
let _gSelectedId = null;
let _gMergeMode = false;
let _gMergeFirstId = null;
let _gCanvasBound = false;
let _graphHasLoaded = false;
let _graphLoadSequence = 0;

function renderGraphLoadStatus(state) {
  const box = document.getElementById('graph-load-status');
  if (!box) return;
  if (state === 'success') {
    box.hidden = true;
    box.removeAttribute('data-state');
    return;
  }
  const failed = state === 'error';
  const stale = failed && _graphHasLoaded;
  box.hidden = false;
  box.dataset.state = failed ? (stale ? 'warning' : 'error') : 'loading';
  box.setAttribute('role', failed && !stale ? 'alert' : 'status');
  box.setAttribute('aria-live', failed && !stale ? 'assertive' : 'polite');
  const message = failed
    ? (stale
      ? 'Impossible d’actualiser le graphe. Les données précédentes restent affichées et peuvent être anciennes.'
      : 'Impossible de charger le graphe. Vérifiez que le Hub est joignable, puis réessayez.')
    : (_graphHasLoaded ? 'Actualisation du graphe…' : 'Chargement du graphe…');
  box.innerHTML = failed
    ? `<span class="view-load-message">${message}</span><span class="view-load-actions"><button type="button" class="sec sm" onclick="loadGraph()">Réessayer</button></span>`
    : `<span class="view-load-message">${message}</span>`;
}

function markGraphInitialLoadFailed() {
  const canvas = document.getElementById('graph-canvas');
  if (canvas) canvas.hidden = true;
  const empty = document.getElementById('graph-empty-state');
  if (empty) empty.hidden = true;
  const count = document.getElementById('timeline-count');
  if (count) count.textContent = '—';
  const strip = document.getElementById('timeline-strip');
  if (strip) strip.textContent = 'La frise est indisponible tant que le chargement a échoué.';
}

async function loadGraph() {
  const sequence = ++_graphLoadSequence;
  const panel = document.getElementById('tab-graph');
  if (panel) panel.setAttribute('aria-busy', 'true');
  renderGraphLoadStatus('loading');
  if (!_graphHasLoaded) {
    const count = document.getElementById('timeline-count');
    if (count) count.textContent = '—';
    const canvas = document.getElementById('graph-canvas');
    if (canvas) canvas.hidden = true;
    const empty = document.getElementById('graph-empty-state');
    if (empty) empty.hidden = true;
    const strip = document.getElementById('timeline-strip');
    if (strip) strip.textContent = 'Chargement de la frise…';
  }
  const sel = document.getElementById('graph-inv-select');
  let prevVal = (sel && sel.value) || (typeof NAV_STATE !== 'undefined' && NAV_STATE.activeInvId) || (typeof HubState !== 'undefined' && HubState.invId) || '';
  try {
    // Populate the folder selector and reject error-shaped responses before rendering zeros.
    const invs = await api('/api/investigations', {requireHttpOk: true});
    if (sequence !== _graphLoadSequence) return false;
    if (!invs || invs.ok !== true || !Array.isArray(invs.items)) throw new Error('invalid investigations response');
    const items = invs.items || [];
    if (sel) {
      sel.innerHTML = '<option value="">🌐 Tout le coffre (vue globale)</option>' +
        items.map(i => {
          const nm = String(i.name || i.id).slice(0, 48);
          return `<option value="${esc(i.id)}">${esc(nm)}</option>`;
        }).join('');
      if (prevVal && items.some(i => i.id === prevVal)) sel.value = prevVal;
      prevVal = sel.value;
    }

    const invId = (sel && sel.value) || prevVal || '';
    const signalOnly = document.getElementById('graph-signal-only') && document.getElementById('graph-signal-only').checked ? '1' : '0';
    const data = await api('/api/vault/graph?inv_id=' + encodeURIComponent(invId) + '&signal_only=' + signalOnly, {requireHttpOk: true});
    if (sequence !== _graphLoadSequence) return false;
    if (!data || data.ok !== true || !Array.isArray(data.nodes) || !Array.isArray(data.edges) || !Array.isArray(data.timeline)) {
      throw new Error('invalid graph response');
    }
    renderCorrelationsBanner('graph-correlations-banner', data.correlations || []);
    renderConflictsPanel('graph-conflicts-panel', data.conflicts || [], invId);
    renderChronoProfileBadge(data.temporal_profile || null);

    const rawNodes = data.nodes;
    _gEdges = data.edges;
    _gTimeline = data.timeline;

    // Disposition radiale + répulsion légère (déterministe, rapide, 0 dépendance)
    const canvas = document.getElementById('graph-canvas');
    const rect = canvas.parentElement.getBoundingClientRect();
    canvas.width = Math.max(480, Math.floor(rect.width));
    canvas.height = Math.max(420, Math.floor(rect.height));
    canvas.hidden = rawNodes.length === 0;
    const empty = document.getElementById('graph-empty-state');
    if (empty) empty.hidden = rawNodes.length > 0;
    const cx = canvas.width / 2;
    const cy = canvas.height / 2;

    const roots = rawNodes.filter(n => n.source === 'target_root');
    const others = rawNodes.filter(n => n.source !== 'target_root');
    const laidOut = [];

    roots.forEach((n, i) => {
      const angle = (i / Math.max(1, roots.length)) * Math.PI * 2;
      const rad = roots.length > 1 ? 85 : 0;
      laidOut.push({...n, x: cx + Math.cos(angle) * rad, y: cy + Math.sin(angle) * rad, r: 16});
    });

    others.forEach((n, i) => {
      const ring = 1 + Math.floor(i / 18);
      const idxInRing = i % 18;
      const countInRing = Math.min(18, others.length - (ring - 1) * 18);
      const angle = (idxInRing / Math.max(1, countInRing)) * Math.PI * 2 + ring * 0.35;
      const rad = 115 + (ring - 1) * 78;
      laidOut.push({...n, x: cx + Math.cos(angle) * rad, y: cy + Math.sin(angle) * rad, r: 9});
    });

    _gNodes = laidOut;
    _gCam = {x: 0, y: 0, scale: 1};
    bindGraphCanvasEvents();
    drawGraph();
    renderTimeline();
    _graphHasLoaded = true;
    renderGraphLoadStatus('success');
    return true;
  } catch (e) {
    if (sequence !== _graphLoadSequence) return false;
    renderGraphLoadStatus('error');
    if (!_graphHasLoaded) markGraphInitialLoadFailed();
    return false;
  } finally {
    if (sequence === _graphLoadSequence && panel) panel.removeAttribute('aria-busy');
  }
}

function drawGraph() {
  const canvas = document.getElementById('graph-canvas');
  if (!canvas) return;
  const ctx = canvas.getContext('2d');
  ctx.clearRect(0, 0, canvas.width, canvas.height);

  ctx.save();
  ctx.translate(canvas.width / 2 + _gCam.x, canvas.height / 2 + _gCam.y);
  ctx.scale(_gCam.scale, _gCam.scale);
  ctx.translate(-canvas.width / 2, -canvas.height / 2);

  const byId = new Map(_gNodes.map(n => [n.id, n]));

  // Arêtes
  ctx.lineWidth = 1.2 / _gCam.scale;
  for (const e of _gEdges) {
    const a = byId.get(e.src_finding_id);
    const b = byId.get(e.dst_finding_id);
    if (!a || !b) continue;
    ctx.strokeStyle = 'rgba(148, 163, 184, 0.32)';
    ctx.beginPath();
    ctx.moveTo(a.x, a.y);
    ctx.lineTo(b.x, b.y);
    ctx.stroke();

    if (_gCam.scale >= 0.85) {
      const mx = (a.x + b.x) / 2;
      const my = (a.y + b.y) / 2;
      ctx.fillStyle = 'rgba(148, 163, 184, 0.65)';
      ctx.font = `${Math.max(8, 9 / _gCam.scale)}px monospace`;
      ctx.fillText(e.relation_type || '', mx + 3, my - 3);
    }
  }

  // Nœuds
  for (const n of _gNodes) {
    const color = Object.prototype.hasOwnProperty.call(CAT_COLORS, n.category) ? CAT_COLORS[n.category] : '#94a3b8';
    ctx.beginPath();
    ctx.arc(n.x, n.y, n.r, 0, Math.PI * 2);
    ctx.fillStyle = n.source === 'target_root' ? '#f8fafc' : color;
    ctx.fill();

    if (n.id === _gSelectedId || n.id === _gMergeFirstId) {
      ctx.lineWidth = 3 / _gCam.scale;
      ctx.strokeStyle = n.id === _gMergeFirstId ? '#f59e0b' : '#ffffff';
      ctx.stroke();
    } else if (n.source === 'target_root') {
      ctx.lineWidth = 2.5 / _gCam.scale;
      ctx.strokeStyle = color;
      ctx.stroke();
    }

    const label = (n.source === 'target_root' ? n.target : (n.title || n.value || '')).slice(0, 26);
    ctx.fillStyle = '#e2e8f0';
    ctx.font = `${n.source === 'target_root' ? 'bold ' : ''}${Math.max(9, 10 / _gCam.scale)}px sans-serif`;
    ctx.fillText(label, n.x + n.r + 4, n.y + 3);
  }
  ctx.restore();
}

function screenToWorld(canvas, sx, sy) {
  const wx = (sx - canvas.width / 2 - _gCam.x) / _gCam.scale + canvas.width / 2;
  const wy = (sy - canvas.height / 2 - _gCam.y) / _gCam.scale + canvas.height / 2;
  return {x: wx, y: wy};
}

function bindGraphCanvasEvents() {
  if (_gCanvasBound) return;
  _gCanvasBound = true;
  const canvas = document.getElementById('graph-canvas');
  let dragging = false, moved = false, lastX = 0, lastY = 0;

  canvas.addEventListener('mousedown', e => {
    dragging = true; moved = false; lastX = e.clientX; lastY = e.clientY;
  });
  window.addEventListener('mouseup', () => { dragging = false; });
  window.addEventListener('mousemove', e => {
    if (!dragging) return;
    const dx = e.clientX - lastX, dy = e.clientY - lastY;
    if (Math.abs(dx) + Math.abs(dy) > 2) moved = true;
    _gCam.x += dx; _gCam.y += dy;
    lastX = e.clientX; lastY = e.clientY;
    drawGraph();
  });
  canvas.addEventListener('wheel', e => {
    e.preventDefault();
    graphZoom(e.deltaY < 0 ? 1.12 : 0.89);
  }, {passive: false});

  canvas.addEventListener('click', e => {
    if (moved) return;
    const rect = canvas.getBoundingClientRect();
    const pt = screenToWorld(canvas, e.clientX - rect.left, e.clientY - rect.top);
    let hit = null;
    for (const n of _gNodes) {
      const dist = Math.hypot(n.x - pt.x, n.y - pt.y);
      if (dist <= n.r + 6) { hit = n; break; }
    }
    if (hit) onGraphNodeClick(hit);
  });
}

function graphZoom(factor) {
  _gCam.scale = Math.max(0.25, Math.min(4.0, _gCam.scale * factor));
  drawGraph();
}

function graphResetView() {
  _gCam = {x: 0, y: 0, scale: 1};
  drawGraph();
}

function toggleMergeMode() {
  _gMergeMode = !_gMergeMode;
  _gMergeFirstId = null;
  document.getElementById('graph-merge-bar').style.display = _gMergeMode ? 'block' : 'none';
  document.getElementById('graph-merge-status').textContent = '';
  document.getElementById('btn-merge-mode').className = _gMergeMode ? 'sm' : 'sec sm';
  drawGraph();
}

async function onGraphNodeClick(node) {
  if (_gMergeMode) {
    if (!_gMergeFirstId) {
      _gMergeFirstId = node.id;
      document.getElementById('graph-merge-status').textContent = ` · 1er nœud sélectionné : ${node.title || node.value}. Cliquez sur le 2e nœud.`;
      drawGraph();
      return;
    }
    if (_gMergeFirstId === node.id) return;
    const res = await api('/api/vault/merge', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({keep_id: _gMergeFirstId, merge_id: node.id})
    });
    toggleMergeMode();
    if (res.ok) {
      const invId = document.getElementById('graph-inv-select') ? document.getElementById('graph-inv-select').value : '';
      await api('/api/vault/reclassify', {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({inv_id: invId})
      });
      toast('Deux nœuds fusionnés et arbre recalculé avec succès !');
      refreshActiveViews();
    } else {
      toast(res.error || 'Fusion impossible.');
    }
    return;
  }

  _gSelectedId = node.id;
  drawGraph();
  const rels = _gEdges.filter(e => e.src_finding_id === node.id || e.dst_finding_id === node.id);
  const sourceUrl = safeHttpUrl(node.url);
  const pivotAction = regAction(() => pivotTarget(node.value || node.target || ''));
  const vaultAction = regAction(() => openVaultForInv(node.inv_id));
  const webcheckAction = regAction(() => runWebCheck(sourceUrl, node.inv_id || '', node.target || ''));
  const archiveAction = regAction(() => { switchTab('vault'); openOfflineArchive(node.archive_id, 'Archive'); });
  const famLabels = {
    'family:direct': '🎯 Cible directe',
    'family:ecosystem': '🔗 Écosystème lié',
    'family:homonym': '👥 Homonyme',
    'family:noise': '🌫️ Bruit lexical',
  };
  const famCls = node.family === 'family:direct' ? 'b-ok' : (node.family === 'family:ecosystem' ? 'b-info' : 'b-warn');
  document.getElementById('graph-node-inspector').innerHTML = `
    <div style="margin-bottom:8px; display:flex; flex-wrap:wrap; gap:6px; align-items:center;">
      <span class="badge b-ok">${esc(CAT_COLORS[node.category] ? CAT_LABELS[node.category] : node.category)}</span>
      ${node.family ? `<span class="badge ${famCls}">${famLabels[node.family] || esc(node.family)}</span>` : ''}
      <span class="badge b-info">${esc(node.source)}</span>
      <span class="muted">conf ${Math.round((node.confidence ?? 0.85) * 100)}%</span>
    </div>
    <div style="font-weight:700; margin-bottom:6px;">${esc(node.title || node.value)}</div>
    <div class="url" style="margin-bottom:8px;">${esc(node.url || node.value || '')}</div>
    <div class="muted" style="margin-bottom:8px;">${esc(node.snippet || '')}</div>
    <div class="chips" style="margin-bottom:10px;">
      ${node.data_type ? `<span class="tree-tag-mini">${esc(node.data_type)}</span>` : ''}
      ${node.data_domain ? `<span class="tree-tag-mini">${esc(node.data_domain)}</span>` : ''}
      ${node.art_domain && node.art_domain !== 'art:general' ? `<span class="tree-tag-mini">${esc(node.art_domain)}</span>` : ''}
      ${node.specificity_tier ? `<span class="tree-tag-mini">${esc(node.specificity_tier)}</span>` : ''}
      ${node.external_uid ? `<span class="tree-tag-mini">UID: ${esc(node.external_uid)}</span>` : ''}
      ${node.anchor_score != null ? `<span class="tree-tag-mini">ancrage: ${Math.round(node.anchor_score * 100)}%</span>` : ''}
    </div>
    ${node.primary_profile_path ? `<div style="font-size:0.78rem; margin-bottom:6px;">🧬 Profil : <strong>${esc(node.primary_profile_path)}</strong></div>` : ''}
    ${(node.created_at_ext || node.updated_at_ext || node.closed_at_ext) ? `<div class="muted" style="font-size:0.76rem; margin-bottom:6px;">🕒 Cycle de vie : ${node.created_at_ext ? 'Créé ' + esc(node.created_at_ext.slice(0, 10)) : ''} ${node.updated_at_ext ? '· MAJ ' + esc(node.updated_at_ext.slice(0, 10)) : ''} ${node.closed_at_ext ? '· Clos ' + esc(node.closed_at_ext.slice(0, 10)) : ''}</div>` : ''}
    <div class="muted" style="font-size:0.78rem; margin-bottom:10px;">Observé : ${esc(node.observed_at || node.created_at)} · Relations : ${rels.length}</div>
    <div class="row">
      <button type="button" class="sm" data-action="run-registered" data-reg="${pivotAction}">🎯 Pivoter</button>
      ${node.inv_id ? `<button type="button" class="sec sm" data-action="run-registered" data-reg="${vaultAction}">🌲 Voir dans l'Arbre</button>` : ''}
      ${sourceUrl ? `<button type="button" class="sec sm" data-action="run-registered" data-reg="${webcheckAction}">🌐 Web-Check</button>` : ''}
      ${node.archive_id ? `<button type="button" class="sec sm" data-action="run-registered" data-reg="${archiveAction}">📖 Archive</button>` : ''}
    </div>
  `;
}

function renderChronoProfileBadge(profile) {
  const el = document.getElementById('chrono-profile-badge');
  if (!el) return;
  if (!profile || !profile.samples || profile.estimated_utc_offset === null || profile.estimated_utc_offset === undefined) {
    el.style.display = 'none';
    return;
  }
  const off = profile.estimated_utc_offset >= 0 ? `+${profile.estimated_utc_offset}` : `${profile.estimated_utc_offset}`;
  const sw = Array.isArray(profile.sleep_window_utc) ? `${String(profile.sleep_window_utc[0]).padStart(2, '0')}h–${String(profile.sleep_window_utc[1]).padStart(2, '0')}h UTC` : '';
  el.style.display = 'inline-block';
  el.className = 'badge b-info';
  el.textContent = `🕒 Profil circadien : UTC${off} · Sommeil ${sw} (${profile.samples} évts)`;
}

function renderConflictsPanel(containerId, conflicts, invId) {
  const el = document.getElementById(containerId);
  if (!el) return;
  if (!conflicts || !conflicts.length) {
    el.innerHTML = '';
    return;
  }
  el.innerHTML = `
    <div class="card" style="border:1px solid #f59e0b; background:rgba(245,158,11,0.07); margin-bottom:12px;">
      <h2><span>⚖️ Arbitrage humain des contradictions CONFLICTS_WITH (${conflicts.length})</span></h2>
      ${conflicts.map(c => {
        const conflictInvId = invId || c.inv_id || '';
        const confirmAction = regAction(() => resolveConflictAction(conflictInvId, c.src_id, c.dst_id, 'confirm_homonym'));
        const mergeAction = regAction(() => resolveConflictAction(conflictInvId, c.src_id, c.dst_id, 'force_merge'));
        return `
        <div style="display:flex; flex-wrap:wrap; align-items:center; justify-content:space-between; gap:8px; padding:8px 10px; margin-bottom:6px; background:var(--deep); border-radius:8px; border:1px solid var(--deep);">
          <div style="min-width:260px; flex:1;">
            <div style="font-weight:600;">${esc(c.src_title)} <span style="color:#f59e0b;">⚡ CONFLICTS_WITH ⚡</span> ${esc(c.dst_title)}</div>
            <div class="muted" style="font-size:0.76rem;">${esc(c.evidence || 'Contradiction factuelle ou chronologique détectée')} ${c.resolved ? '· <span style="color:#22c55e;">Arbitré</span>' : ''}</div>
          </div>
          <div class="row" style="gap:6px;">
            <button type="button" class="sec sm" data-action="run-registered" data-reg="${confirmAction}">✅ Confirmer homonyme distinct</button>
            <button type="button" class="sm" data-action="run-registered" data-reg="${mergeAction}">🔗 Forcer la fusion</button>
          </div>
        </div>
      `;}).join('')}
    </div>
  `;
}

async function resolveConflictAction(invId, srcId, dstId, action) {
  const res = await api('/api/vault/conflict/resolve', {
    method: 'POST',
    body: JSON.stringify({inv_id: invId, src_id: srcId, dst_id: dstId, action}),
  });
  if (res.ok) {
    toast(action === 'force_merge' ? '🔗 Nœuds fusionnés (conflit levé)' : '✅ Homonyme distinct confirmé');
    await loadGraph();
    if (document.getElementById('tab-vault').classList.contains('active')) loadVault();
  } else {
    toast('❌ ' + (res.error || 'Erreur arbitrage'));
  }
}

function renderTimeline() {
  document.getElementById('timeline-count').textContent = _gTimeline.length;
  const strip = document.getElementById('timeline-strip');
  if (!_gTimeline.length) {
    strip.innerHTML = '<span class="muted">Aucun événement chronologique dans cette vue.</span>';
    return;
  }
  strip.innerHTML = _gTimeline.slice(-60).map(t => {
    const col = Object.prototype.hasOwnProperty.call(CAT_COLORS, t.category) ? CAT_COLORS[t.category] : '#94a3b8';
    const life = [
      t.created_at_ext ? `C:${t.created_at_ext.slice(0, 10)}` : '',
      t.updated_at_ext ? `U:${t.updated_at_ext.slice(0, 10)}` : '',
      t.closed_at_ext ? `X:${t.closed_at_ext.slice(0, 10)}` : '',
    ].filter(Boolean).join(' · ');
    const focusAction = regAction(() => focusGraphNode(t.id));
    return `
      <div class="tl-item" role="button" tabindex="0" data-action="run-registered" data-reg="${focusAction}">
        <div style="display:flex; align-items:center; gap:6px; margin-bottom:4px;">
          <span class="dot" style="background:${col};"></span>
          <span class="muted" style="font-size:0.72rem;">${esc(t.ts)}</span>
        </div>
        <div style="font-weight:600; white-space:nowrap; overflow:hidden; text-overflow:ellipsis;">${esc(t.title)}</div>
        <div class="muted" style="font-size:0.72rem;">${esc(t.source)} · ${Math.round((t.confidence ?? 0.85) * 100)}%${life ? ' · ' + esc(life) : ''}</div>
      </div>
    `;
  }).join('');
}

function focusGraphNode(id) {
  const n = _gNodes.find(x => x.id === id);
  if (!n) return;
  onGraphNodeClick(n);
}

// ==============================================================================
// Symbiose inter-onglets, Boîte à outils directe, Audit HMAC en lot & MCP
// ==============================================================================
