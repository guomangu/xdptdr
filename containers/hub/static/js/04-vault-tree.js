function setVaultViewMode(mode) {
  _vaultViewMode = mode === 'list' ? 'list' : 'tree';
  const toggle = document.getElementById('vault-view-toggle');
  if (toggle) {
    toggle.querySelectorAll('button').forEach(b => b.classList.toggle('active', b.dataset.mode === _vaultViewMode));
  }
  const treeEl = document.getElementById('vault-tree-view');
  const listEl = document.getElementById('vault-findings-list');
  const ctrlEl = document.getElementById('vault-tree-controls');
  const sigEl = document.getElementById('vault-signal-bar');
  if (treeEl) treeEl.style.display = _vaultViewMode === 'tree' ? 'block' : 'none';
  if (listEl) listEl.style.display = _vaultViewMode === 'list' ? 'block' : 'none';
  if (ctrlEl) ctrlEl.style.display = _vaultViewMode === 'tree' ? 'flex' : 'none';
  if (sigEl) sigEl.style.display = _vaultViewMode === 'tree' ? 'block' : 'none';
}






function toggleVaultTag(tag) {
  if (_vaultSelectedTags.has(tag)) _vaultSelectedTags.delete(tag);
  else _vaultSelectedTags.add(tag);
  loadVault();
}

function clearVaultTags() {
  _vaultSelectedTags.clear();
  loadVault();
}

function renderBiaxialFilterBar(containerId, tagsData, selectedSet, toggleFnName, clearFnName) {
  const el = document.getElementById(containerId);
  if (!el) return;
  const byDomain = tagsData.by_domain || {};
  const byType = tagsData.by_type || {};
  const domLabels = (tagsData.labels && tagsData.labels.domains) || {};
  const typeLabels = (tagsData.labels && tagsData.labels.types) || {};
  const domKeys = Object.keys(byDomain);
  const typeKeys = Object.keys(byType);

  if (!domKeys.length && !typeKeys.length) {
    el.style.display = 'none';
    el.innerHTML = '';
    return;
  }

  el.style.display = 'flex';
  const domPills = domKeys.map(k => {
    const active = selectedSet.has(k) ? 'active' : '';
    const lbl = domLabels[k] || k.replace('domain:', '');
    const actionId = regAction(() => toggleVaultTag(k));
    return `<span class="tax-pill ${active}" role="button" tabindex="0" data-action="run-registered" data-reg="${actionId}">${esc(lbl)} <span class="cnt">${esc(byDomain[k])}</span></span>`;
  }).join('');

  const typePills = typeKeys.slice(0, 14).map(k => {
    const active = selectedSet.has(k) ? 'active' : '';
    const lbl = typeLabels[k] || k.replace('type:', '');
    const actionId = regAction(() => toggleVaultTag(k));
    return `<span class="tax-pill ${active}" role="button" tabindex="0" data-action="run-registered" data-reg="${actionId}">${esc(lbl)} <span class="cnt">${esc(byType[k])}</span></span>`;
  }).join('');

  const clearBtn = selectedSet.size > 0
    ? `<button type="button" class="sec sm" data-action="run-registered" data-reg="${regAction(() => clearVaultTags())}">✕ Réinitialiser (${selectedSet.size})</button>`
    : '';

  el.innerHTML = `
    <div class="tax-row">
      <span class="tax-row-label">Domaines</span>
      ${domPills || '<span class="muted">—</span>'}
      ${clearBtn}
    </div>
    <div class="tax-row">
      <span class="tax-row-label">Types</span>
      ${typePills || '<span class="muted">—</span>'}
    </div>
  `;
}

function renderSignalBar(containerId, stats) {
  const el = document.getElementById(containerId);
  if (!el) return;
  const toCount = value => {
    const n = Number(value);
    return Number.isFinite(n) ? Math.max(0, n) : 0;
  };
  const total = toCount(stats.total_findings);
  if (!total) {
    el.innerHTML = '';
    return;
  }
  const bf = stats.by_family || {};
  const d = toCount(bf['family:direct']);
  const e = toCount(bf['family:ecosystem']);
  const h = toCount(bf['family:homonym']);
  const n = toCount(bf['family:noise']);
  const pct = v => Math.round((v / total) * 100);
  el.innerHTML = `
    <div class="signal-bar-wrap">
      <div class="signal-bar">
        <div class="signal-seg-direct" style="width:${(d/total)*100}%;" title="Cible directe : ${d}"></div>
        <div class="signal-seg-eco" style="width:${(e/total)*100}%;" title="Écosystème lié : ${e}"></div>
        <div class="signal-seg-hom" style="width:${(h/total)*100}%;" title="Homonymes : ${h}"></div>
        <div class="signal-seg-noise" style="width:${(n/total)*100}%;" title="Bruit lexical : ${n}"></div>
      </div>
      <div class="signal-legend">
        <span>
          <strong style="color:#22c55e;">● Direct ${pct(d)}%</strong> (${d}) ·
          <strong style="color:#38bdf8;">● Écosystème ${pct(e)}%</strong> (${e}) ·
          <strong style="color:#f59e0b;">● Homonymes ${pct(h)}%</strong> (${h}) ·
          <strong style="color:#94a3b8;">● Bruit ${pct(n)}%</strong> (${n})
        </span>
        <span>Signal utile : <strong>${pct(d + e)}%</strong></span>
      </div>
    </div>
  `;
}

function toggleTreeNode(hdrEl) {
  const node = hdrEl.closest('.tree-node');
  if (node) node.classList.toggle('open');
}

function expandAllTree(containerId, open) {
  const root = document.getElementById(containerId);
  if (!root) return;
  root.querySelectorAll('.tree-node').forEach(n => n.classList.toggle('open', open));
}

function _findMainIdentityFindingId(treeRoots) {
  for (const r of treeRoots || []) {
    if (r.key === 'family:direct' || r.key === 'family:ecosystem') {
      for (const ch of r.children || []) {
        if (ch.primary_finding_id) return ch.primary_finding_id;
      }
    }
  }
  return '';
}

function renderRecursiveTree(containerId, treeRoots, opts = {}) {
  const el = document.getElementById(containerId);
  if (!el) return;
  if (!treeRoots || !treeRoots.length) {
    el.innerHTML = '<p class="muted">Aucune découverte pour ces filtres. Lancez une investigation ou réinitialisez les tags.</p>';
    return;
  }
  const mainIdentityId = _findMainIdentityFindingId(treeRoots);
  const invId = opts.invId || '';
  const target = opts.target || '';
  const context = opts.context || 'vault';

  function renderLeaf(lf) {
    const sourceUrl = safeHttpUrl(lf.url);
    const archiveAction = regAction((el, e) => { e.stopPropagation(); archiveOneUrl(sourceUrl, lf.title || '', lf.inv_id || invId, lf.target || target, el, false); });
    const pngAction = regAction((el, e) => { e.stopPropagation(); archiveOneUrl(sourceUrl, lf.title || '', lf.inv_id || invId, lf.target || target, el, true); });
    const webcheckAction = regAction((el, e) => { e.stopPropagation(); runWebCheck(sourceUrl, lf.inv_id || invId, lf.target || target); });
    const forensicAction = regAction((el, e) => { e.stopPropagation(); inspectDocumentForensics(sourceUrl, lf.inv_id || invId, lf.target || target, el); });
    const offlineAction = regAction((el, e) => { e.stopPropagation(); openOfflineArchive(lf.archive_id || '', lf.title || lf.url || ''); });
    const pivotAction = regAction((el, e) => { e.stopPropagation(); pivotTarget(lf.value || lf.target || ''); });
    const confPct = Math.round((lf.confidence ?? 0.5) * 100);
    const confCls = confPct >= 85 ? 'b-ok' : (confPct >= 60 ? 'b-info' : 'b-warn');
    const visTags = (lf.tags || []).filter(t => t.startsWith('type:') || t.startsWith('art:') || t.startsWith('vitality:') || t.startsWith('qual:')).filter(t => t !== 'art:general' && t !== 'vitality:date_inconnue').slice(0, 5);
    const mqHtml = (lf.matched_qualifiers || []).map(m => `<span class="badge b-ok">✓ ${esc(m)}</span>`).join('');
    return `
      <div class="result-item" style="margin-bottom:8px;">
        <div class="row" style="justify-content:space-between;">
          <div class="title">${sourceUrl ? `<a href="${esc(sourceUrl)}" target="_blank" rel="noopener noreferrer">${esc(lf.title || lf.url)}</a>` : esc(lf.title || lf.value)}</div>
          <span class="badge ${confCls}">${confPct}%</span>
        </div>
        ${lf.url ? `<div class="url">${esc(lf.url)}</div>` : `<div class="url">${esc(lf.value)}</div>`}
        ${lf.snippet ? `<div class="snippet">${esc(lf.snippet)}</div>` : ''}
        <div class="meta">
          <span class="badge b-info">${esc(lf.source || 'hub')}</span>
          ${mqHtml}
          ${visTags.map(t => `<span class="tree-tag-mini">${esc(t)}</span>`).join('')}
          <span class="muted">${esc(lf.observed_at || lf.created_at || '')}</span>
          ${lf.archive_id
            ? `<button type="button" class="sm" data-action="run-registered" data-reg="${offlineAction}">📖 Lire hors-ligne</button>`
            : (sourceUrl ? `<button type="button" class="sec sm" data-action="run-registered" data-reg="${archiveAction}">📦 Archiver</button>` : '')}
          ${sourceUrl ? `<button type="button" class="sec sm" data-action="run-registered" data-reg="${pngAction}">📸 PNG</button>` : ''}
          ${sourceUrl ? `<button type="button" class="sec sm" data-action="run-registered" data-reg="${webcheckAction}">🌐 Web-Check</button>` : ''}
          ${(lf.category === 'document' && sourceUrl) ? `<button type="button" class="sec sm" data-action="run-registered" data-reg="${forensicAction}">🔬 Forensics</button>` : ''}
          <button type="button" class="sec sm" data-action="run-registered" data-reg="${pivotAction}">Pivot</button>
        </div>
      </div>
    `;
  }

  function renderNode(node) {
    const isOpen = !!node.default_expanded;
    const profCls = node.node_type === 'profile_root' ? ' profile-root' : (node.node_type === 'sub_profile' ? ' sub-profile' : (node.node_type === 'sub_sub_profile' ? ' sub-sub-profile' : ''));
    const familyCls = node.node_type === 'family' ? (' ' + String(node.key || '').replace(/[^a-zA-Z0-9_-]/g, '-').slice(0, 80)) : '';
    const famCls = familyCls + profCls;
    const lvlText = node.node_type === 'profile_root' ? 'PROFIL' : (node.node_type === 'sub_profile' ? 'SOUS-PROFIL' : (node.node_type === 'sub_sub_profile' ? 'SOUS-SOUS-PROFIL' : (node.level_label || ('P' + node.depth))));
    const confPct = Math.round((node.max_confidence ?? 0) * 100);
    const confCls = confPct >= 85 ? 'b-ok' : (confPct >= 60 ? 'b-info' : 'b-warn');
    const isQuietFamily = node.node_type === 'family' && (node.key === 'family:homonym' || node.key === 'family:noise');
    const idCount = Number(node.identity_count) || (node.children ? node.children.length : 0);

    // Actions contextuelles par type de palier
    let actionsHtml = '';
    if (node.node_type === 'identity') {
      const canMerge = mainIdentityId && node.primary_finding_id && node.primary_finding_id !== mainIdentityId;
      if (canMerge) {
        const mergeAction = regAction((el, e) => { e.stopPropagation(); mergeIdentityWithMain(mainIdentityId, node.primary_finding_id, invId, context, el); });
        actionsHtml += `<button type="button" class="sec sm" data-action="run-registered" data-reg="${mergeAction}">🔗 Fusionner avec principale</button>`;
      }
      if (node.primary_target) {
        const pivotAction = regAction((el, e) => { e.stopPropagation(); pivotTarget(node.primary_target); });
        actionsHtml += `<button type="button" class="sec sm" data-action="run-registered" data-reg="${pivotAction}" title="Chercher à partir de cette information">🔄 Rechercher à partir de cette piste</button>`;
      }
    } else if (node.depth >= 2 && node.urls && node.urls.length) {
      const branchUrls = node.urls.slice();
      const archiveAction = regAction((el, e) => { e.stopPropagation(); archiveBranchUrls(branchUrls, invId, target, el); });
      actionsHtml += `<button type="button" class="sec sm" data-action="run-registered" data-reg="${archiveAction}">📦 Archiver branche (${node.urls.length})</button>`;
    }

    const domBadges = Object.keys(node.tags_summary || {})
      .filter(t => t.startsWith('type:') || t.startsWith('qual:'))
      .slice(0, 3)
      .map(t => `<span class="tree-tag-mini">${esc(t.replace(/^(type|qual):/, ''))}</span>`)
      .join('');

    const compactHint = isQuietFamily
      ? `<span class="tree-compact-hint">— ${esc(idCount)} groupe(s), ${esc(node.total_leaves)} élément(s) masqué(s) par défaut</span>`
      : '';

    const childrenHtml = (node.children || []).map(renderNode).join('');
    const leavesHtml = (node.leaves || []).map(renderLeaf).join('');

    const rawChance = Number(node.chance_pct);
    const hasChance = node.chance_pct !== undefined && node.chance_pct !== null && Number.isFinite(rawChance);
    const chancePct = hasChance ? Math.min(100, Math.max(0, rawChance)) : 0;
    const chanceColor = chancePct >= 80 ? '#22c55e' : (chancePct >= 50 ? '#38bdf8' : '#f59e0b');
    const chanceBadge = hasChance
      ? `<span class="chance-meter" title="Chance cible estimée (modèle bayésien)"><span class="chance-track"><span class="chance-fill" style="width:${Math.max(5, chancePct)}%; background:${chanceColor};"></span></span><span style="color:${chanceColor};">${chancePct}%</span></span>`
      : `<span class="badge ${confCls}">${confPct}%</span>`;

    const softHtml = (node.soft_candidates && node.soft_candidates.length)
      ? node.soft_candidates.map(sc => {
        const chanceRaw = Number(sc.chance_pct);
        const softChance = Number.isFinite(chanceRaw) ? Math.min(100, Math.max(0, chanceRaw)) : 0;
        const profilePath = node.profile_path || node.label || '';
        const confirmAction = regAction((el, e) => { e.stopPropagation(); confirmProfileHyp(invId, sc.id, profilePath, 'confirm'); });
        const rejectAction = regAction((el, e) => { e.stopPropagation(); confirmProfileHyp(invId, sc.id, profilePath, 'reject'); });
        return `
          <div class="result-item" style="margin-bottom:6px; border:1px dashed #64748b; background:var(--deep);">
            <div class="row" style="justify-content:space-between; gap:8px;">
              <div style="font-size:0.82rem;">
                <span class="badge b-warn">🔀 Hypothèse ${softChance}%</span>
                <strong>${esc(sc.title)}</strong>
              </div>
              <div class="row" style="gap:4px;">
                <button type="button" class="sm" data-action="run-registered" data-reg="${confirmAction}">✓ Confirmer ici</button>
                <button type="button" class="sec sm" data-action="run-registered" data-reg="${rejectAction}">✕ Écarter</button>
              </div>
            </div>
          </div>
        `;
      }).join('')
      : '';

    return `
      <div class="tree-node${famCls}${isOpen ? ' open' : ''}">
        <div class="tree-hdr" onclick="toggleTreeNode(this)">
          <div class="tree-hdr-left">
            <span class="tree-caret">▸</span>
            <span class="tree-lvl">${esc(lvlText)}</span>
            <span class="tree-label">${esc(node.label)}</span>
            <span class="badge b-info">${esc(node.total_leaves)}</span>
            ${chanceBadge}
            ${domBadges}
            ${compactHint}
          </div>
          <div class="tree-actions">${actionsHtml}</div>
        </div>
        <div class="tree-body">
          ${childrenHtml}
          ${leavesHtml}
          ${softHtml}
        </div>
      </div>
    `;
  }

  el.innerHTML = treeRoots.map(renderNode).join('');
}

async function archiveBranchUrls(urls, invId, target, btn) {
  if (!urls || !urls.length) return;
  if (btn) { btn.disabled = true; btn.textContent = '⏳ Archivage...'; }
  const res = await api('/api/archive/batch', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({urls: urls.slice(0, 10), inv_id: invId, target})
  });
  if (res.ok) {
    if (btn) btn.textContent = `✅ ${res.queued} en file`;
    toast(`Archivage hors-ligne lancé pour ${res.queued} URL(s) de la branche !`);
  } else {
    if (btn) { btn.disabled = false; btn.textContent = '📦 Archiver branche'; }
    toast(res.error || 'Échec de l\'archivage en lot.');
  }
}

async function mergeIdentityWithMain(mainId, nodeId, invId, context, btn) {
  if (btn) { btn.disabled = true; btn.textContent = '⏳ Fusion...'; }
  const res = await api('/api/vault/merge', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({keep_id: mainId, merge_id: nodeId})
  });
  if (res.ok) {
    await api('/api/vault/reclassify', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({inv_id: invId})
    });
    toast('Identité fusionnée avec l\'identité principale et arbre recalculé !');
    if (context === 'search' || context === 'flux') loadFluxFeed();
    else loadVault();
  } else {
    if (btn) { btn.disabled = false; btn.textContent = '🔗 Fusionner avec principale'; }
    toast(res.error || 'Échec de la fusion.');
  }
}

async function reclassifyInv(invId, context = 'vault') {
  toast('Recalcul de la taxonomie multi-axes et des clusters en cours...');
  const res = await api('/api/vault/reclassify', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({inv_id: invId || ''})
  });
  if (res.ok) {
    toast(`Reclassification terminée : ${res.reclassified || 0} découverte(s) mise(s) à jour.`);
    if (context === 'search' || context === 'flux') loadFluxFeed();
    else loadVault();
  } else {
    toast(res.error || 'Erreur lors de la reclassification.');
  }
}

