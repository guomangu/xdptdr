// --- Dossiers ---
let _dossiersCache = [];

function _extractDossierTags(inv) {
  // Construit les tags structurés cohérents avec la page Investigation (#tab=flux)
  // Priorité : Arbre Personnel localStorage du dossier (si présent), sinon target_parsed + target dédupliqué.
  const pos = [];
  const excl = [];
  const seen = new Set();
  const pushTag = (rawVal, kind, mode) => {
    const clean = typeof cleanTokenStr === 'function' ? cleanTokenStr(rawVal) : String(rawVal || '').trim().replace(/^[-+~]+/, '').trim();
    if (!clean || (clean.length > 120 && clean.split(/\s+/).length > 10)) return;
    const nk = typeof normMatchKey === 'function' ? normMatchKey(clean) : clean.toLowerCase();
    if (!nk || seen.has(nk)) return;
    seen.add(nk);
    const k = kind || (typeof fluxInferKind === 'function' ? fluxInferKind(clean) : 'keyword');
    const item = {value: clean, kind: k, label: clean.length > 42 ? clean.slice(0, 40) + '…' : clean};
    if (mode === 'exclude') excl.push(item); else pos.push(item);
  };
  try {
    const savedRaw = localStorage.getItem('hub-personal-tree:' + inv.id);
    if (savedRaw) {
      const saved = JSON.parse(savedRaw);
      if (saved && Array.isArray(saved.tokens) && saved.tokens.length) {
        saved.tokens.forEach(t => pushTag(t.token || t.label, t.kind, t.mode === 'exclude' ? 'exclude' : 'required'));
      }
    }
  } catch (e) {}
  if (!pos.length && !excl.length) {
    const tp = inv.target_parsed || {};
    if (tp.core_entity) pushTag(tp.core_entity, tp.kind === 'person' ? 'person' : '', 'required');
    (Array.isArray(tp.qualifiers) ? tp.qualifiers : []).forEach(q => {
      if (q && q.value && !String(q.value).startsWith('-')) {
        pushTag(q.value, typeof fluxQualKind === 'function' ? fluxQualKind(q.type) : q.type, 'required');
      }
    });
    String(inv.target || '').split(/\s+/).forEach(tok => {
      if (!tok) return;
      if (tok.startsWith('-')) pushTag(tok, '', 'exclude');
      else if (!pos.length) pushTag(tok, '', 'required');
    });
  }
  return {pos, excl};
}

function _renderDossierChip(item, isExcl) {
  const kindLbl = typeof fluxKindLabel === 'function' ? fluxKindLabel(item.kind) : (item.kind || 'Terme');
  return `<span class="chip-token ${isExcl ? 'mode-exclude' : 'mode-required'} dossier-chip" title="${esc(kindLbl + ' : ' + item.value)}"><span class="chip-kind">${esc(kindLbl)}</span>${esc(item.label)}</span>`;
}

function renderDossiersList() {
  const box = document.getElementById('dossiers-list');
  if (!box) return;
  const qInp = document.getElementById('dossiers-filter-q');
  const q = qInp ? qInp.value.trim().toLowerCase() : '';
  const activeId = String((typeof NAV_STATE !== 'undefined' && NAV_STATE.activeInvId) || (typeof HubState !== 'undefined' && HubState.invId) || '');
  let items = (_dossiersCache || []).filter(inv => {
    if (!q) return true;
    return `${inv.id || ''} ${inv.name || ''} ${inv.target || ''} ${inv.notes || ''}`.toLowerCase().includes(q);
  });
  if (!items.length) {
    box.innerHTML = '<p class="muted">Aucun dossier correspondant. Lancez une recherche dans le premier onglet.</p>';
    return;
  }
  if (activeId) {
    items = items.slice().sort((a, b) => (a.id === activeId ? -1 : (b.id === activeId ? 1 : 0)));
  }
  box.innerHTML = items.map(inv => {
    const isActive = activeId && inv.id === activeId;
    const {pos, excl} = _extractDossierTags(inv);
    const coreTitle = (inv.target_parsed && inv.target_parsed.core_entity) || '';
    const displayName = String(inv.name || '').length > 76 && coreTitle
      ? `OSINT — ${coreTitle}`
      : String(inv.name || coreTitle || inv.id).slice(0, 76);
    const shownPos = pos.slice(0, 10);
    const extraPos = pos.slice(10);
    const posHtml = shownPos.map(it => _renderDossierChip(it, false)).join('')
      + (extraPos.length ? `<details class="dossier-more-tags"><summary>+${extraPos.length} tag(s)</summary><div class="dossier-tags-wrap">${extraPos.map(it => _renderDossierChip(it, false)).join('')}</div></details>` : '');
    const exclHtml = excl.length
      ? `<details class="dossier-excl-tags"><summary><span class="badge b-err" style="font-size:0.68rem;">✕ ${excl.length} refusé(s)</span></summary><div class="dossier-tags-wrap">${excl.map(it => _renderDossierChip(it, true)).join('')}</div></details>`
      : '';
    const notePreview = String(inv.notes || '').trim();
    const dossierId = String(inv.id ?? '');
    const openAction = regAction(() => fluxLoadInv(dossierId));
    const relaunchAction = regAction(() => relaunchDossier(dossierId));
    const vaultAction = regAction(() => openVaultForInv(dossierId));
    const graphAction = regAction(() => openGraphForInv(dossierId));
    const pivotAction = regAction(() => triggerAutoPivot(dossierId));
    const deleteAction = regAction(() => deleteDossier(dossierId));
    const notesAction = regAction(() => saveNotes(dossierId));
    return `
    <div class="dossier-card${isActive ? ' active' : ''}" data-inv-id="${esc(inv.id)}">
      <div class="dossier-head">
        <div class="dossier-title-col" role="button" tabindex="0" data-action="run-registered" data-reg="${openAction}" title="Cliquer pour ouvrir ce dossier dans Investigation">
          <div class="row" style="gap:6px; align-items:center;">
            ${isActive ? '<span class="badge b-ok">ACTIF</span>' : ''}
            <strong class="dossier-name">${esc(displayName)}</strong>
            <code class="dossier-id">#${esc(inv.id)}</code>
          </div>
          <div class="dossier-meta">
            <span>${esc(inv.created_at || '')}</span>
            <span>· VPN ${esc(inv.vpn_ip || '—')}</span>
            <span>· ${esc(inv.searxng_count || 0)} résultat(s)</span>
            <span>· ${pos.length} validé(s)</span>
            ${excl.length ? `<span>· ${excl.length} refusé(s)</span>` : ''}
          </div>
        </div>
        <div class="dossier-actions">
          <button type="button" class="sm" data-action="run-registered" data-reg="${openAction}" title="Ouvrir dans l'onglet Investigation">Ouvrir</button>
          <button type="button" class="sec sm" data-action="run-registered" data-reg="${relaunchAction}" title="Ouvrir ce dossier et relancer en respectant ses refus">Relancer</button>
          <button type="button" class="sec sm" data-action="run-registered" data-reg="${vaultAction}">Arbre</button>
          <button type="button" class="sec sm" data-action="run-registered" data-reg="${graphAction}">Graphe</button>
          <button type="button" class="sec sm" data-action="run-registered" data-reg="${pivotAction}" title="Chercher des informations complémentaires à partir des pistes du dossier">Recherches complémentaires</button>
          <a href="/api/investigations/${encodeURIComponent(inv.id)}/export?format=md"><button class="sec sm" type="button">MD</button></a>
          <a href="/api/investigations/${encodeURIComponent(inv.id)}/export?format=json"><button class="sec sm" type="button">JSON</button></a>
          <button type="button" class="danger sm" data-action="run-registered" data-reg="${deleteAction}">Supprimer</button>
        </div>
      </div>
      <div class="dossier-tags-wrap">${posHtml || '<span class="muted" style="font-size:0.78rem;">Aucun tag structuré</span>'}${exclHtml}</div>
      <details class="dossier-notes"${notePreview ? ' open' : ''}>
        <summary>Notes d'analyste${notePreview ? ' (renseignées)' : ''}</summary>
        <div style="margin-top:8px;">
          <textarea id="note-${esc(inv.id)}" rows="2" style="width:100%;" placeholder="Notes d'analyste OSINT...">${esc(inv.notes || '')}</textarea>
          <div style="margin-top:6px;">
            <button type="button" class="sec sm" data-action="run-registered" data-reg="${notesAction}">Enregistrer les notes</button>
          </div>
        </div>
      </details>
    </div>`;
  }).join('');
}

async function loadDossiers() {
  const box = document.getElementById('dossiers-list');
  const data = await api('/api/investigations');
  _dossiersCache = data.items || [];
  renderDossiersList();
}

async function relaunchDossier(invId) {
  if (!invId) return;
  await fluxLoadInv(invId, {explicit: true});
  if (typeof fluxComplete === 'function') {
    await fluxComplete(true);
  }
}

async function saveNotes(id) {
  const notes = document.getElementById('note-' + id).value;
  await api('/api/investigations/notes', {
    method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({id, notes})
  });
  toast('Notes enregistrées dans ./hub-data/.');
}

async function deleteDossier(id) {
  if (!id) return {ok: false, error: 'Dossier introuvable.'};
  if (!window.confirm('Supprimer définitivement ce dossier et son historique ? Cette action ne peut pas être annulée.')) {
    return {ok: false, cancelled: true};
  }
  const res = await api('/api/investigations/delete', {
    method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({id, human_confirmed: true})
  });
  if (!res || !res.ok) {
    toast((res && res.error) || 'La suppression du dossier a échoué.');
    return res;
  }
  if (res.complete === false || res.partial === true) {
    toast(partialDossierDeleteNotice(res), 10000);
  } else {
    toast('Dossier supprimé.');
  }
  focusDossierDeleteResult();
  loadDossiers();
  return res;
}

function focusDossierDeleteResult() {
  const heading = document.getElementById('dossiers-title');
  const headingIsVisible = heading && (!heading.getClientRects || heading.getClientRects().length > 0);
  const target = headingIsVisible ? heading : document.getElementById('toast');
  if (target && typeof target.focus === 'function') target.focus({preventScroll: true});
}

function partialDossierDeleteNotice(res) {
  const warning = typeof res.warning === 'string' ? res.warning.trim() : '';
  if (warning) {
    return `Dossier supprimé localement, mais la purge est partielle : ${warning.slice(0, 360)}`;
  }

  const retained = [];
  const count = value => {
    const parsed = Number(value);
    return Number.isFinite(parsed) && parsed > 0 ? Math.floor(parsed) : 0;
  };
  const externalCount = count(res.retained_external_archives);
  const snapshotCount = count(res.retained_shared_snapshots);
  if (externalCount) {
    retained.push(`${externalCount} archive(s) déjà envoyée(s) à ArchiveBox restent conservée(s).`);
  }
  if (snapshotCount) {
    retained.push(`${snapshotCount} snapshot(s) partagé(s) restent conservé(s).`);
  }

  const reasons = new Set(Array.isArray(res.partial_reasons) ? res.partial_reasons : []);
  if (!externalCount && reasons.has('archivebox_external_retained')) {
    retained.push('Les archives déjà envoyées à ArchiveBox restent conservées.');
  }
  if (!snapshotCount && reasons.has('renderer_snapshot_shared_retained')) {
    retained.push('Des snapshots référencés par d’autres dossiers restent conservés.');
  }
  if (!retained.length) {
    retained.push('Des éléments externes ou partagés restent conservés.');
  }
  return `Dossier supprimé localement, mais la purge est partielle : ${retained.join(' ')}`;
}

// --- Outils connectés ---
async function autoConfigSpiderfoot() {
  document.getElementById('autoconfig-msg').textContent = 'Configuration en cours...';
  const res = await api('/api/spiderfoot/autoconfig-searxng', {method: 'POST'});
  document.getElementById('autoconfig-msg').textContent = res.message || 'Terminé.';
  toast(res.message || 'Terminé.');
}


async function archiveOneUrl(url, title, invId, target, btn, visualCapture = false) {
  if (btn) { btn.disabled = true; btn.textContent = visualCapture ? '⏳ Rendu PNG...' : '⏳ Capture...'; }
  pushCmdLog(`vault-archive ${visualCapture ? '--visual ' : ''}--url "${url}"`);
  const res = await api('/api/archive', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({url, title, inv_id: invId, target, send_to_archivebox: true, visual_capture: visualCapture})
  });
  if (res.ok) {
    if (btn) { btn.textContent = res.archive && res.archive.has_screenshot ? '✅ Archivé + PNG' : '✅ Archivé (scellé)'; }
    toast('Page capturée, scellée HMAC-SHA256 et indexée hors-ligne !');
    refreshHealth();
  } else {
    if (btn) { btn.disabled = false; btn.textContent = visualCapture ? '📸 Capture Visuelle' : '📦 Archiver hors-ligne'; }
    toast(res.error || 'Échec de capture.');
  }
}

async function syncSfToVault(scanId, invId, target, silent = false) {
  const res = await api('/api/vault/sync-spiderfoot', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({scan_id: scanId, inv_id: invId, target})
  });
  if (res.ok) {
    pushCmdLog(`vault-sync-spiderfoot --scan ${scanId} -> +${res.synced} découvertes classées`);
    refreshActiveViews();
    if (!silent) toast(`${res.synced} nouvelles découvertes SpiderFoot classées dans le Coffre !`);
  }
}

// ==============================================================================
// Moteur UI Arbre Récursif Multi-Paliers & Filtrage Bi-Axial
// ==============================================================================


function renderToolsCards() {
  const p = currentHealth ? currentHealth.ports : {sentinel: 3845, spiderfoot: 5001, searxng: 8080, archivebox: 8000, portainer: 9000};
  const s = (currentHealth && currentHealth.services) ? currentHealth.services : {};
  const tools = [
    {icon: '🛡️', name: 'Sentinel / Auto-VPN Web UI', port: p.sentinel, desc: 'Auto-connexion au meilleur tunnel gratuit (7 essais), nœuds Sentinel dVPN et Kill Switch iptables.'},
    {icon: '🕷️', name: 'SpiderFoot OSINT', port: p.spiderfoot, desc: 'Moteur OSINT automatisé (+200 modules), corrélations et graphes relationnels interactifs.'},
    {icon: '🔍', name: 'SearXNG Métamoteur', port: p.searxng, desc: 'Recherche agrégée sans tracking sur 70+ moteurs (Google, Brave, Yandex, GitHub, Reddit…) + API JSON.'},
    {icon: '📚', name: 'ArchiveBox Hors-Ligne', port: p.archivebox || 8000, desc: 'Archivage communautaire de référence (Readability, Wget, SQLite) isolé dans le tunnel VPN.'},
    {icon: '🐳', name: 'Portainer CE', port: p.portainer, desc: 'Supervision graphique des conteneurs Podman, logs, CPU/RAM et mises à jour en un clic.'},
  ];
  const micro = [
    {icon: '🧑‍💻', name: 'socmint-worker (Maigret + Holehe)', up: s.socmint && s.socmint.up, port: '127.0.0.1:8091 (interne)', desc: 'Recherche moderne de pseudos & vérification d\'e-mails (192m RAM, isolé VPN).'},
    {icon: '📸', name: 'headless-renderer (Chromium)', up: s.renderer && s.renderer.up, port: '127.0.0.1:8092 (interne)', desc: 'Rendu JS/SPA à la demande et captures PNG pleine page (384m RAM, isolé VPN).'},
    {icon: '🔬', name: 'doc-forensics (ExifTool + Poppler + OCR)', up: s.forensics && s.forensics.up, port: '127.0.0.1:8093 (interne)', desc: 'Extraction EXIF/GPS, métadonnées PDF et OCR français/anglais (128m RAM, isolé VPN).'},
    {icon: '🧅', name: 'osint-tor (Tor-over-VPN SOCKS5h)', up: s.tor && s.tor.up, port: '127.0.0.1:9050 (interne)', desc: 'Résolution .onion confinée dans le tunnel Sentinel dVPN sans fuite DNS locale (96m RAM, read-only).'},
    {icon: '🤖', name: 'Passerelle MCP (Agents IA)', up: true, port: 'POST 127.0.0.1:8090/api/mcp', desc: 'Serveur JSON-RPC 2.0 exposant 6 outils OSINT natifs (search_vault, get_tree, investigate, archive, correlations, vpn_rotate).'},
  ];
  document.getElementById('tools-cards').innerHTML =
    tools.map(t => {
      const port = Number(t.port);
      const url = Number.isInteger(port) && port > 0 && port <= 65535 ? safeHttpUrl(`http://127.0.0.1:${port}`) : '';
      return `
      <div class="card">
        <h2><span>${esc(t.icon)} ${esc(t.name)}</span><span class="badge b-info">:${esc(t.port)}</span></h2>
        <p class="muted">${esc(t.desc)}</p>
        ${url ? `<a href="${esc(url)}" target="_blank" rel="noopener noreferrer"><span class="sec sm">Ouvrir l'interface ↗</span></a>` : '<span class="muted">Interface non disponible</span>'}
      </div>
    `;
    }).join('') +
    micro.map(m => `
      <div class="card">
        <h2><span>${esc(m.icon)} ${esc(m.name)}</span><span class="badge ${m.up ? 'b-ok' : 'b-warn'}">${m.up ? 'ACTIF' : 'ARRÊTÉ'}</span></h2>
        <p class="muted">${esc(m.desc)}</p>
        <code class="muted">${esc(m.port)}</code>
      </div>
    `).join('');
}

// ==============================================================================
// Corrélations critiques, Auto-Pivot, Clés API, Web-Check, Forensics, Intégrité
// ==============================================================================
function renderCorrelationsBanner(containerId, correlations) {
  const el = document.getElementById(containerId);
  if (!el) return;
  if (!correlations || !correlations.length) {
    el.innerHTML = '';
    return;
  }
  const rowsHtml = correlations.slice(0, 8).map(c => {
    const pivotAction = regAction(() => pivotTarget(c.indicator || ''));
    const desc = String(c.description || '');
    const shortDesc = desc.length > 110 ? desc.slice(0, 110) + '…' : desc;
    return `
      <div class="corr-summary-row">
        <div style="flex:1; min-width:0;">
          <span class="badge ${c.severity === 'high' ? 'b-err' : 'b-warn'}">${c.severity === 'high' ? 'ALERTE' : 'PIVOT'}</span>
          <strong style="margin-left:6px;">${esc(c.title)}</strong>
          ${c.indicator ? `<code style="margin-left:6px; padding:1px 6px; border-radius:5px; background:var(--deep); font-size:0.78rem;">${esc(c.indicator)}</code>` : ''}
          ${desc.length > 110
            ? `<details class="corr-details"><summary>${esc(shortDesc)} (voir détails)</summary><div style="margin-top:4px; word-break:break-word;">${esc(desc)}</div></details>`
            : (desc ? `<div class="muted" style="font-size:0.76rem; margin-top:2px;">${esc(desc)}</div>` : '')}
        </div>
        <button type="button" class="sec sm" data-action="run-registered" data-reg="${pivotAction}">Pivoter</button>
      </div>
    `;
  }).join('');
  el.innerHTML = `
    <details class="corr-banner-v2"${correlations.length <= 3 ? ' open' : ''}>
      <summary class="row" style="justify-content:space-between; cursor:pointer; list-style:none;">
        <strong style="color:#fca5a5; font-size:0.86rem;">⚡ Corrélations critiques détectées (${correlations.length})</strong>
        <span class="muted" style="font-size:0.74rem;">Cliquer pour afficher/masquer les ${Math.min(8, correlations.length)} principales ▾</span>
      </summary>
      <div style="margin-top:8px;">${rowsHtml}</div>
    </details>
  `;
}

let _lastApFindingsCount = {};

async function triggerAutoPivot(invId, customDepth = null) {
  const id = invId || (_activeInv ? _activeInv.id : '');
  if (!id) { toast('Sélectionnez ou lancez d\'abord une investigation.'); return; }
  const selEl = document.getElementById('autopivot-depth');
  const selVal = selEl ? (parseInt(selEl.value, 10) || 0) : (HubState.autopivotDepth || 2);
  const maxDepth = customDepth || (selVal > 0 ? selVal : 2);
  pushCmdLog(`autopivot --inv ${id} --depth ${maxDepth} --max-pivots 5 --min-confidence 0.55`);
  const res = await api('/api/investigate/autopivot', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({inv_id: id, max_depth: maxDepth, max_pivots: 5, min_confidence: 0.55})
  });
  if (res.ok) {
    toast(`Recherches complémentaires lancées (${maxDepth} niveau(x), sans répéter les recherches déjà faites)...`);
    _lastApFindingsCount[id] = 0;
    pollAutoPivot(id);
  } else {
    toast(res.error || 'Échec de l\'auto-pivot.');
  }
}

async function stopAutoPivot(invId) {
  if (!invId) return;
  const res = await api('/api/investigate/autopivot/stop', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({inv_id: invId})
  });
  if (res.ok) toast('Arrêt des recherches complémentaires demandé.');
}

async function pauseAutoPivot(invId) {
  if (!invId) return;
  try {
    const res = await api('/api/investigate/autopivot/pause', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({inv_id: invId})
    });
    if (res.ok && res.paused) toast('⏸️ Recherches complémentaires mises en pause.');
    else if (res.ok) toast('Aucune recherche complémentaire en cours.');
  } catch (e) { toast('Erreur réseau (pause) : ' + (e.message || e)); }
  pollAutoPivot(invId);
}

async function resumeAutoPivot(invId) {
  if (!invId) return;
  try {
    const res = await api('/api/investigate/autopivot/resume', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({inv_id: invId})
    });
    if (res.ok) toast('▶️ Recherches complémentaires reprises (sans répétition des précédentes).');
    else toast((res && res.error) || 'Reprise impossible.');
  } catch (e) { toast('Erreur réseau (reprise) : ' + (e.message || e)); }
  pollAutoPivot(invId);
}

async function pollAutoPivot(invId) {
  const res = await api('/api/investigate/autopivot/status?inv_id=' + encodeURIComponent(invId));
  const st = res.status || {};
  const bar = document.getElementById('autopivot-live-bar');
  const added = st.findings_added || 0;
  const pivotsCount = (st.pivots || []).length;

  if (bar) {
    bar.style.display = 'block';
    if (st.running) {
      const currentLevel = Number.isFinite(Number(st.current_level)) ? Number(st.current_level) : 1;
      const maxDepth = Number.isFinite(Number(st.max_depth)) ? Number(st.max_depth) : 2;
      const safeAdded = Number.isFinite(Number(added)) ? Number(added) : 0;
      const resumeAction = regAction(() => resumeAutoPivot(invId));
      const pauseAction = regAction(() => pauseAutoPivot(invId));
      const stopAction = regAction(() => stopAutoPivot(invId));
      bar.innerHTML = `
        <div class="row" style="justify-content:space-between;">
          <div>
            <span class="badge ${st.paused ? 'b-warn' : 'b-info'}">${st.paused ? '⏸️ EN PAUSE' : '🔄 RECHERCHES COMPLÉMENTAIRES'} · ÉTAPE ${currentLevel}/${maxDepth}</span>
            <strong style="margin-left:8px;">${esc(st.current_entity || 'Recherche en cours…')}</strong>
            <span class="muted" style="margin-left:8px;">${pivotsCount} recherche(s) lancée(s) · +${safeAdded} découverte(s)</span>
          </div>
          <div class="row" style="gap:6px;">
            ${st.paused
              ? `<button type="button" class="sec sm" data-action="run-registered" data-reg="${resumeAction}">▶️ Reprendre</button>`
              : `<button type="button" class="sec sm" data-action="run-registered" data-reg="${pauseAction}" title="Met en pause sans arrêter : aucune requête externe pendant la pause">⏸️ Pause</button>`}
            <button type="button" class="danger sm" aria-label="Arrêter les recherches complémentaires" data-action="run-registered" data-reg="${stopAction}">⏹️ Arrêter</button>
          </div>
        </div>
      `;
    } else {
      const currentLevel = Number.isFinite(Number(st.current_level)) ? Number(st.current_level) : 0;
      const maxDepth = Number.isFinite(Number(st.max_depth)) ? Number(st.max_depth) : 2;
      const safeAdded = Number.isFinite(Number(added)) ? Number(added) : 0;
      const correlationsCount = Number.isFinite(Number(st.correlations_count)) ? Number(st.correlations_count) : 0;
      const lastLog = (Array.isArray(st.log) && st.log.length) ? st.log[st.log.length - 1] : '';
      const reasonHtml = (pivotsCount === 0 && lastLog) ? `<div class="muted" style="font-size:0.78rem; margin-top:4px;">${esc(lastLog)}</div>` : '';
      bar.innerHTML = `
        <div class="row" style="justify-content:space-between;">
          <div>
            <span class="badge ${pivotsCount > 0 ? 'b-ok' : 'b-warn'}">${pivotsCount > 0 ? '✅' : 'ℹ️'} RECHERCHES COMPLÉMENTAIRES TERMINÉES (${currentLevel}/${maxDepth} étapes)</span>
            <span style="margin-left:8px;"><strong>${pivotsCount}</strong> recherche(s) lancée(s) · <strong>+${safeAdded}</strong> découverte(s) · <strong>${correlationsCount}</strong> rapprochement(s)</span>
            ${reasonHtml}
          </div>
          <button class="sec sm" onclick="document.getElementById('autopivot-live-bar').style.display='none'">Masquer</button>
        </div>
      `;
    }
  }

  // Rafraîchir l'arbre/graphe en direct dès que de nouvelles découvertes arrivent
  if (added > (_lastApFindingsCount[invId] || 0)) {
    _lastApFindingsCount[invId] = added;
    refreshActiveViews();
  }

  if (st.running) {
    setTimeout(() => pollAutoPivot(invId), 2500);
  } else {
    const lastLog = (Array.isArray(st.log) && st.log.length) ? st.log[st.log.length - 1] : '';
    const suffix = (pivotsCount === 0 && lastLog) ? ` — ${lastLog}` : '';
    pushCmdLog(`autopivot-done --inv ${invId} -> +${added} découvertes (${pivotsCount} pivots sur ${st.current_level || 0} niveau(x))${suffix}`);
    toast(`Recherches complémentaires terminées : +${added} découverte(s) (${pivotsCount} recherches lancées).`);
    refreshActiveViews();
  }
}

async function openApiKeysModal() {
  if (typeof showAccessibleDialog === 'function') showAccessibleDialog('apikeys-modal', '#ak-github');
  else document.getElementById('apikeys-modal').classList.add('open');
  document.getElementById('ak-status').textContent = 'Chargement...';
  const data = await api('/api/settings/apikeys');
  const keys = data.keys || {};
  for (const p of ['github', 'virustotal', 'shodan', 'hunter', 'hibp']) {
    const inp = document.getElementById('ak-' + p);
    if (inp) inp.value = keys[p] || '';
  }
  document.getElementById('ak-status').textContent = 'Clés chargées (valeurs masquées).';
}

function closeApiKeysModal() {
  if (typeof hideAccessibleDialog === 'function') hideAccessibleDialog('apikeys-modal');
  else document.getElementById('apikeys-modal').classList.remove('open');
}

async function saveApiKeys() {
  const payload = {};
  for (const p of ['github', 'virustotal', 'shodan', 'hunter', 'hibp']) {
    payload[p] = document.getElementById('ak-' + p).value.trim();
  }
  document.getElementById('ak-status').textContent = 'Enregistrement et synchronisation SpiderFoot...';
  const res = await api('/api/settings/apikeys', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify(payload)
  });
  if (res.ok) {
    const sfMsg = (res.spiderfoot_sync && res.spiderfoot_sync.message) ? res.spiderfoot_sync.message : '';
    document.getElementById('ak-status').textContent = 'Sauvegardé. ' + sfMsg;
    toast('Clés API enregistrées ! ' + sfMsg);
  } else {
    document.getElementById('ak-status').textContent = res.error || 'Erreur';
  }
}

function openInspectModal(title, html) {
  document.getElementById('inspect-modal-title').textContent = title;
  document.getElementById('inspect-modal-body').innerHTML = html;
  if (typeof showAccessibleDialog === 'function') showAccessibleDialog('inspect-modal');
  else document.getElementById('inspect-modal').classList.add('open');
}

function closeInspectModal() {
  if (typeof hideAccessibleDialog === 'function') hideAccessibleDialog('inspect-modal');
  else document.getElementById('inspect-modal').classList.remove('open');
}

function runWebCheckPrompt(defaultTarget = '') {
  const url = prompt('URL ou domaine à auditer passivement (TLS/SAN, HTTP, Techs, robots.txt) :', defaultTarget);
  if (url && url.trim()) runWebCheck(url.trim(), _activeInv ? _activeInv.id : '', _activeInv ? _activeInv.target : '');
}

async function runWebCheck(url, invId = '', target = '') {
  openInspectModal('🌐 Audit Passif Web-Check : ' + url, '<p class="muted">Analyse TLS/X.509, en-têtes HTTP, technologies et fichiers d\'exposition via le tunnel VPN...</p>');
  const res = await api('/api/webcheck', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({url, inv_id: invId, target})
  });
  const wc = res.webcheck || {};
  if (!res.ok) {
    openInspectModal('🌐 Web-Check (erreur)', `<span class="badge b-err">${esc(wc.error || res.error || 'Échec Web-Check')}</span>`);
    return;
  }
  const tls = wc.tls || {};
  const http = wc.http || {};
  const sans = tls.san || [];
  const techs = wc.technologies || [];
  const aids = wc.analytics_ids || [];
  const html = `
    <div class="chips" style="margin-bottom:12px;">
      <span class="badge b-ok">HTTP ${esc(http.status)} · ${esc(wc.elapsed_ms)} ms</span>
      <span class="badge b-info">+${esc(res.stored_findings || 0)} découvertes injectées dans le Coffre</span>
      ${tls.tls_version ? `<span class="badge b-ok">${esc(tls.tls_version)}</span>` : ''}
    </div>
    <h3>🛠️ Technologies &amp; Analytics</h3>
    <div class="chips">
      ${techs.map(t => `<span class="chip">${esc(t)}</span>`).join('') || '<span class="muted">Aucune détectée</span>'}
      ${aids.map(a => `<span class="chip" style="border-color:var(--warn);">📊 ${esc(a)}</span>`).join('')}
    </div>
    <h3>🔐 Certificat TLS/X.509 &amp; SAN (${sans.length})</h3>
    <div class="muted" style="margin-bottom:6px;">Émetteur : ${esc((tls.issuer || {}).organizationName || 'Inconnu')} · Validité : ${esc(tls.notBefore || '')} → ${esc(tls.notAfter || '')}</div>
    <div class="chips">${sans.slice(0, 30).map(s => `<span class="chip">${esc(s)} <button type="button" class="sec" data-action="run-registered" data-reg="${regAction(() => { closeInspectModal(); pivotTarget(String(s).replace(/^\*\./, '')); })}">Pivot</button></span>`).join('') || '<span class="muted">Aucun SAN</span>'}</div>
    <h3>🛡️ En-têtes HTTP &amp; Sécurité</h3>
    <pre>${esc(JSON.stringify({headers: http.headers, security_headers: http.security_headers, redirects: http.redirects}, null, 2))}</pre>
    ${wc.robots_txt && wc.robots_txt.present ? `<h3>🤖 /robots.txt</h3><pre>${esc((wc.robots_txt.content || '').slice(0, 1500))}</pre>` : ''}
    ${wc.security_txt && wc.security_txt.present ? `<h3>🔒 /.well-known/security.txt</h3><pre>${esc((wc.security_txt.content || '').slice(0, 1500))}</pre>` : ''}
  `;
  openInspectModal('🌐 Web-Check : ' + (wc.host || url), html);
  refreshActiveViews();
}


