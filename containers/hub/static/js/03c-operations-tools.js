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

async function pauseAutoPivot(invId, enrichmentJobId = null) {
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
  pollAutoPivot(invId, enrichmentJobId);
}

async function resumeAutoPivot(invId, enrichmentJobId = null) {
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
  pollAutoPivot(invId, enrichmentJobId);
}

async function pollAutoPivot(invId, enrichmentJobId = null) {
  let res;
  try {
    res = await api('/api/investigate/autopivot/status?inv_id=' + encodeURIComponent(invId));
  } catch (e) {
    if (typeof updateInvestigationMonitorStatus === 'function') updateInvestigationMonitorStatus('autopivot', 'unknown', enrichmentJobId);
    setTimeout(() => pollAutoPivot(invId, enrichmentJobId), 2500);
    return;
  }
  if (!res || res.ok === false || !res.status || typeof res.status.running !== 'boolean') {
    if (typeof updateInvestigationMonitorStatus === 'function') updateInvestigationMonitorStatus('autopivot', 'unknown', enrichmentJobId);
    const unavailableBar = document.getElementById('autopivot-live-bar');
    if (unavailableBar) {
      unavailableBar.style.display = 'block';
      unavailableBar.textContent = 'État des recherches complémentaires indisponible — suivi toujours en cours.';
    }
    setTimeout(() => pollAutoPivot(invId, enrichmentJobId), 2500);
    return;
  }
  const st = res.status || {};
  const rawState = String(st.status || st.state || '').toLowerCase();
  const failedStates = ['failed', 'error', 'aborted', 'cancelled', 'stopped'];
  const completeStates = ['complete', 'completed', 'finished', 'done', 'success', 'succeeded'];
  const monitorStatus = (st.error || failedStates.includes(rawState)) ? 'failed'
    : (st.running === true ? 'running'
      : (st.finished_at || completeStates.includes(rawState) ? 'complete' : 'unknown'));
  if (typeof updateInvestigationMonitorStatus === 'function') updateInvestigationMonitorStatus('autopivot', monitorStatus, enrichmentJobId);
  if (monitorStatus === 'unknown') {
    const unknownBar = document.getElementById('autopivot-live-bar');
    if (unknownBar) {
      unknownBar.style.display = 'block';
      unknownBar.textContent = 'État des recherches complémentaires inconnu — aucune fin n’est confirmée.';
    }
    setTimeout(() => pollAutoPivot(invId, enrichmentJobId), 2500);
    return;
  }
  if (monitorStatus === 'failed') {
    const failedBar = document.getElementById('autopivot-live-bar');
    if (failedBar) {
      failedBar.style.display = 'block';
      failedBar.textContent = 'Les recherches complémentaires ont échoué.';
    }
    toast('Échec des recherches complémentaires.');
    refreshActiveViews();
    return;
  }
  const bar = document.getElementById('autopivot-live-bar');
  const added = st.findings_added || 0;
  const pivotsCount = (st.pivots || []).length;

  if (bar) {
    bar.style.display = 'block';
    if (st.running) {
      const currentLevel = Number.isFinite(Number(st.current_level)) ? Number(st.current_level) : 1;
      const maxDepth = Number.isFinite(Number(st.max_depth)) ? Number(st.max_depth) : 2;
      const safeAdded = Number.isFinite(Number(added)) ? Number(added) : 0;
      const resumeAction = regAction(() => resumeAutoPivot(invId, enrichmentJobId));
      const pauseAction = regAction(() => pauseAutoPivot(invId, enrichmentJobId));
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
    setTimeout(() => pollAutoPivot(invId, enrichmentJobId), 2500);
  } else {
    const lastLog = (Array.isArray(st.log) && st.log.length) ? st.log[st.log.length - 1] : '';
    const suffix = (pivotsCount === 0 && lastLog) ? ` — ${lastLog}` : '';
    pushCmdLog(`autopivot-done --inv ${invId} -> +${added} découvertes (${pivotsCount} pivots sur ${st.current_level || 0} niveau(x))${suffix}`);
    toast(`Recherches complémentaires terminées : +${added} découverte(s) (${pivotsCount} recherches lancées).`);
    refreshActiveViews();
  }
}

const API_KEY_PROVIDER_FIELDS = ['github', 'virustotal', 'shodan', 'hunter', 'hibp'];
let _apiKeysFormLocked = true;

function setApiKeysFormLocked(locked) {
  _apiKeysFormLocked = Boolean(locked);
  for (const provider of API_KEY_PROVIDER_FIELDS) {
    const input = document.getElementById('ak-' + provider);
    if (input) input.disabled = _apiKeysFormLocked;
  }
  const saveButton = document.getElementById('ak-save');
  if (saveButton) saveButton.disabled = _apiKeysFormLocked;
}

function clearApiKeyFields() {
  for (const provider of API_KEY_PROVIDER_FIELDS) {
    const input = document.getElementById('ak-' + provider);
    if (input) input.value = '';
  }
}

function setApiKeysStatus(message) {
  const status = document.getElementById('ak-status');
  if (status) status.textContent = message;
}

function showInvalidApiKeysState() {
  setApiKeysFormLocked(true);
  clearApiKeyFields();
  setApiKeysStatus('Configuration de clés indisponible. Corrigez ou restaurez le fichier JSON local, puis rouvrez ce panneau.');
}

function showApiKeysVerificationFailure() {
  setApiKeysFormLocked(true);
  clearApiKeyFields();
  setApiKeysStatus('Impossible de vérifier la configuration locale. Réessayez plus tard.');
}

function hasHealthyApiKeysResponse(data) {
  if (!data || typeof data !== 'object' || Array.isArray(data) || data.ok !== true) return false;
  if (data.state !== 'absent' && data.state !== 'valid') return false;
  if (!data.keys || typeof data.keys !== 'object' || Array.isArray(data.keys)) return false;
  return API_KEY_PROVIDER_FIELDS.every((provider) =>
    Object.prototype.hasOwnProperty.call(data.keys, provider) && typeof data.keys[provider] === 'string'
  );
}

async function openApiKeysModal() {
  setApiKeysFormLocked(true);
  clearApiKeyFields();
  setApiKeysStatus('Chargement de la configuration locale...');
  if (typeof showAccessibleDialog === 'function') showAccessibleDialog('apikeys-modal', '#ak-github');
  else document.getElementById('apikeys-modal').classList.add('open');
  try {
    const data = await api('/api/settings/apikeys');
    if (data && typeof data === 'object' && !Array.isArray(data) && data.ok === false && data.state === 'invalid') {
      showInvalidApiKeysState();
      return;
    }
    if (!hasHealthyApiKeysResponse(data)) {
      showApiKeysVerificationFailure();
      return;
    }
    for (const provider of API_KEY_PROVIDER_FIELDS) {
      const input = document.getElementById('ak-' + provider);
      if (input) input.value = data.keys[provider];
    }
    setApiKeysFormLocked(false);
    setApiKeysStatus('Configuration de clés prête (valeurs masquées).');
  } catch (_error) {
    showApiKeysVerificationFailure();
  }
}

function closeApiKeysModal() {
  if (typeof hideAccessibleDialog === 'function') hideAccessibleDialog('apikeys-modal');
  else document.getElementById('apikeys-modal').classList.remove('open');
}

async function saveApiKeys() {
  const saveButton = document.getElementById('ak-save');
  if (_apiKeysFormLocked || !saveButton || saveButton.disabled) return;
  const payload = {};
  for (const provider of API_KEY_PROVIDER_FIELDS) {
    const input = document.getElementById('ak-' + provider);
    if (!input || input.disabled) return;
    payload[provider] = input.value.trim();
  }
  saveButton.disabled = true;
  setApiKeysStatus('Enregistrement et synchronisation SpiderFoot...');
  try {
    const res = await api('/api/settings/apikeys', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify(payload)
    });
    if (res && res.ok === false && res.state === 'invalid') {
      showInvalidApiKeysState();
    } else if (res && res.ok === true) {
      setApiKeysStatus('Clés API enregistrées.');
      toast('Clés API enregistrées !');
    } else {
      setApiKeysStatus('Enregistrement impossible. Vérifiez la configuration locale puis réessayez.');
    }
  } catch (_error) {
    setApiKeysStatus('Enregistrement impossible. Vérifiez la configuration locale puis réessayez.');
  } finally {
    if (!_apiKeysFormLocked) saveButton.disabled = false;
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
