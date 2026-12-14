function spiderfootScanUrl(scanId) {
  const rawPort = currentHealth && currentHealth.ports ? currentHealth.ports.spiderfoot : 5001;
  const port = Number(rawPort);
  if (!Number.isInteger(port) || port < 1 || port > 65535) return '';
  return safeHttpUrl(`http://127.0.0.1:${port}/scaninfo?id=${encodeURIComponent(String(scanId || ''))}`);
}

async function refreshHealth() {
  try {
    const h = await api('/api/health');
    currentHealth = h;
    const s = h.services;
    const sent = s.sentinel;
    const vpnUp = (sent.interfaces || []).length > 0;
    const ksActive = sent.killswitch && sent.killswitch.active;
    const ipText = sent.public_ip ? sent.public_ip.ip : 'Inconnue';

    const v = h.vault || {findings: 0, archives: 0, relations: 0};
    const microUp = [s.socmint && s.socmint.up, s.renderer && s.renderer.up, s.forensics && s.forensics.up, s.tor && s.tor.up].filter(Boolean).length;
    // Profil-aware : en profil « light », SpiderFoot/ArchiveBox sont volontairement OFF
    // (profil « full ») — ils ne doivent PAS compter comme une erreur « Stack 1/3 ».
    const profile = String(h.stack_profile || 'light');
    const coreKeys = profile === 'full' ? ['spiderfoot', 'searxng', 'archivebox'] : ['searxng'];
    const coreTotal = coreKeys.length;
    const coreUp = coreKeys.filter(k => s[k] && s[k].up).length;
    const optNote = ['spiderfoot', 'archivebox'].map(k => `${k === 'spiderfoot' ? 'SpiderFoot' : 'ArchiveBox'}: ${s[k] && s[k].up ? 'ON' : 'OFF (profil full)'}`).join(' | ');
    const coreTitle = `SearXNG: ${s.searxng.up ? 'ON' : 'OFF'} | ${optNote} — profil ${profile}`;
    const microTitle = `SOCMINT: ${s.socmint && s.socmint.up ? 'ON' : 'OFF'} | Renderer: ${s.renderer && s.renderer.up ? 'ON' : 'OFF'} | Forensics: ${s.forensics && s.forensics.up ? 'ON' : 'OFF'} | Tor-over-VPN: ${s.tor && s.tor.up ? 'ON' : 'OFF'}`;
    document.getElementById('status-bar').innerHTML = `
      <span class="pill" title="Sentinel / Auto-VPN"><span class="dot ${vpnUp ? 'ok' : 'err'}"></span> VPN ${vpnUp ? 'ACTIF' : 'OFF'}</span>
      <span class="pill" title="Kill Switch iptables"><span class="dot ${ksActive ? 'ok' : 'err'}"></span> KS ${ksActive ? 'ON' : 'OFF'}</span>
      <span class="pill" title="IP publique sortante">${esc(ipText)}</span>
      <span class="pill" title="${esc(coreTitle)}"><span class="dot ${coreUp === coreTotal ? 'ok' : 'warn'}"></span> Stack ${coreUp}/${coreTotal}${profile === 'light' ? ' (light)' : ''}</span>
      <span class="pill" title="${esc(microTitle)}"><span class="dot ${microUp === 4 ? 'ok' : (microUp > 0 ? 'warn' : 'err')}"></span> Micro ${microUp}/4</span>
      <span class="pill" title="Coffre OSINT : ${esc(v.findings)} découvertes, ${esc(v.relations || 0)} relations, ${esc(v.archives)} archives, ${esc(v.cached_calls || 0)} appels en cache">${esc(v.findings)} infos · ${esc(v.archives)} arch.</span>
    `;
    syncTopbarHeight();

    const tun = sent.active_tunnel;
    const tunBadge = tun
      ? ` · ${esc(tun.country)} (${esc(tun.speed_mbps)} Mbps)`
      : '';

    document.getElementById('search-vpn-hint').innerHTML = vpnUp
      ? `<span class="badge b-ok">VPN ${esc(ipText)}${tunBadge}</span> <button class="sec sm" style="margin-left:4px;" onclick="sentinelAutoConnect()">Changer d'IP</button>`
      : `<span class="badge b-warn">VPN inactif</span> <button class="sm" style="margin-left:4px;" onclick="sentinelAutoConnect()">Auto-VPN</button>`;

    document.getElementById('sent-tunnel-info').innerHTML = `
      <div style="margin-bottom:6px;">Interfaces : ${vpnUp ? sent.interfaces.map(i => `<span class="badge b-ok">${esc(i.name)} (${esc(i.state)})</span>`).join(' ') : '<span class="badge b-warn">Aucun tunnel</span>'}</div>
      <div style="margin-bottom:6px;">IP Publique : <strong>${esc(ipText)}</strong></div>
      ${tun ? `<div class="muted">Tunnel actif : <strong>${esc(tun.country)}</strong> · ${esc(tun.speed_mbps)} Mbps · ${esc(tun.ping_ms)} ms (essai #${esc(tun.attempt)}/7)</div>` : ''}
    `;

    if (sent.autoconnect && Array.isArray(sent.autoconnect.log) && sent.autoconnect.log.length) {
      document.getElementById('autoconnect-log').textContent = sent.autoconnect.log.join('\n');
    }

    document.getElementById('sent-ks-info').innerHTML = ksActive
      ? '<span class="badge b-ok">ACTIF (OUTPUT DROP hors tunnel VPN)</span>'
      : '<span class="badge b-err">DÉSACTIVÉ (attention aux fuites IP)</span>';

    const sfPort = Number(h.ports && h.ports.spiderfoot);
    const sfExtUrl = Number.isInteger(sfPort) && sfPort > 0 && sfPort <= 65535 ? safeHttpUrl(`http://127.0.0.1:${sfPort}`) : '';
    const sfExtLink = document.getElementById('link-sf-ext');
    if (sfExtLink) {
      if (sfExtUrl) sfExtLink.href = sfExtUrl;
      else sfExtLink.removeAttribute('href');
    }
    const abLink = document.getElementById('link-ab-ext');
    const archivePort = Number(h.ports && h.ports.archivebox);
    const archiveUrl = Number.isInteger(archivePort) && archivePort > 0 && archivePort <= 65535 ? safeHttpUrl(`http://127.0.0.1:${archivePort}`) : '';
    if (abLink) {
      if (archiveUrl) abLink.href = archiveUrl;
      else abLink.removeAttribute('href');
    }
    renderFluxOpsec(h);
    renderToolsCards();
  } catch (e) {
    console.error(e);
  }
}

let _cmdHistory = [];

function pushCmdLog(line) {
  const ts = new Date().toTimeString().slice(0, 8);
  _cmdHistory.push(`$ [${ts}] ${line}`);
  if (_cmdHistory.length > 10) _cmdHistory = _cmdHistory.slice(-10);
  const el = document.getElementById('live-scan-lines');
  if (el) el.textContent = _cmdHistory.join('\n');
}


const CAT_LABELS = {
  all: 'Tous',
  identity: 'Identités & Social',
  contact: 'Contacts',
  infra: 'Infra & Réseau',
  document: 'Documents',
  leak: 'Fuites & Sécurité',
  web: 'Sources Web',
};
let _activeInv = null;
let _vaultViewMode = 'tree';
let _vaultSelectedTags = new Set();


let _liveScanTimer = null;
let _liveScanStartMs = null;
let _liveScanEnrichmentJobId = null;

function stopLiveScanMonitor() {
  clearRegisteredTimer('liveScan');
  _liveScanTimer = null;
}

// État inactif explicite du bouton d'arrêt : au lieu d'un « Arrêter » grisé ambigu,
// on affiche clairement qu'aucune recherche n'est active.
function renderStopIdle(force) {
  const stopBtn = document.getElementById('btn-stop-live-scan');
  if (!stopBtn) return;
  if (force || !currentLinkedSfId) {
    stopBtn.disabled = true;
    stopBtn.textContent = '⏹️ Aucune recherche active';
    stopBtn.setAttribute('aria-label', 'Aucune recherche ni scan SpiderFoot actif à arrêter');
    stopBtn.title = 'Aucune recherche ni scan en cours — cliquez sur « Rechercher » pour démarrer';
  }
}

function startLiveScanMonitor(scanId, target, enrichmentJobId = null) {
  stopLiveScanMonitor();
  _liveScanStartMs = Date.now();
  _liveScanEnrichmentJobId = enrichmentJobId;
  const stopBtn = document.getElementById('btn-stop-live-scan');
  if (stopBtn) stopBtn.disabled = false;
  if (typeof updateInvestigationMonitorStatus === 'function') updateInvestigationMonitorStatus('spiderfoot', 'pending', enrichmentJobId);
  pollLiveScan(scanId, enrichmentJobId);
  _liveScanTimer = registerTimer('liveScan', () => pollLiveScan(scanId, enrichmentJobId), 2500);
}

async function pollLiveScan(scanId, enrichmentJobId = null) {
  try {
    const data = await api('/api/spiderfoot/live?id=' + encodeURIComponent(scanId) + '&limit=10');
    const st = String(data.status || 'RUNNING').toUpperCase();
    if (typeof updateInvestigationMonitorStatus === 'function') {
      const monitorStatus = st === 'FINISHED' ? 'complete'
        : (['ABORTED', 'ERROR-FAILED'].includes(st) ? 'failed'
          : (['RUNNING', 'STARTING', 'ABORT-REQUESTED'].includes(st) ? 'running' : 'unknown'));
      updateInvestigationMonitorStatus('spiderfoot', monitorStatus, enrichmentJobId);
    }
    const badge = document.getElementById('live-scan-badge');
    const stopBtn = document.getElementById('btn-stop-live-scan');
    const elapsedSec = _liveScanStartMs ? Math.floor((Date.now() - _liveScanStartMs) / 1000) : 0;
    const mins = String(Math.floor(elapsedSec / 60)).padStart(2, '0');
    const secs = String(elapsedSec % 60).padStart(2, '0');

    const labelMap = {FINISHED: 'TERMINÉ', RUNNING: 'EN COURS', STARTING: 'DÉMARRAGE', ABORTED: 'ARRÊTÉ', 'ABORT-REQUESTED': 'ARRÊT...', 'ERROR-FAILED': 'ERREUR'};
    badge.textContent = labelMap[st] || st;
    badge.className = 'badge ' + (
      st === 'FINISHED' ? 'b-ok' :
      (st === 'ABORTED' || st === 'ERROR-FAILED' ? 'b-err' :
      (st === 'ABORT-REQUESTED' ? 'b-warn' : 'b-info'))
    );
    document.getElementById('live-scan-meta').textContent = `Scan ID: ${scanId} · Durée: ${mins}:${secs} · Corrélations/Événements: ${data.events ?? 0}`;

    const lines = data.lines || [];
    if (lines.length) {
      const formatted = lines
        .slice(-10)
        .map(l => `$ [${l.time}] ${l.component} --${String(l.level || 'info').toLowerCase()} "${l.message}"`);
      document.getElementById('live-scan-lines').textContent = formatted.join('\n');
    }

    if (st === 'ABORT-REQUESTED') {
      stopBtn.disabled = false;
      stopBtn.textContent = '⏹️ Arrêter / Détacher';
    } else if (st === 'FINISHED' || st === 'ABORTED' || st === 'ERROR-FAILED') {
      stopLiveScanMonitor();
      _liveScanEnrichmentJobId = null;
      renderStopIdle(true);
      refreshLinkedSf();
      if (st === 'FINISHED' && _activeInv) {
        syncSfToVault(scanId, _activeInv.id, _activeInv.target, true);
      }
    } else {
      stopBtn.disabled = false;
      stopBtn.textContent = '⏹️ Arrêter le scan';
    }
  } catch (e) {
    // Mode résilient : ne jamais interrompre le suivi en cas d'erreur réseau passagère
    pushCmdLog(`[WARN] Polling SpiderFoot (${scanId}) temporairement indisponible — poursuite automatique...`);
  }
}

async function pollSpiderfootStopToTerminal(scanId, enrichmentJobId) {
  try {
    const data = await api('/api/spiderfoot/live?id=' + encodeURIComponent(scanId) + '&limit=1');
    const st = String(data.status || '').toUpperCase();
    if (typeof updateInvestigationMonitorStatus === 'function') {
      const monitorStatus = st === 'FINISHED' ? 'complete'
        : (['ABORTED', 'ERROR-FAILED'].includes(st) ? 'failed'
          : (['RUNNING', 'STARTING', 'ABORT-REQUESTED'].includes(st) ? 'running' : 'unknown'));
      updateInvestigationMonitorStatus('spiderfoot', monitorStatus, enrichmentJobId);
    }
    if (['FINISHED', 'ABORTED', 'ERROR-FAILED'].includes(st)) return;
  } catch (e) {
    if (typeof updateInvestigationMonitorStatus === 'function') updateInvestigationMonitorStatus('spiderfoot', 'unknown', enrichmentJobId);
  }
  setTimeout(() => pollSpiderfootStopToTerminal(scanId, enrichmentJobId), 2500);
}

async function stopLiveScan() {
  if (!currentLinkedSfId) {
    stopLiveScanMonitor();
    toast('Aucun scan actif détecté.');
    return;
  }
  const scanId = currentLinkedSfId;
  const enrichmentJobId = _liveScanEnrichmentJobId;
  // Arrêter immédiatement le défilement temps réel dès le clic utilisateur
  stopLiveScanMonitor();
  currentLinkedSfId = null;
  _liveScanEnrichmentJobId = null;

  const stopBtn = document.getElementById('btn-stop-live-scan');
  stopBtn.disabled = true;
  stopBtn.textContent = '⏳ Arrêt...';
  const badge = document.getElementById('live-scan-badge');
  badge.textContent = 'ARRÊTÉ';
  badge.className = 'badge b-warn';
  pushCmdLog(`spiderfoot-stop --id ${scanId} (suivi console arrêté)`);

  try {
    const res = await api('/api/spiderfoot/stop', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({id: scanId})
    });
    if (res.ok) {
      pushCmdLog(`spiderfoot-stop -> ${res.message || 'ABORT-REQUESTED (SpiderFoot termine sa requête en cours puis stoppe)'}`);
      toast(res.message || 'Arrêt du scan SpiderFoot demandé et console détachée.');
    } else {
      pushCmdLog(`[WARN] Réponse SpiderFoot : ${res.message || 'scan déjà arrêté'}`);
      toast(res.message || 'Console détachée.');
    }
  } catch (err) {
    pushCmdLog(`[WARN] Erreur réseau lors de l'arrêt : ${err.message || err}`);
  } finally {
    renderStopIdle();
    document.getElementById('live-scan-meta').textContent = `Scan ${scanId} arrêté · Aucune recherche active — en attente d'une nouvelle investigation`;
    const banner = document.getElementById('bg-scan-banner');
    if (banner) banner.style.display = 'none';
    pollSpiderfootStopToTerminal(scanId, enrichmentJobId);
  }
}

async function reattachRunningScan() {
  try {
    const data = await api('/api/spiderfoot/scans');
    if (!data.ok || !Array.isArray(data.scans)) return;
    // Ne jamais lancer le défilement automatiquement au chargement : proposer une bannière discrète si un ancien scan tourne
    const running = data.scans.find(s => ['RUNNING', 'STARTING'].includes(String(s.status || '').toUpperCase()));
    const banner = document.getElementById('bg-scan-banner');
    if (running && !currentLinkedSfId && banner) {
      const scan = {id: running.id, target: running.target, name: running.name};
      const followAction = regAction(() => {
        banner.style.display = 'none'; currentLinkedSfId = scan.id; startLiveScanMonitor(scan.id, scan.target);
      });
      const stopAction = regAction(() => { banner.style.display = 'none'; stopSfScan(scan.id); });
      banner.style.display = 'block';
      banner.innerHTML = `
        <div class="row" style="justify-content:space-between;">
          <span>⏳ Un scan SpiderFoot d'une session précédente est toujours actif : <strong>${esc(running.name)}</strong> (<code>${esc(running.target)}</code> · ${esc(running.status)})</span>
          <div class="row">
            <button type="button" class="sec sm" data-action="run-registered" data-reg="${followAction}">👁️ Suivre</button>
            <button type="button" class="danger sm" data-action="run-registered" data-reg="${stopAction}">⏹️ Arrêter</button>
            <button type="button" class="sec sm" data-action="run-registered" data-reg="${regAction(() => { banner.style.display = 'none'; })}">Ignorer</button>
          </div>
        </div>
      `;
    }
  } catch (e) {
    console.error(e);
  }
}

async function refreshLinkedSf() {
  if (!currentLinkedSfId) return;
  const box = document.getElementById('linked-sf-box');
  box.innerHTML = '<span class="muted">Synchronisation avec SpiderFoot...</span>';
  const sum = await api('/api/spiderfoot/summary?id=' + encodeURIComponent(currentLinkedSfId));
  const sourceUrl = spiderfootScanUrl(currentLinkedSfId);
  const inspectAction = regAction(() => inspectSfScan(currentLinkedSfId, 'Scan lié'));
  const syncAction = regAction(() => syncSfToVault(currentLinkedSfId, _activeInv ? _activeInv.id : '', _activeInv ? _activeInv.target : ''));
  const rows = sum.summary || [];
  box.innerHTML = `
    <div style="margin-bottom:10px;">
      Scan ID : <code>${esc(currentLinkedSfId)}</code>
      <button type="button" class="sec sm" style="margin-left:8px;" data-action="run-registered" data-reg="${inspectAction}">Voir détails</button>
      <button type="button" class="sec sm" style="margin-left:6px;" data-action="run-registered" data-reg="${syncAction}">📥 Classer dans le Coffre</button>
      ${sourceUrl ? `<a href="${esc(sourceUrl)}" target="_blank" rel="noopener noreferrer" style="margin-left:8px;">Graphe SpiderFoot ↗</a>` : ''}
    </div>
    ${rows.length
      ? `<div class="chips">${rows.map(r => `<span class="chip">${esc(r[1] || r[0])} : <strong>${esc(r[3] ?? r[2] ?? '')}</strong></span>`).join('')}</div>`
      : '<span class="muted">Scan en cours d\'exécution, aucun événement collecté pour le moment...</span>'}
  `;
}

async function loadSpiderfootScans() {
  const tbody = document.getElementById('sf-scans-body');
  const data = await api('/api/spiderfoot/scans');
  if (!data.ok) {
    tbody.innerHTML = `<tr><td colspan="5"><span class="badge b-err">${esc(data.error)}</span></td></tr>`;
    return;
  }
  if (!data.scans.length) {
    tbody.innerHTML = '<tr><td colspan="5" class="muted">Aucun scan SpiderFoot pour le moment.</td></tr>';
    return;
  }
  tbody.innerHTML = data.scans.map(s => {
    const cls = s.status === 'FINISHED' ? 'b-ok' : (s.status === 'RUNNING' || s.status === 'STARTING' ? 'b-info' : (s.status === 'ABORTED' ? 'b-err' : 'b-warn'));
    const inspectAction = regAction(() => inspectSfScan(s.id, s.name));
    const syncAction = regAction(() => syncSfToVault(s.id, s.id, s.target));
    const stopAction = regAction(() => stopSfScan(s.id));
    const sourceUrl = spiderfootScanUrl(s.id);
    return `
      <tr>
        <td><strong>${esc(s.name)}</strong><br><span class="muted">${esc(s.created)}</span></td>
        <td><code>${esc(s.target)}</code></td>
        <td><span class="badge ${cls}">${esc(s.status)}</span></td>
        <td>${esc(s.events)}</td>
        <td class="row">
          <button type="button" class="sec sm" data-action="run-registered" data-reg="${inspectAction}">Résultats</button>
          <button type="button" class="sec sm" data-action="run-registered" data-reg="${syncAction}">📥 Classer</button>
          ${sourceUrl ? `<a href="${esc(sourceUrl)}" target="_blank" rel="noopener noreferrer"><span class="sec sm">Graphe ↗</span></a>` : ''}
          ${(s.status === 'RUNNING' || s.status === 'STARTING') ? `<button type="button" class="danger sm" data-action="run-registered" data-reg="${stopAction}">Stop</button>` : ''}
        </td>
      </tr>
    `;
  }).join('');
}

async function stopSfScan(id) {
  const res = await api('/api/spiderfoot/stop', {
    method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({id})
  });
  toast(res.message || (res.ok ? 'Arrêt du scan demandé.' : 'Échec de l\'arrêt.'));
  setTimeout(loadSpiderfootScans, 1000);
}

async function inspectSfScan(id, name, eventType = '') {
  const card = document.getElementById('sf-detail-card');
  card.style.display = 'block';
  document.getElementById('sf-detail-title').textContent = `Résultats SpiderFoot : ${name} (${id})`;
  switchTab('spiderfoot');

  const [sum, res] = await Promise.all([
    api('/api/spiderfoot/summary?id=' + encodeURIComponent(id)),
    api('/api/spiderfoot/results?id=' + encodeURIComponent(id) + (eventType ? '&eventType=' + encodeURIComponent(eventType) : ''))
  ]);

  const allAction = regAction(() => inspectSfScan(id, name, ''));
  document.getElementById('sf-summary-chips').innerHTML =
    `<button type="button" class="sec sm" data-action="run-registered" data-reg="${allAction}">Tous</button>` +
    (sum.summary || []).map(r => {
      const eventAction = regAction(() => inspectSfScan(id, name, r[0]));
      return `<button type="button" class="sec sm" data-action="run-registered" data-reg="${eventAction}">${esc(r[1] || r[0])} (${esc(r[3] ?? r[2] ?? '')})</button>`;
    }).join('');

  const tbody = document.getElementById('sf-results-body');
  if (!res.results || !res.results.length) {
    tbody.innerHTML = '<tr><td colspan="4" class="muted">Aucun événement trouvé.</td></tr>';
    return;
  }
  tbody.innerHTML = res.results.map(r => {
    const pivotAction = regAction(() => pivotTarget(String(r.data || '').slice(0, 140)));
    return `
      <tr>
        <td><span class="badge b-info">${esc(r.type)}</span></td>
        <td style="word-break:break-word;font-family:monospace;font-size:0.8rem;">${esc(r.data)}</td>
        <td class="muted">${esc(r.module)}</td>
        <td><button type="button" class="sec sm" data-action="run-registered" data-reg="${pivotAction}">Pivot</button></td>
      </tr>
    `;
  }).join('');
}

// --- Sentinel ---
let _autoPollTimer = null;

async function sentinelAutoConnect() {
  const countryEl = document.getElementById('auto-country');
  const country = countryEl ? countryEl.value : '';
  const btn = document.getElementById('btn-autoconnect');
  if (btn) btn.disabled = true;
  toast('Connexion automatique au meilleur tunnel gratuit (7 essais max)...');
  await api('/api/sentinel/autoconnect', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({country, max_attempts: 7})
  });
  pollAutoConnect(true);
}

async function pollAutoConnect(continuous = false) {
  const st = await api('/api/sentinel/autoconnect/status');
  const logEl = document.getElementById('autoconnect-log');
  if (logEl) {
    logEl.textContent = (st.log && st.log.length) ? st.log.join('\n') : 'Prêt.';
  }
  const btn = document.getElementById('btn-autoconnect');
  if (st.running) {
    if (btn) { btn.disabled = true; btn.textContent = `⏳ Essai ${st.attempt || 1}/${st.max_attempts || 7}...`; }
    if (continuous) {
      clearTimeout(_autoPollTimer);
      _autoPollTimer = setTimeout(() => pollAutoConnect(true), 2000);
    }
  } else {
    if (btn) { btn.disabled = false; btn.textContent = "⚡ Connecter / Changer d'IP (Auto · 7 essais)"; }
    clearTimeout(_autoPollTimer);
    refreshHealth();
  }
}

async function sentinelLoadNodes() {
  const free = document.getElementById('sent-free-only').checked ? '1' : '0';
  document.getElementById('sent-nodes-out').textContent = 'Interrogation du réseau Sentinel...';
  const data = await api('/api/sentinel/nodes?free=' + free);
  document.getElementById('sent-nodes-out').textContent = data.output || 'Aucun résultat.';
}

async function sentinelConnect() {
  const addr = document.getElementById('sent-node-addr').value.trim();
  if (!addr) { toast('Saisissez une adresse de nœud Sentinel.'); return; }
  document.getElementById('sent-action-log').textContent = 'Connexion à ' + addr + '...';
  const data = await api('/api/sentinel/connect', {
    method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({address: addr})
  });
  document.getElementById('sent-action-log').textContent = data.output || (data.ok ? 'Connecté.' : 'Échec.');
  refreshHealth();
}

async function sentinelDisconnect() {
  document.getElementById('sent-action-log').textContent = 'Déconnexion...';
  const data = await api('/api/sentinel/disconnect', {method: 'POST'});
  document.getElementById('sent-action-log').textContent = data.output || 'Déconnecté.';
  refreshHealth();
}

async function sentinelKillswitch(enable) {
  await api('/api/sentinel/killswitch', {
    method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({enable})
  });
  toast(enable ? 'Kill Switch ACTIVÉ.' : 'Kill Switch DÉSACTIVÉ.');
  refreshHealth();
}

