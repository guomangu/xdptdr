// --- Dossiers ---
async function loadDossiers() {
  const box = document.getElementById('dossiers-list');
  const data = await api('/api/investigations');
  const items = data.items || [];
  if (!items.length) {
    box.innerHTML = '<p class="muted">Aucun dossier sauvegardé pour le moment. Lancez une recherche dans le premier onglet.</p>';
    return;
  }
  box.innerHTML = items.map(inv => {
    const pq = (inv.target_parsed && Array.isArray(inv.target_parsed.qualifiers)) ? inv.target_parsed.qualifiers : [];
    const pqHtml = pq.map(q => `<span class="tree-tag-mini">${_QUAL_ICONS[q.type] || '•'} ${esc(q.value)}</span>`).join(' ');
    return `
    <div class="result-item">
      <div class="row" style="justify-content:space-between;">
        <div>
          <strong>${esc(inv.name)}</strong>
          <span class="badge b-info" style="margin-left:6px;">${esc(inv.target)}</span>
          ${pqHtml ? `<span style="margin-left:6px;">${pqHtml}</span>` : ''}
          <span class="muted" style="margin-left:8px;">${esc(inv.created_at)} · IP VPN: ${esc(inv.vpn_ip)} · ${inv.searxng_count || 0} résultats SearXNG</span>
        </div>
        <div class="row">
          <button class="sm" onclick="openVaultForInv('${esc(inv.id)}')">🌲 Arbre</button>
          <button class="sec sm" onclick="openGraphForInv('${esc(inv.id)}')">🕸️ Graphe</button>
          <button class="sec sm" onclick="triggerAutoPivot('${esc(inv.id)}')">🔄 Auto-Pivot</button>
          <a href="/api/investigations/${encodeURIComponent(inv.id)}/export?format=md"><button class="sec sm" type="button">⬇ Markdown</button></a>
          <a href="/api/investigations/${encodeURIComponent(inv.id)}/export?format=json"><button class="sec sm" type="button">⬇ JSON</button></a>
          <button class="sec sm" onclick="pivotTarget('${esc(inv.target)}')">Relancer</button>
          <button class="danger sm" onclick="deleteDossier('${esc(inv.id)}')">Supprimer</button>
        </div>
      </div>
      <div style="margin-top:10px;">
        <textarea id="note-${esc(inv.id)}" rows="2" style="width:100%;" placeholder="Notes d'analyste OSINT...">${esc(inv.notes || '')}</textarea>
        <div style="margin-top:6px;">
          <button class="sec sm" onclick="saveNotes('${esc(inv.id)}')">Enregistrer les notes</button>
        </div>
      </div>
    </div>
  `;
  }).join('');
}

async function saveNotes(id) {
  const notes = document.getElementById('note-' + id).value;
  await api('/api/investigations/notes', {
    method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({id, notes})
  });
  toast('Notes enregistrées dans ./hub-data/.');
}

async function deleteDossier(id) {
  await api('/api/investigations/delete', {
    method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({id})
  });
  toast('Dossier supprimé.');
  loadDossiers();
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
    tools.map(t => `
      <div class="card">
        <h2><span>${t.icon} ${t.name}</span><span class="badge b-info">:${t.port}</span></h2>
        <p class="muted">${t.desc}</p>
        <a href="http://127.0.0.1:${t.port}" target="_blank"><button type="button">Ouvrir l'interface ↗</button></a>
      </div>
    `).join('') +
    micro.map(m => `
      <div class="card">
        <h2><span>${m.icon} ${m.name}</span><span class="badge ${m.up ? 'b-ok' : 'b-warn'}">${m.up ? 'ACTIF' : 'ARRÊTÉ'}</span></h2>
        <p class="muted">${m.desc}</p>
        <code class="muted">${m.port}</code>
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
  el.innerHTML = `
    <div class="corr-banner-v2">
      <div class="row" style="justify-content:space-between; margin-bottom:4px;">
        <strong style="color:#fca5a5; font-size:0.86rem;">⚡ Corrélations critiques détectées (${correlations.length})</strong>
        <span class="muted" style="font-size:0.74rem;">Indicateurs partagés entre plusieurs cibles</span>
      </div>
      ${correlations.slice(0, 8).map(c => {
        const pk = regData(c.indicator || '');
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
            <button class="sec sm" onclick="pivotTarget(_actionStore.get('${pk}'))">Pivoter</button>
          </div>
        `;
      }).join('')}
    </div>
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
    toast(`Auto-Pivot récursif lancé (${maxDepth} niveau(x), sans refaire les pivots déjà effectués)...`);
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
  if (res.ok) toast('Arrêt gracieux de l\'Auto-Pivot demandé.');
}

async function pauseAutoPivot(invId) {
  if (!invId) return;
  try {
    const res = await api('/api/investigate/autopivot/pause', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({inv_id: invId})
    });
    if (res.ok && res.paused) toast('⏸️ Auto-Pivot mis en pause — aucune requête externe pendant la pause.');
    else if (res.ok) toast('Aucun auto-pivot en cours à mettre en pause.');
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
    if (res.ok) toast('▶️ Auto-Pivot repris (les pivots déjà faits ne sont pas refaits).');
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
      bar.innerHTML = `
        <div class="row" style="justify-content:space-between;">
          <div>
            <span class="badge ${st.paused ? 'b-warn' : 'b-info'}">${st.paused ? '⏸️ AUTO-PIVOT EN PAUSE' : '🔄 AUTO-PIVOT RÉCURSIF'} · NIVEAU ${st.current_level || 1}/${st.max_depth || 2}</span>
            <strong style="margin-left:8px;">${esc(st.current_entity || 'Analyse des entités prioritaires...')}</strong>
            <span class="muted" style="margin-left:8px;">${pivotsCount} pivot(s) · +${added} découverte(s)</span>
          </div>
          <div class="row" style="gap:6px;">
            ${st.paused
              ? `<button class="sec sm" onclick="resumeAutoPivot('${esc(invId)}')">▶️ Reprendre</button>`
              : `<button class="sec sm" onclick="pauseAutoPivot('${esc(invId)}')" title="Met en pause sans arrêter : aucune requête externe pendant la pause">⏸️ Pause</button>`}
            <button class="danger sm" onclick="stopAutoPivot('${esc(invId)}')">⏹️ Stopper Auto-Pivot</button>
          </div>
        </div>
      `;
    } else {
      bar.innerHTML = `
        <div class="row" style="justify-content:space-between;">
          <div>
            <span class="badge b-ok">✅ AUTO-PIVOT TERMINÉ (${st.current_level || 0}/${st.max_depth || 2} niveaux)</span>
            <span style="margin-left:8px;"><strong>${pivotsCount}</strong> pivot(s) exécuté(s) · <strong>+${added}</strong> découverte(s) croisée(s) · <strong>${st.correlations_count || 0}</strong> corrélation(s)</span>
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
    pushCmdLog(`autopivot-done --inv ${invId} -> +${added} découvertes (${pivotsCount} pivots sur ${st.current_level || 0} niveau(x))`);
    toast(`Auto-Pivot récursif terminé : +${added} découverte(s) ajoutée(s) (${pivotsCount} pivots).`);
    refreshActiveViews();
  }
}

async function openApiKeysModal() {
  document.getElementById('apikeys-modal').classList.add('open');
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
  document.getElementById('apikeys-modal').classList.remove('open');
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
  document.getElementById('inspect-modal').classList.add('open');
}

function closeInspectModal() {
  document.getElementById('inspect-modal').classList.remove('open');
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
      <span class="badge b-info">+${res.stored_findings || 0} découvertes injectées dans le Coffre</span>
      ${tls.tls_version ? `<span class="badge b-ok">${esc(tls.tls_version)}</span>` : ''}
    </div>
    <h3>🛠️ Technologies &amp; Analytics</h3>
    <div class="chips">
      ${techs.map(t => `<span class="chip">${esc(t)}</span>`).join('') || '<span class="muted">Aucune détectée</span>'}
      ${aids.map(a => `<span class="chip" style="border-color:var(--warn);">📊 ${esc(a)}</span>`).join('')}
    </div>
    <h3>🔐 Certificat TLS/X.509 &amp; SAN (${sans.length})</h3>
    <div class="muted" style="margin-bottom:6px;">Émetteur : ${esc((tls.issuer || {}).organizationName || 'Inconnu')} · Validité : ${esc(tls.notBefore || '')} → ${esc(tls.notAfter || '')}</div>
    <div class="chips">${sans.slice(0, 30).map(s => `<span class="chip">${esc(s)} <button class="sec" onclick="closeInspectModal();pivotTarget('${esc(s.replace(/^\*\./, ''))}')">Pivot</button></span>`).join('') || '<span class="muted">Aucun SAN</span>'}</div>
    <h3>🛡️ En-têtes HTTP &amp; Sécurité</h3>
    <pre>${esc(JSON.stringify({headers: http.headers, security_headers: http.security_headers, redirects: http.redirects}, null, 2))}</pre>
    ${wc.robots_txt && wc.robots_txt.present ? `<h3>🤖 /robots.txt</h3><pre>${esc((wc.robots_txt.content || '').slice(0, 1500))}</pre>` : ''}
    ${wc.security_txt && wc.security_txt.present ? `<h3>🔒 /.well-known/security.txt</h3><pre>${esc((wc.security_txt.content || '').slice(0, 1500))}</pre>` : ''}
  `;
  openInspectModal('🌐 Web-Check : ' + (wc.host || url), html);
  refreshActiveViews();
}

async function inspectDocumentForensics(url, invId, target, btn) {
  if (btn) { btn.disabled = true; btn.textContent = '⏳ Analyse...'; }
  openInspectModal('🔬 Analyse Forensics : ' + url, '<p class="muted">Téléchargement via VPN et extraction EXIF/PDF/OCR en cours...</p>');
  const res = await api('/api/forensics/inspect', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({url, inv_id: invId, target})
  });
  if (btn) { btn.disabled = false; btn.textContent = '🔬 Analyser métadonnées'; }
  if (!res.ok) {
    openInspectModal('🔬 Forensics (indisponible)', `<span class="badge b-warn">${esc(res.error || 'Micro-conteneur doc-forensics indisponible')}</span>`);
    return;
  }
  const html = `
    <div class="badge b-ok" style="margin-bottom:10px;">+${res.stored_findings || 0} entités &amp; métadonnées indexées dans le Coffre FTS5</div>
    <h3>📋 Métadonnées extraites (ExifTool)</h3>
    <pre>${esc(JSON.stringify(res.metadata || {}, null, 2))}</pre>
    <h3>🧩 Entités extraites</h3>
    <pre>${esc(JSON.stringify(res.entities || {}, null, 2))}</pre>
    <h3>📄 Aperçu du texte extrait (Poppler / OCR)</h3>
    <pre>${esc(res.extracted_text_preview || '(Aucun texte extrait)')}</pre>
  `;
  openInspectModal('🔬 Forensics : ' + url, html);
  refreshActiveViews();
}

async function verifyArchiveIntegrity(archId, btn) {
  if (btn) { btn.disabled = true; btn.textContent = '⏳ Vérif...'; }
  const res = await api('/api/archives/' + encodeURIComponent(archId) + '/verify', {method: 'POST'});
  if (btn) {
    btn.disabled = false;
    btn.textContent = res.valid ? '✅ Intègre' : '❌ Altéré';
  }
  toast(res.message || (res.valid ? 'Archive intègre !' : 'Erreur de vérification'));
}

