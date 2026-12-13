async function runQuickDeepEnrich(btn) {
  const query = (document.getElementById('tool-deep-input').value || '').trim();
  const source = document.getElementById('tool-deep-src') ? document.getElementById('tool-deep-src').value : 'all';
  if (!query) { toast('Saisissez un pseudo, e-mail, domaine ou URL.'); return; }
  if (btn) { btn.disabled = true; btn.textContent = '⏳ Enrichissement...'; }
  try {
    const invId = (_activeInv && _activeInv.id) ? _activeInv.id : 'manual';
    const res = await api('/api/deep/enrich', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({source, query, inv_id: invId, target: query}),
    });
    if (res.ok) {
      toast(res.async ? `🌊 ${res.message}` : `🌊 Deep Web (${source}) : +${res.findings_added || 0} artefact(s) injecté(s)`);
      refreshActiveViews();
    } else {
      toast('❌ ' + (res.error || 'Échec Deep Web'));
    }
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = 'Enrichir'; }
  }
}

async function runQuickDarkweb(btn) {
  const val = (document.getElementById('tool-dw-input').value || '').trim();
  const optIn = !!(document.getElementById('tool-dw-optin') && document.getElementById('tool-dw-optin').checked);
  if (!val) { toast('Saisissez un mot-clé (Ahmia) ou une URL .onion v3.'); return; }
  if (btn) { btn.disabled = true; btn.textContent = '⏳ Tor/Ahmia...'; }
  try {
    const invId = (_activeInv && _activeInv.id) ? _activeInv.id : 'darkweb';
    const isOnion = /\.onion(\/|$)/i.test(val);
    const payload = isOnion
      ? {onion_url: val, allow_onion_fetch: optIn, inv_id: invId, target: val}
      : {query: val, inv_id: invId, target: val};
    const res = await api('/api/darkweb/search', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify(payload),
    });
    if (res.ok) {
      if (res.mode === 'active_tor') {
        toast(`🧅 Page .onion scellée HMAC (+${res.findings_added || 0} découverte)`);
      } else {
        toast(`🧅 Ahmia passif : ${(res.results || []).length} mention(s) .onion v3 (+${res.findings_added || 0} en coffre)`);
      }
      refreshActiveViews();
    } else {
      toast('⚠️ ' + (res.error || 'Recherche Dark Web bloquée'));
    }
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = 'Explorer'; }
  }
}

function refreshActiveViews() {
  refreshHealth();
  if (document.getElementById('tab-vault').classList.contains('active')) loadVault();
  if (document.getElementById('tab-graph').classList.contains('active')) loadGraph();
  if (document.getElementById('tab-flux') && document.getElementById('tab-flux').classList.contains('active') && HubState.invId) loadFluxFeed();
}

async function openGraphForInv(invId) {
  switchTab('graph');
  await loadGraph();
  const sel = document.getElementById('graph-inv-select');
  if (sel && invId) {
    sel.value = invId;
    await loadGraph();
  }
}

async function openVaultForInv(invId) {
  _vaultSelectedTags.clear();
  _vaultCat = 'all';
  _vaultViewMode = 'tree';
  switchTab('vault');
  await loadVault();
  const sel = document.getElementById('vault-inv-select');
  if (sel && invId) {
    sel.value = invId;
    await loadVault();
  }
}

async function verifyAllArchives() {
  const sel = document.getElementById('vault-inv-select');
  const invId = sel ? sel.value : '';
  openInspectModal('🛡️ Audit cryptographique en lot (SHA-256 + HMAC-SHA256)', '<p class="muted">Vérification de toutes les archives sur disque...</p>');
  const res = await api('/api/archives/verify-all', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({inv_id: invId})
  });
  if (!res.ok) {
    openInspectModal('🛡️ Audit cryptographique', '<span class="badge b-err">Échec de la vérification.</span>');
    return;
  }
  const rows = (res.results || []).map(r => `
    <tr>
      <td><span class="badge ${r.valid ? 'b-ok' : 'b-err'}">${r.valid ? 'INTÈGRE' : 'ALTÉRÉ'}</span></td>
      <td>${esc(r.title || r.archive_id)}</td>
      <td class="muted">${esc(r.hmac_sealed ? 'HMAC + SHA256' : 'SHA256 seul')}</td>
      <td class="muted">${esc(r.captured_at || '')}</td>
    </tr>
  `).join('');
  openInspectModal(
    `🛡️ Audit cryptographique : ${esc(res.valid)}/${esc(res.total)} archive(s) intègre(s)`,
    `<div class="chips" style="margin-bottom:10px;">
       <span class="badge b-ok">Valides : ${esc(res.valid)}</span>
       <span class="badge ${res.tampered ? 'b-err' : 'b-info'}">Altérées : ${esc(res.tampered)}</span>
     </div>
     ${rows ? `<table><thead><tr><th>Statut</th><th>Archive</th><th>Scellement</th><th>Date UTC</th></tr></thead><tbody>${rows}</tbody></table>` : '<p class="muted">Aucune archive dans ce périmètre.</p>'}`
  );
}

function runQuickWebCheck() {
  const val = document.getElementById('tool-wc-input').value.trim();
  if (!val) { toast('Saisissez un domaine ou une URL.'); return; }
  runWebCheck(val, _activeInv ? _activeInv.id : '', val);
}

async function runQuickSocmint(btn) {
  const val = document.getElementById('tool-soc-input').value.trim();
  if (!val) { toast('Saisissez un pseudo ou une adresse e-mail.'); return; }
  if (btn) { btn.disabled = true; btn.textContent = '⏳ En cours...'; }
  openInspectModal('🧑‍💻 Recherche SOCMINT : ' + val, '<p class="muted">Interrogation de socmint-worker (:8091 — Maigret / Holehe) via le tunnel VPN...</p>');
  const res = await api('/api/socmint/lookup', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({target: val, mode: 'auto', inv_id: _activeInv ? _activeInv.id : ''})
  });
  if (btn) { btn.disabled = false; btn.textContent = 'Rechercher'; }
  if (!res.ok) {
    openInspectModal('🧑‍💻 SOCMINT (indisponible)', `<span class="badge b-warn">${esc(res.error || 'socmint-worker indisponible')}</span>`);
    return;
  }
  const hits = res.results || [];
  const listHtml = hits.length
    ? hits.map(h => {
      const url = safeHttpUrl(h.url);
      return `<div class="result-item"><strong>${esc(h.site || h.service || '')}</strong> ${url ? `<div class="url"><a href="${esc(url)}" target="_blank" rel="noopener noreferrer">${esc(h.url)}</a></div>` : (h.url ? `<div class="url">${esc(h.url)}</div>` : '')}</div>`;
    }).join('')
    : '<p class="muted">Aucun compte public confirmé.</p>';
  openInspectModal(
    `🧑‍💻 SOCMINT (${String(res.engine || '')}) : ${String(res.count || 0)} résultat(s)`,
    `<div class="badge b-ok" style="margin-bottom:10px;">+${esc(res.stored_findings || 0)} découvertes classées dans le Coffre</div>${listHtml}`
  );
  refreshHealth();
  loadActivityFeed();
}

function runQuickForensics(btn) {
  const val = document.getElementById('tool-for-input').value.trim();
  if (!val) { toast('Saisissez l\'URL d\'un PDF ou d\'une image.'); return; }
  inspectDocumentForensics(val, _activeInv ? _activeInv.id : '', '', btn);
}

async function runQuickVisualCapture(btn) {
  const val = document.getElementById('tool-ren-input').value.trim();
  if (!val) { toast('Saisissez une URL complète (http:// ou https://).'); return; }
  await archiveOneUrl(val, '', _activeInv ? _activeInv.id : '', '', btn, true);
  loadActivityFeed();
}

async function testMcpGateway() {
  openInspectModal('🤖 Test Passerelle MCP (JSON-RPC 2.0)', '<p class="muted">Appel POST /api/mcp (tools/list)...</p>');
  const res = await api('/api/mcp', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({jsonrpc: '2.0', id: 1, method: 'tools/list'})
  });
  const tools = (res.result && res.result.tools) ? res.result.tools : [];
  const snippet = JSON.stringify({
    url: 'http://127.0.0.1:8090/api/mcp',
    example_request: {jsonrpc: '2.0', id: 1, method: 'tools/call', params: {name: 'osint_search_vault', arguments: {query: '', category: 'all'}}}
  }, null, 2);
  openInspectModal(
    `🤖 Passerelle MCP opérationnelle (${tools.length} outils)`,
    `<div class="chips" style="margin-bottom:10px;">${tools.map(t => `<span class="badge b-ok">${esc(t.name)}</span>`).join('')}</div>
     <h3>Outils exposés</h3>
     <pre>${esc(JSON.stringify(tools, null, 2))}</pre>
     <h3>Exemple d'appel JSON-RPC 2.0</h3>
     <pre>${esc(snippet)}</pre>`
  );
}

async function clearCallCache() {
  if (!confirm('Vider le cache persistant des appels externes (SearXNG, SOCMINT, Web-Check, Forensics) ?')) return;
  const res = await api('/api/cache/clear', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({})});
  if (res.ok) {
    toast(`Cache d'appels vidé (${res.deleted || 0} entrée(s) supprimée(s)).`);
    refreshHealth();
    loadActivityFeed();
  }
}

async function loadActivityFeed() {
  const el = document.getElementById('hub-activity-feed');
  if (!el) return;
  try {
    const res = await api('/api/activity');
    const evs = res.events || [];
    el.textContent = evs.length
      ? evs.slice(-20).map(e => `[${e.time}] (${e.component}) ${e.message}`).join('\n')
      : 'Les actions effectuées dans les outils apparaîtront ici.';
  } catch (e) {}
}

// ==================== Spec 06 — Flux « Twitter-like » & Boucle Tag-Driven ====================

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
    <div class="badge b-ok" style="margin-bottom:10px;">+${esc(res.stored_findings || 0)} entités &amp; métadonnées indexées dans le Coffre FTS5</div>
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
