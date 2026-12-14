// --- Dossiers ---
let _dossiersCache = [];
let _dossiersHasLoaded = false;
let _dossiersLoadSequence = 0;

function renderDossiersLoadStatus(state) {
  const box = document.getElementById('dossiers-load-status');
  if (!box) return;
  if (state === 'success') {
    box.hidden = true;
    box.removeAttribute('data-state');
    box.setAttribute('role', 'status');
    box.setAttribute('aria-live', 'polite');
    box.replaceChildren();
    return;
  }
  const failed = state === 'error';
  const stale = failed && _dossiersHasLoaded;
  box.hidden = false;
  box.dataset.state = failed ? (stale ? 'warning' : 'error') : 'loading';
  box.setAttribute('role', failed && !stale ? 'alert' : 'status');
  box.setAttribute('aria-live', failed && !stale ? 'assertive' : 'polite');
  const message = failed
    ? (stale
      ? 'Impossible d’actualiser les dossiers. Les données précédentes restent affichées et peuvent être anciennes.'
      : 'Impossible de charger les dossiers. Vérifiez que le Hub est joignable, puis réessayez.')
    : (_dossiersHasLoaded ? 'Actualisation des dossiers…' : 'Chargement des dossiers…');
  box.innerHTML = failed
    ? `<span class="view-load-message">${message}</span><span class="view-load-actions"><button type="button" class="sec sm" onclick="loadDossiers()">Réessayer</button></span>`
    : `<span class="view-load-message">${message}</span>`;
}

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
  if (!box || !_dossiersHasLoaded) return;
  const qInp = document.getElementById('dossiers-filter-q');
  const q = qInp ? qInp.value.trim().toLowerCase() : '';
  const activeId = String((typeof NAV_STATE !== 'undefined' && NAV_STATE.activeInvId) || (typeof HubState !== 'undefined' && HubState.invId) || '');
  let items = (_dossiersCache || []).filter(inv => {
    if (!q) return true;
    return `${inv.id || ''} ${inv.name || ''} ${inv.target || ''} ${inv.notes || ''}`.toLowerCase().includes(q);
  });
  if (!items.length) {
    box.innerHTML = q
      ? `<p class="feed-empty">Aucun dossier ne correspond à « ${esc(q)} ».</p>`
      : '<div class="feed-empty"><strong>Aucun dossier sauvegardé</strong><p>Les recherches sauvegardées apparaîtront ici.</p><button type="button" class="sec sm" onclick="switchTab(\'flux\')">Commencer une recherche</button></div>';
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
  if (!box) return false;
  const sequence = ++_dossiersLoadSequence;
  const panel = document.getElementById('tab-dossiers');
  if (panel) panel.setAttribute('aria-busy', 'true');
  renderDossiersLoadStatus('loading');
  try {
    const data = await api('/api/investigations', {requireHttpOk: true});
    if (sequence !== _dossiersLoadSequence) return false;
    if (!data || data.ok !== true || !Array.isArray(data.items)) throw new Error('invalid dossiers response');
    _dossiersCache = data.items;
    _dossiersHasLoaded = true;
    renderDossiersList();
    renderDossiersLoadStatus('success');
    return true;
  } catch (e) {
    if (sequence !== _dossiersLoadSequence) return false;
    // Keep the last successful list on screen; the separate status announces stale data without leaking error details.
    renderDossiersLoadStatus('error');
    return false;
  } finally {
    if (sequence === _dossiersLoadSequence && panel) panel.removeAttribute('aria-busy');
  }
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
