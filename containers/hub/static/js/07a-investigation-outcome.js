// Présentation des états de recherche et des coordonnées sourcées.
function renderInvestigationOutcome(response, phase = 'complete') {
  const summary = document.getElementById('search-outcome-summary');
  const contactSection = document.getElementById('search-contact-results');
  const contactList = document.getElementById('search-contact-list');
  if (!summary || !contactSection || !contactList) return;

  const data = response || {};
  const statusLabels = {
    running: 'Recherche en cours', pending: 'En cours', complete: 'Terminé', completed: 'Terminé',
    results: 'Résultats disponibles', no_results: 'Aucun résultat', not_run: 'Non lancé',
    degraded: 'Partiel', failed: 'Échec', error: 'Échec', unavailable: 'Indisponible',
  };
  const statusLabel = value => {
    const key = String(value || '').toLowerCase();
    return statusLabels[key] || (value ? String(value) : 'État non fourni');
  };
  const engineLabels = {
    searxng: 'Recherche Web', web: 'Recherche Web', spiderfoot: 'SpiderFoot', autopivot: 'Recherches complémentaires',
    deep: 'Recherche approfondie', deepweb: 'Recherche approfondie', darkweb: 'Recherche spécialisée', social: 'Sources sociales',
  };
  const labelEngine = name => engineLabels[String(name || '').toLowerCase()] || String(name || 'Moteur');
  const safeUrl = raw => {
    try { const url = new URL(String(raw || ''), window.location.href); return ['http:', 'https:'].includes(url.protocol) ? url.href : ''; }
    catch (e) { return ''; }
  };
  const asItems = value => Array.isArray(value) ? value : (value == null ? [] : [value]);
  const toText = value => {
    if (value && typeof value === 'object') return value.error || value.message || value.name || value.engine || value.task || JSON.stringify(value);
    return String(value == null ? '' : value);
  };
  const rawSearchStatus = data.search_status || (phase === 'running' ? 'running' : (data.ok ? 'complete' : 'degraded'));
  const identityStatus = String(data.identity_status || '').toLowerCase();
  const identityMessages = {
    candidate_match: 'Le nom correspond à une piste. Vérifiez un autre élément avant de rattacher les résultats; un nom seul ne confirme pas l’identité.',
    ambiguous: 'Plusieurs personnes peuvent correspondre. Vérifiez des éléments indépendants avant de rattacher les résultats.',
    unanchored: 'Aucun élément de contexte ne rattache suffisamment ces résultats à la personne recherchée.',
  };
  const identityMessage = identityStatus ? (identityMessages[identityStatus] || 'Le rattachement des résultats reste à vérifier.') : '';
  const enrichStatus = data.enrichment_status || 'not_run';
  const engines = data.engine_status && typeof data.engine_status === 'object' ? Object.entries(data.engine_status) : [];
  const pending = asItems(data.pending_enrichments);
  const incomplete = asItems(data.incomplete_enrichments);
  const errors = asItems(data.errors);
  const statusClass = String(enrichStatus).toLowerCase() === 'degraded' || incomplete.length || errors.length ? 'b-warn' :
    (['complete', 'completed'].includes(String(enrichStatus).toLowerCase()) ? 'b-ok' : 'b-info');

  if (String(rawSearchStatus).toLowerCase() === 'not_run' && phase !== 'running') {
    summary.hidden = true;
    contactSection.hidden = true;
    summary.innerHTML = '';
    contactList.innerHTML = '';
    return;
  }

  summary.hidden = false;
  summary.dataset.searchStatus = String(rawSearchStatus);
  summary.dataset.identityStatus = identityStatus;
  summary.dataset.enrichmentStatus = String(enrichStatus);
  summary.innerHTML = `
    <div class="outcome-heading"><strong>État de la recherche</strong><span class="badge ${statusClass}">${esc(statusLabel(rawSearchStatus))}</span></div>
    ${identityMessage ? `<p class="outcome-identity-status contact-match-note" data-identity-status="${esc(identityStatus)}"><strong>Rattachement :</strong> ${esc(identityMessage)}</p>` : ''}
    <p class="outcome-enrichment">Enrichissements : <strong>${esc(statusLabel(enrichStatus))}</strong>${pending.length ? ` · ${pending.length} tâche(s) en cours` : ''}</p>
    ${engines.length ? `<ul class="engine-status-list" aria-label="État des sources utilisées">${engines.map(([name, value]) => {
      const state = value && typeof value === 'object' ? (value.status || (value.ok === false ? 'degraded' : value.ok === true ? 'complete' : value.state)) : value;
      const detail = value && typeof value === 'object' ? (value.error || value.message || '') : '';
      return `<li><span>${esc(labelEngine(name))}</span><strong>${esc(statusLabel(state))}</strong>${detail ? `<span class="muted">${esc(detail)}</span>` : ''}</li>`;
    }).join('')}</ul>` : ''}
    ${pending.length ? `<p class="outcome-note">En cours : ${pending.map(item => esc(toText(item))).join(', ')}</p>` : ''}
    ${incomplete.length || errors.length ? `<details class="outcome-details"><summary>Voir ${incomplete.length + errors.length} élément(s) incomplet(s)</summary><ul>${[...incomplete, ...errors].map(item => `<li>${esc(toText(item))}</li>`).join('')}</ul></details>` : ''}
  `;

  if (phase === 'running') {
    contactSection.hidden = true;
    contactList.innerHTML = '';
    return;
  }

  const searxContacts = data.searxng && data.searxng.entities && data.searxng.entities.contacts;
  const investigationContacts = data.investigation && data.investigation.entities && data.investigation.entities.contacts;
  const contacts = [...asItems(searxContacts), ...asItems(investigationContacts)];
  const unique = new Map();
  contacts.forEach(contact => {
    if (!contact || typeof contact !== 'object') return;
    const type = String(contact.entity_type || 'contact').toLowerCase();
    const value = String(contact.value_norm || contact.value_raw || '').trim();
    if (!value) return;
    const key = `${type}|${value.toLowerCase()}|${contact.source_url || ''}`;
    if (!unique.has(key)) unique.set(key, contact);
  });
  const cards = Array.from(unique.values());
  contactSection.hidden = false;
  if (!cards.length) {
    contactList.innerHTML = '<p class="muted">Aucune adresse e-mail ou aucun numéro n’a été extrait de cette réponse. Consultez les sources ci-dessous et réessayez avec une précision si nécessaire.</p>';
    return;
  }
  contactList.innerHTML = cards.map(contact => {
    const value = String(contact.value_raw || contact.value_norm || '');
    const normalized = String(contact.value_norm || '');
    const type = /email|mail/i.test(contact.entity_type || '') ? 'E-mail' : (/phone|tel/i.test(contact.entity_type || '') ? 'Téléphone' : 'Coordonnée');
    const match = String(contact.identity_match || '').toLowerCase();
    const matchLabel = match === 'name_match' ? 'Nom repéré dans le texte · identité à vérifier' :
      (match === 'ambiguous' ? 'Association ambiguë · ne pas attribuer sans vérification' : 'Association à confirmer depuis la source');
    const url = safeUrl(contact.source_url);
    const source = contact.title || contact.source || contact.engine || 'Source non précisée';
    const provenance = [contact.engine && labelEngine(contact.engine), contact.source, contact.title].filter(Boolean).join(' · ');
    return `<article class="contact-result-card">
      <div class="contact-result-value"><span class="badge b-info">${esc(type)}</span><strong>${esc(value)}</strong></div>
      ${normalized && normalized !== value ? `<p class="muted">Format normalisé : <code>${esc(normalized)}</code></p>` : ''}
      <p class="contact-match-note">${esc(matchLabel)}</p>
      <p class="contact-provenance"><strong>Provenance :</strong> ${esc(provenance || 'non fournie')}</p>
      ${contact.snippet_ctx ? `<blockquote>${esc(contact.snippet_ctx)}</blockquote>` : ''}
      ${url ? `<a class="contact-source-link" href="${esc(url)}" target="_blank" rel="noopener noreferrer">Ouvrir la source : ${esc(source)} ↗</a>` : `<span class="muted">Source : ${esc(source)}${contact.source_url ? ' · lien non ouvrable' : ''}</span>`}
    </article>`;
  }).join('');
}
