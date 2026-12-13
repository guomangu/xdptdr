// Présentation des états de recherche et des coordonnées sourcées.
const _contactReviewStatesByInv = new Map();
let _contactCandidatesForDisplay = [];
let _contactReviewViewRestored = false;

function safeUrl(raw) {
  if (typeof safeHttpUrl === 'function') return safeHttpUrl(raw);
  try {
    const url = new URL(String(raw || ''), window.location.href);
    return ['http:', 'https:'].includes(url.protocol) && !url.username && !url.password ? url.href : '';
  } catch (e) {
    return '';
  }
}

const engineLabels = {
  searxng: 'Recherche Web', web: 'Recherche Web', spiderfoot: 'SpiderFoot', autopivot: 'Recherches complémentaires',
  deep: 'Recherche approfondie', deepweb: 'Recherche approfondie', darkweb: 'Recherche spécialisée', social: 'Sources sociales',
};

function labelEngine(name) {
  return engineLabels[String(name || '').toLowerCase()] || String(name || 'Moteur');
}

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
    _contactCandidatesForDisplay = [];
    _contactReviewViewRestored = false;
    updateContactSectionCopy(false);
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
    _contactCandidatesForDisplay = [];
    _contactReviewViewRestored = false;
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
    if (!unique.has(key) || (!unique.get(key).candidate_id && contact.candidate_id)) unique.set(key, contact);
  });
  _contactReviewViewRestored = false;
  _contactCandidatesForDisplay = Array.from(unique.values());
  updateContactSectionCopy(false);
  renderContactCandidates(_contactCandidatesForDisplay, false);
}

function updateContactSectionCopy(restored) {
  const heading = document.getElementById('search-contact-heading');
  const help = document.getElementById('search-contact-help');
  if (heading) heading.textContent = restored ? 'Contacts de ce dossier' : 'Coordonnées trouvées dans les extraits';
  if (help) help.textContent = restored
    ? 'Les décisions sur ces contacts ont été restaurées. Le résumé des moteurs et enrichissements ne l’est pas; relancez une recherche pour obtenir un nouveau statut.'
    : 'Vérifiez chaque source avant de retenir une adresse ou un numéro. Un nom visible ne confirme pas à lui seul l’identité.';
}

function contactReviewStatusId(candidateId) {
  return `contact-review-status-${String(candidateId || '').replace(/[^a-zA-Z0-9_-]/g, '-')}`;
}

function renderContactCandidates(contacts, restored = false) {
  const contactSection = document.getElementById('search-contact-results');
  const contactList = document.getElementById('search-contact-list');
  if (!contactSection || !contactList) return;
  const cards = Array.isArray(contacts) ? contacts : [];
  _contactCandidatesForDisplay = cards;
  _contactReviewViewRestored = restored;
  updateContactSectionCopy(restored);
  if (!cards.length && restored) {
    contactSection.hidden = true;
    contactList.innerHTML = '';
    return;
  }
  contactSection.hidden = false;
  if (!cards.length) {
    contactList.innerHTML = '<p class="muted">Aucune adresse e-mail ou aucun numéro n’a été extrait de cette réponse. Consultez les sources ci-dessous et réessayez avec une précision si nécessaire.</p>';
    return;
  }
  const invId = String((typeof HubState !== 'undefined' && HubState.invId) || '');
  const reviewMap = _contactReviewStatesByInv.get(invId) || new Map();
  contactList.innerHTML = cards.map((contact, index) => {
    const value = String(contact.value_raw || contact.value_norm || '');
    const normalized = String(contact.value_norm || '');
    const type = /email|mail/i.test(contact.entity_type || '') ? 'E-mail' : (/phone|tel/i.test(contact.entity_type || '') ? 'Téléphone' : 'Coordonnée');
    const match = String(contact.identity_match || '').toLowerCase();
    const matchLabel = match === 'name_match' ? 'Le nom apparaît dans le texte, mais ce contact n’est pas confirmé comme appartenant à la personne recherchée.' :
      (match === 'ambiguous' ? 'Association ambiguë : vérifiez la source et d’autres éléments avant de retenir ce contact.' :
        (match === 'unanchored' ? 'Aucun élément de contexte ne relie clairement ce contact à la personne recherchée.' : 'Lien avec la personne à vérifier à partir de la source.'));
    const url = safeUrl(contact.source_url);
    const source = contact.title || contact.source || contact.engine || 'Source non précisée';
    const provenance = [contact.engine && labelEngine(contact.engine), contact.source, contact.title].filter(Boolean).join(' · ');
    const candidateId = contact.candidate_id == null ? '' : String(contact.candidate_id).trim();
    const review = candidateId ? (reviewMap.get(candidateId) || contact) : contact;
    const reviewStatus = String(review.review_status || 'pending').toLowerCase();
    const reviewLabels = {pending: 'À examiner', validated: 'Contact confirmé par vous', rejected: 'Contact refusé par vous'};
    const statusText = reviewLabels[reviewStatus] || 'À examiner';
    const actionsAvailable = !!candidateId && !!invId;
    const unavailableId = `contact-review-unavailable-${index}`;
    const statusId = candidateId ? contactReviewStatusId(candidateId) : `contact-review-status-${index}`;
    return `<article class="contact-result-card">
      <div class="contact-result-value"><span class="badge b-info">${esc(type)}</span><strong>${esc(value)}</strong></div>
      ${normalized && normalized !== value ? `<p class="muted">Format normalisé : <code>${esc(normalized)}</code></p>` : ''}
      <p class="contact-match-note">${esc(matchLabel)}</p>
      <p class="contact-provenance"><strong>Provenance :</strong> ${esc(provenance || 'non fournie')}</p>
      ${contact.snippet_ctx ? `<blockquote>${esc(contact.snippet_ctx)}</blockquote>` : ''}
      ${url ? `<a class="contact-source-link" href="${esc(url)}" target="_blank" rel="noopener noreferrer">Ouvrir la source : ${esc(source)} ↗</a>` : `<span class="muted">Source : ${esc(source)}${contact.source_url ? ' · lien non ouvrable' : ''}</span>`}
      <p class="contact-review-status" id="${statusId}" role="status" aria-live="polite" aria-atomic="true" tabindex="-1">État de revue : <strong>${esc(statusText)}</strong></p>
      <p class="contact-review-scope">Cette décision concerne ce contact extrait; elle ne confirme pas l’identité de la personne.</p>
      <div class="contact-review-actions" role="group" aria-label="Décision pour ce contact">
        <button type="button" class="btn-ok" data-action="review-contact" data-candidate-id="${esc(candidateId)}" data-review-decision="validated" aria-label="Confirmer ce contact : ${esc(value)}" ${!actionsAvailable || reviewStatus === 'validated' ? 'disabled' : ''} ${!actionsAvailable ? `aria-describedby="${unavailableId}" title="Une décision ne peut pas être enregistrée sans identifiant de contact et dossier."` : ''}>Confirmer ce contact</button>
        <button type="button" class="btn-rej" data-action="review-contact" data-candidate-id="${esc(candidateId)}" data-review-decision="rejected" aria-label="Refuser ce contact : ${esc(value)}" ${!actionsAvailable || reviewStatus === 'rejected' ? 'disabled' : ''} ${!actionsAvailable ? `aria-describedby="${unavailableId}" title="Une décision ne peut pas être enregistrée sans identifiant de contact et dossier."` : ''}>Refuser ce contact</button>
      </div>
      ${!actionsAvailable ? `<p class="contact-review-unavailable" id="${unavailableId}">Décision indisponible : ${candidateId ? 'ouvrez un dossier avant de revoir ce contact.' : 'aucun identifiant de contact n’a été fourni.'}</p>` : ''}
    </article>`;
  }).join('');
}

async function loadContactReviews(invId) {
  const id = String(invId || '').trim();
  if (!id) return false;
  try {
    const response = await api('/api/contact-reviews?inv_id=' + encodeURIComponent(id));
    if (!response || !response.ok) {
      toast('Impossible de restaurer les décisions de contacts pour ce dossier.');
      return false;
    }
    const contacts = Array.isArray(response.contacts) ? response.contacts : [];
    const reviews = new Map();
    contacts.forEach(contact => {
      if (contact && contact.candidate_id != null) reviews.set(String(contact.candidate_id), contact);
    });
    _contactReviewStatesByInv.set(id, reviews);
    if (typeof HubState !== 'undefined' && String(HubState.invId || '') === id) {
      const summary = document.getElementById('search-outcome-summary');
      if (summary) { summary.hidden = true; summary.innerHTML = ''; }
      renderContactCandidates(contacts, true);
    }
    return true;
  } catch (error) {
    toast('Impossible de restaurer les décisions de contacts pour ce dossier.');
    return false;
  }
}

async function reviewContactCandidate(candidateId, decision, button) {
  const id = String(candidateId || '').trim();
  const invId = String((typeof HubState !== 'undefined' && HubState.invId) || '').trim();
  if (!id || !invId || !['validated', 'rejected'].includes(decision)) return;
  const cardButtons = button && button.closest('.contact-result-card')
    ? Array.from(button.closest('.contact-result-card').querySelectorAll('[data-action="review-contact"]'))
    : (button ? [button] : []);
  const previousDisabled = cardButtons.map(item => item.disabled);
  cardButtons.forEach(item => { item.disabled = true; });
  try {
    const numericId = /^\d+$/.test(id) ? Number(id) : id;
    const response = await api('/api/contact-reviews', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({inv_id: invId, candidate_id: numericId, decision}),
    });
    if (!response || !response.ok) throw new Error((response && response.error) || 'Décision non enregistrée.');
    const reviews = _contactReviewStatesByInv.get(invId) || new Map();
    const contact = reviews.get(id) || _contactCandidatesForDisplay.find(item => String(item.candidate_id) === id) || {};
    reviews.set(id, {...contact, candidate_id: numericId, review_status: decision});
    _contactReviewStatesByInv.set(invId, reviews);
    if (String(HubState.invId || '') === invId) {
      renderContactCandidates(_contactCandidatesForDisplay, _contactReviewViewRestored);
      const status = document.getElementById(contactReviewStatusId(id));
      if (status) status.focus();
    }
    toast(decision === 'validated' ? 'Ce contact a été confirmé.' : 'Ce contact a été refusé.');
  } catch (error) {
    cardButtons.forEach((item, index) => {
      if (item.isConnected) item.disabled = previousDisabled[index];
    });
    if (button && button.isConnected && !button.disabled) button.focus();
    toast((error && error.message) || 'Impossible d’enregistrer la décision pour ce contact.');
  }
}
