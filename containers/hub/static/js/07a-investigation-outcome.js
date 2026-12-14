// Présentation des états de recherche et des coordonnées sourcées.
const _contactReviewStatesByInv = new Map();
let _contactCandidatesForDisplay = [];
let _contactReviewViewRestored = false;

const enrichmentTaskLabels = Object.freeze({
  archive: 'Archivage',
  forensics: 'Analyse de documents',
  webcheck: 'Vérification Web',
  socmint: 'Sources sociales',
  gravatar: 'Profil Gravatar',
  person_enrich: 'Profils publics',
  github: 'Profils GitHub',
  deep_sources: 'Sources approfondies',
  keyless_sources: 'Sources publiques',
});

const enrichmentStateLabels = Object.freeze({
  pending: 'En attente',
  running: 'En cours',
  complete: 'Tâche terminée',
  failed: 'Tâche en échec',
  unknown: 'Suivi indisponible',
});

const enrichmentGroupStateLabels = Object.freeze({
  pending: 'Enrichissements en attente',
  running: 'Enrichissements en cours',
  complete: 'Enrichissements terminés',
  failed: 'Enrichissements terminés avec échec',
  unknown: 'Suivi des enrichissements indisponible',
});

const autonomousMonitorLabels = Object.freeze({
  spiderfoot: 'SpiderFoot',
  autopivot: 'Recherches complémentaires',
});

function normalizedEnrichmentState(value) {
  const state = String(value || '').toLowerCase();
  const normalized = state === 'completed' ? 'complete' : state;
  return Object.prototype.hasOwnProperty.call(enrichmentStateLabels, normalized) ? normalized : 'unknown';
}

function renderInvestigationProgress(progress = {}) {
  const summary = document.getElementById('search-outcome-summary');
  if (!summary) return;

  const jobs = Array.isArray(progress.jobs) ? progress.jobs : null;
  const jobList = jobs || [progress];
  const rows = [];
  const jobStatuses = [];
  jobList.forEach((job, index) => {
    if (!job || typeof job !== 'object') return;
    const appTasks = Array.isArray(job.enrichment_tasks) ? job.enrichment_tasks : [];
    const legacyPending = Array.isArray(job.pending_enrichments) ? job.pending_enrichments : [];
    const taskMap = new Map();
    appTasks.forEach(task => {
      if (!task || typeof task !== 'object') return;
      const name = Object.prototype.hasOwnProperty.call(enrichmentTaskLabels, task.name) ? task.name : 'deep_sources';
      const status = normalizedEnrichmentState(task.status);
      const current = taskMap.get(name);
      if (!current || ['pending', 'running', 'unknown'].includes(status) || status === 'failed') taskMap.set(name, status);
    });
    if (!appTasks.length) {
      legacyPending.forEach(item => {
        const name = typeof item === 'string' ? item : (item && item.name);
        if (typeof name === 'string' && Object.prototype.hasOwnProperty.call(enrichmentTaskLabels, name)) {
          taskMap.set(name, normalizedEnrichmentState(item && item.status || 'pending'));
        }
      });
    }

    const autonomous = job.autonomous_monitors && typeof job.autonomous_monitors === 'object'
      ? job.autonomous_monitors : {};
    const monitorStates = job.monitor_statuses && typeof job.monitor_statuses === 'object'
      ? job.monitor_statuses : {};
    const jobPrefix = jobs ? `Recherche ${index + 1} · ` : '';
    const taskRows = Array.from(taskMap, ([name, status]) => ({label: `${jobPrefix}${enrichmentTaskLabels[name]}`, status, kind: 'task'}));
    Object.entries(autonomousMonitorLabels).forEach(([name, label]) => {
      if (autonomous[`${name}_requested`] !== true) return;
      taskRows.push({label: `${jobPrefix}${label}`, status: normalizedEnrichmentState(monitorStates[name] || 'unknown'), kind: 'task'});
    });

    const appStatus = normalizedEnrichmentState(
      job.tracked_enrichment_status || job.enrichment_status || (taskRows.length ? 'pending' : 'unknown'),
    );
    const allJobStates = [appStatus, ...taskRows.map(row => row.status)];
    const jobStatus = allJobStates.some(status => ['pending', 'running', 'unknown'].includes(status))
      ? (allJobStates.includes('unknown') ? 'unknown' : (allJobStates.includes('running') ? 'running' : 'pending'))
      : (allJobStates.includes('failed') ? 'failed' : 'complete');
    jobStatuses.push(jobStatus);
    rows.push({label: `${jobPrefix}Suivi des enrichissements`, status: jobStatus, kind: 'group'});
    rows.push(...taskRows);
  });

  if (progress.untracked_monitor_states && typeof progress.untracked_monitor_states === 'object') {
    Object.entries(autonomousMonitorLabels).forEach(([name, label]) => {
      const status = progress.untracked_monitor_states[name];
      if (status) rows.push({label, status: normalizedEnrichmentState(status), kind: 'task'});
    });
  }
  if (progress.untracked_enrichment_status) {
    rows.push({label: 'Autres enrichissements', status: normalizedEnrichmentState(progress.untracked_enrichment_status), kind: 'group'});
  }

  const allStates = rows.length ? rows.map(row => row.status) : jobStatuses;
  if (!allStates.length) allStates.push(normalizedEnrichmentState(progress.tracked_enrichment_status || progress.enrichment_status || 'unknown'));
  const isNonFinal = allStates.some(status => ['pending', 'running', 'unknown'].includes(status));
  const hasFailed = allStates.some(status => status === 'failed');
  const overallStatus = isNonFinal
    ? (allStates.includes('unknown') ? 'unknown' : (allStates.includes('running') ? 'running' : 'pending'))
    : (hasFailed ? 'failed' : 'complete');
  const staleNote = summary.querySelector('.outcome-note');
  if (staleNote) staleNote.remove();
  const signature = JSON.stringify({overallStatus, rows, jobStatuses});
  if (summary.dataset.enrichmentSignature === signature) return;

  summary.hidden = false;
  summary.dataset.enrichmentSignature = signature;
  summary.dataset.trackingStatus = overallStatus;
  let tracking = summary.querySelector('.outcome-tracking');
  if (!tracking) {
    tracking = document.createElement('div');
    tracking.className = 'outcome-tracking';
    summary.append(tracking);
  }
  let trackingHeading = tracking.querySelector('.outcome-tracking-heading');
  if (!trackingHeading) {
    trackingHeading = document.createElement('div');
    trackingHeading.className = 'outcome-heading outcome-tracking-heading';
    const title = document.createElement('strong');
    title.textContent = 'Suivi des tâches demandées';
    const badge = document.createElement('span');
    badge.className = 'badge b-info';
    trackingHeading.append(title, badge);
    tracking.append(trackingHeading);
  }
  const globalBadge = trackingHeading.querySelector('.badge');
  if (globalBadge) {
    globalBadge.textContent = enrichmentGroupStateLabels[overallStatus];
    globalBadge.className = `badge ${overallStatus === 'complete' ? 'b-ok' : (overallStatus === 'failed' ? 'b-err' : 'b-info')}`;
    globalBadge.setAttribute('aria-label', `État du suivi : ${enrichmentGroupStateLabels[overallStatus]}`);
  }
  let line = tracking.querySelector('.outcome-tracking-summary');
  if (!line) {
    line = document.createElement('p');
    line.className = 'outcome-tracking-summary';
    line.setAttribute('aria-label', 'Résumé du suivi des enrichissements asynchrones');
    tracking.append(line);
  }
  const untrackedEnrichmentStatus = typeof progress.untracked_enrichment_status === 'string'
    ? progress.untracked_enrichment_status.trim().toLowerCase() : '';
  const activeCount = jobStatuses.filter(status => ['pending', 'running', 'unknown'].includes(status)).length +
    Object.values(progress.untracked_monitor_states || {}).filter(status => ['pending', 'running', 'unknown'].includes(normalizedEnrichmentState(status))).length +
    (['pending', 'running', 'unknown'].includes(untrackedEnrichmentStatus) ? 1 : 0);
  line.textContent = 'Suivi des enrichissements demandés : ';
  const statusText = document.createElement('strong');
  statusText.textContent = enrichmentGroupStateLabels[overallStatus];
  line.append(statusText);
  if (activeCount) line.append(document.createTextNode(` · ${activeCount} suivi(s) actif(s) ou indisponible(s)`));

  let taskList = tracking.querySelector('.outcome-enrichment-tasks');
  if (!taskList) {
    taskList = document.createElement('ul');
    taskList.className = 'outcome-enrichment-tasks';
    taskList.setAttribute('aria-label', 'État des enrichissements');
    line.after(taskList);
  }
  taskList.innerHTML = rows.map(row =>
    `<li><span>${esc(row.label)}</span><strong>${esc((row.kind === 'group' ? enrichmentGroupStateLabels : enrichmentStateLabels)[row.status])}</strong></li>`
  ).join('');

  let refresh = tracking.querySelector('[data-action="refresh-enrichment-status"]');
  if (overallStatus === 'unknown') {
    if (!refresh) {
      refresh = document.createElement('button');
      refresh.type = 'button';
      refresh.className = 'sec sm';
      refresh.dataset.action = 'refresh-enrichment-status';
      refresh.textContent = 'Actualiser le suivi';
      refresh.addEventListener('click', () => {
        if (typeof refreshInvestigationEnrichmentStatuses === 'function') refreshInvestigationEnrichmentStatuses();
      });
      taskList.after(refresh);
    }
  } else if (refresh) {
    refresh.remove();
  }
}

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
    running: 'Recherche en cours', pending: 'Recherche en attente', complete: 'Recherche terminée', completed: 'Recherche terminée',
    results: 'Résultats reçus', no_results: 'Aucun résultat reçu', not_run: 'Recherche non lancée',
    degraded: 'Résultats partiels', failed: 'Recherche en échec', error: 'Recherche en échec', unavailable: 'Recherche indisponible',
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
  const enrichmentKey = String(enrichStatus).toLowerCase();
  const searchKey = String(rawSearchStatus).toLowerCase();
  const hasIncompleteEnrichments = incomplete.length > 0 || errors.length > 0;
  const hasPendingEnrichments = pending.length > 0 || ['pending', 'running'].includes(enrichmentKey);
  const searchStatusClass = ['failed', 'error'].includes(searchKey) ? 'b-err' :
    (['degraded', 'unavailable'].includes(searchKey) ? 'b-warn' :
      (['complete', 'completed', 'results', 'no_results'].includes(searchKey) ? 'b-ok' : 'b-info'));
  const enrichmentResultClass = hasIncompleteEnrichments || enrichmentKey === 'degraded' ? 'b-warn' :
    (hasPendingEnrichments ? 'b-info' : (['complete', 'completed'].includes(enrichmentKey) ? 'b-ok' : 'b-info'));
  const enrichmentLabels = {
    running: 'Enrichissements en cours', pending: 'Enrichissements en attente',
    complete: 'Enrichissements terminés', completed: 'Enrichissements terminés',
    results: 'Résultats d’enrichissement reçus', no_results: 'Aucun résultat d’enrichissement reçu',
    not_run: 'Enrichissements non lancés', degraded: 'Résultats d’enrichissement partiels',
    failed: 'Enrichissements en échec', error: 'Enrichissements en échec', unavailable: 'Enrichissements indisponibles',
  };
  const enrichmentLabel = pending.length
    ? 'La réponse signale des tâches à suivre'
    : (hasIncompleteEnrichments ? 'Résultats d’enrichissement partiels' : (enrichmentLabels[enrichmentKey] || 'État des enrichissements indisponible'));

  if (String(rawSearchStatus).toLowerCase() === 'not_run' && phase !== 'running') {
    summary.hidden = true;
    contactSection.hidden = true;
    summary.innerHTML = '';
    delete summary.dataset.enrichmentSignature;
    delete summary.dataset.trackingStatus;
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
  delete summary.dataset.enrichmentSignature;
  summary.innerHTML = `
    <div class="outcome-heading"><strong>Recherche principale</strong><span class="badge ${searchStatusClass}">${esc(statusLabel(rawSearchStatus))}</span></div>
    ${identityMessage ? `<p class="outcome-identity-status contact-match-note" data-identity-status="${esc(identityStatus)}"><strong>Rattachement :</strong> ${esc(identityMessage)}</p>` : ''}
    <p class="outcome-enrichment-results" aria-label="État des résultats d’enrichissement">Réponse d’enrichissement : <span class="badge ${enrichmentResultClass}">${esc(enrichmentLabel)}</span>${pending.length ? ` · ${pending.length} tâche(s) signalée(s)` : ''}</p>
    ${engines.length ? `<ul class="engine-status-list" aria-label="État des sources utilisées">${engines.map(([name, value]) => {
      const state = value && typeof value === 'object' ? (value.status || (value.ok === false ? 'degraded' : value.ok === true ? 'complete' : value.state)) : value;
      const detail = value && typeof value === 'object' ? (value.error || value.message || '') : '';
      const sourceStatusLabels = {complete: 'Réponse reçue', completed: 'Réponse reçue', results: 'Résultats reçus', no_results: 'Aucun résultat reçu', running: 'Source en cours', pending: 'Source en attente', degraded: 'Réponse partielle', failed: 'Source en échec', error: 'Source en échec', unavailable: 'Source indisponible', not_run: 'Source non lancée'};
      const sourceStatus = String(state || '').toLowerCase();
      return `<li><span>${esc(labelEngine(name))}</span><strong>${esc(sourceStatusLabels[sourceStatus] || statusLabel(state))}</strong>${detail ? `<span class="muted">${esc(detail)}</span>` : ''}</li>`;
    }).join('')}</ul>` : ''}
    ${pending.length ? `<p class="outcome-note">Tâches signalées dans la réponse : ${pending.map(item => esc(toText(item))).join(', ')}</p>` : ''}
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
