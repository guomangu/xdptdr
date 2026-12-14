let currentHealth = null;
let currentLinkedSfId = null;
let _correlatedToast = null;

function toast(msg, durationMs = 3600) {
  const el = document.getElementById('toast');
  let text = String(msg ?? '');
  const activeCorrelation = _correlatedToast && Date.now() <= _correlatedToast.expiresAt;
  if (activeCorrelation && !text.includes(_correlatedToast.display) && text.includes(_correlatedToast.generic)) {
    text = text.replace(_correlatedToast.generic, _correlatedToast.display);
  } else if (_correlatedToast && (!activeCorrelation || !text.includes(_correlatedToast.display))) {
    _correlatedToast = null;
  }
  el.textContent = text;
  el.style.display = 'block';
  clearTimeout(window._toastTimer);
  const duration = Number.isFinite(durationMs) ? Math.min(12000, Math.max(3600, durationMs)) : 3600;
  window._toastTimer = setTimeout(() => { el.style.display = 'none'; }, duration);
}

const _GENERIC_SERVER_ERROR = 'Une erreur interne est survenue.';
const _CORRELATION_ID_RE = /^[0-9a-f]{16}$/;

function _presentHttpServerError(correlationId) {
  const display = correlationId
    ? `${_GENERIC_SERVER_ERROR} Référence : ${correlationId}`
    : _GENERIC_SERVER_ERROR;
  _correlatedToast = correlationId
    ? {generic: _GENERIC_SERVER_ERROR, display, expiresAt: Date.now() + 7000}
    : null;
  toast(display, 7000);
  return display;
}

function esc(s) {
  return String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}

// HTML escaping protects text/attribute boundaries, not URL schemes. Keep links
// limited to navigable web URLs, allowing same-origin relative app routes.
function safeHttpUrl(raw) {
  const value = String(raw ?? '').trim();
  if (!value) return '';
  try {
    const url = new URL(value, window.location.href);
    if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password) return '';
    return url.href;
  } catch (e) {
    return '';
  }
}

// Registre sûr d'arguments JS pour les boutons dynamiques (évite toute rupture sur guillemets/retours ligne)
const _actionStore = new Map();
let _actionSeq = 0;
function regData(obj) {
  let id;
  if (window.crypto && typeof window.crypto.randomUUID === 'function') {
    id = 'a' + window.crypto.randomUUID().replace(/-/g, '');
  } else if (window.crypto && typeof window.crypto.getRandomValues === 'function') {
    const bytes = new Uint32Array(4);
    window.crypto.getRandomValues(bytes);
    id = 'a' + Array.from(bytes, n => n.toString(16).padStart(8, '0')).join('');
  } else {
    id = 'a' + Date.now().toString(36) + (++_actionSeq).toString(36) + Math.random().toString(36).slice(2);
  }
  _actionStore.set(id, obj);
  if (_actionStore.size > 2000) {
    const firstKey = _actionStore.keys().next().value;
    _actionStore.delete(firstKey);
  }
  return id;
}

// Dynamic UI actions carry opaque IDs in markup. API data is held in closures,
// never interpolated into executable HTML/JavaScript.
function regAction(fn) {
  return regData({__uiAction: true, run: fn});
}

async function api(path, opts) {
  // Timeout adapté : 180 s pour /api/investigate, 60 s pour darkweb/deep/socmint, 30 s par défaut
  const defaultMs = String(path || '').startsWith('/api/investigate') ? 180000
    : (String(path || '').match(/^\/api\/(darkweb|deep|socmint|forensics)/) ? 60000 : 30000);
  const {requireHttpOk = false, timeoutMs: requestedTimeout, ...requestOpts} = opts || {};
  const timeoutMs = requestedTimeout || defaultMs;
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    const r = await fetch(path, Object.assign({}, requestOpts, {signal: ctrl.signal}));
    if (requireHttpOk && !r.ok && r.status < 500) {
      _correlatedToast = null;
      throw new Error('HTTP request failed');
    }
    let data;
    let serverErrorMessage = '';
    try {
      data = await r.json();
    } catch (error) {
      if (r.status < 500) throw error;
      data = {ok: false};
    }

    if (r.status >= 500) {
      // Never forward a server detail through UI callers; retain only the public code and safe correlation ID.
      const source = data && typeof data === 'object' && !Array.isArray(data) ? data : {};
      const correlationId = typeof source.correlation_id === 'string' && _CORRELATION_ID_RE.test(source.correlation_id)
        ? source.correlation_id
        : '';
      const safeError = {ok: false, error: _GENERIC_SERVER_ERROR};
      if (correlationId) safeError.correlation_id = correlationId;
      if (typeof source.error_kind === 'string') safeError.error_kind = source.error_kind;
      data = safeError;
      serverErrorMessage = correlationId ? _presentHttpServerError(correlationId) : _GENERIC_SERVER_ERROR;
    } else {
      _correlatedToast = null;
    }

    if (requireHttpOk && !r.ok) {
      if (r.status >= 500 && !data.correlation_id) _presentHttpServerError('');
      const error = new Error(r.status >= 500 ? serverErrorMessage : 'HTTP request failed');
      error.status = r.status;
      if (data && data.correlation_id) error.correlation_id = data.correlation_id;
      if (data && data.error_kind) error.error_kind = data.error_kind;
      throw error;
    }
    return data;
  } finally {
    clearTimeout(timer);
  }
}

function syncTopbarHeight() {
  const tb = document.getElementById('topbar');
  if (tb) document.documentElement.style.setProperty('--topbar-h', tb.offsetHeight + 'px');
}
window.addEventListener('resize', syncTopbarHeight, {passive: true});

// ---- Registre unique de timers (Lot 1 — évite tout empilement de setInterval) ----
window.__OSINT_TIMERS__ = window.__OSINT_TIMERS__ || {};
function registerTimer(key, fn, ms) {
  clearRegisteredTimer(key);
  window.__OSINT_TIMERS__[key] = setInterval(fn, ms);
  return window.__OSINT_TIMERS__[key];
}
function clearRegisteredTimer(key) {
  if (window.__OSINT_TIMERS__ && window.__OSINT_TIMERS__[key]) {
    clearInterval(window.__OSINT_TIMERS__[key]);
    delete window.__OSINT_TIMERS__[key];
  }
}

// ---- Store de navigation canonique (Lot 1 — anti-saut d'onglet) ----
const NAV_STORAGE_KEY = 'osint_hub_nav_v1';
const NAV_VALID_TABS = new Set(['flux', 'vault', 'graph', 'spiderfoot', 'sentinel', 'dossiers', 'tools']);
const NAV_STATE = {
  activeTab: 'flux',
  activeInvId: '',
  userLockedTab: false,
  scrollByTab: {},
  blockSeq: {},
  activityByTab: {},
};

function _normalizeTabId(name) {
  const n = String(name || '').trim().toLowerCase();
  if (n === 'search' || n === 'investigation') return 'flux';
  return NAV_VALID_TABS.has(n) ? n : 'flux';
}

function persistNavState() {
  const tab = _normalizeTabId(NAV_STATE.activeTab);
  const inv = String(NAV_STATE.activeInvId || HubState.invId || '');
  NAV_STATE.activeTab = tab;
  NAV_STATE.activeInvId = inv;
  try {
    sessionStorage.setItem(NAV_STORAGE_KEY, JSON.stringify({
      activeTab: tab,
      activeInvId: inv,
      scrollByTab: NAV_STATE.scrollByTab,
    }));
  } catch (e) {}
  try {
    const hash = '#tab=' + encodeURIComponent(tab) + '&inv=' + encodeURIComponent(inv);
    if (window.location.hash !== hash) {
      history.replaceState(null, '', hash);
    }
  } catch (e) {}
}

function _markTabActivity(tabId) {
  const tab = _normalizeTabId(tabId);
  NAV_STATE.activityByTab[tab] = (NAV_STATE.activityByTab[tab] || 0) + 1;
  const cnt = NAV_STATE.activityByTab[tab];
  document.querySelectorAll(`.rail-btn[data-tab="${tab}"], .tab-btn[data-tab="${tab}"], .bottom-bar button[data-tab="${tab}"]`).forEach(el => {
    el.classList.add('tab-has-activity');
    let dot = el.querySelector('.tab-activity-dot');
    if (!dot) {
      dot = document.createElement('span');
      dot.className = 'tab-activity-dot';
      el.appendChild(dot);
    }
    dot.textContent = cnt > 99 ? '99+' : String(cnt);
  });
}
function _clearTabActivity(tabId) {
  const tab = _normalizeTabId(tabId);
  NAV_STATE.activityByTab[tab] = 0;
  document.querySelectorAll(`.rail-btn[data-tab="${tab}"], .tab-btn[data-tab="${tab}"], .bottom-bar button[data-tab="${tab}"]`).forEach(el => {
    el.classList.remove('tab-has-activity');
    const dot = el.querySelector('.tab-activity-dot');
    if (dot) dot.remove();
  });
}

function renderTopbarRunningBanner() {
  const el = document.getElementById('topbar-running-banner');
  if (!el) return;
  if (HubState.searchRunning && NAV_STATE.activeTab !== 'flux') {
    const target = String(HubState.searchRunning.target || 'cible').slice(0, 40);
    el.style.display = 'inline-flex';
    el.innerHTML = `<span>🔄 Investigation en cours sur « ${esc(target)} »</span> <button type="button" class="sec sm" onclick="switchTab('flux', {explicit: true})">Afficher</button>`;
  } else {
    el.style.display = 'none';
    el.innerHTML = '';
  }
}

function captureDomState(rootEl) {
  if (!rootEl) return null;
  const active = document.activeElement;
  const focusId = active && rootEl.contains(active) ? (active.id || '') : '';
  const focusKey = active && rootEl.contains(active) ? (active.getAttribute('data-focus-key') || '') : '';
  const openPaths = [];
  rootEl.querySelectorAll('details[open][data-tree-path]').forEach(d => {
    openPaths.push(d.getAttribute('data-tree-path'));
  });
  return {focusId, focusKey, openPaths, scrollTop: rootEl.scrollTop || 0};
}

function restoreDomState(rootEl, snap) {
  if (!rootEl || !snap) return;
  (snap.openPaths || []).forEach(path => {
    try {
      const d = rootEl.querySelector(`details[data-tree-path="${CSS.escape(path)}"]`);
      if (d) d.open = true;
    } catch (e) {}
  });
  if (typeof snap.scrollTop === 'number') rootEl.scrollTop = snap.scrollTop;
  try {
    let target = snap.focusId ? document.getElementById(snap.focusId) : null;
    if (!target && snap.focusKey) target = rootEl.querySelector(`[data-focus-key="${CSS.escape(snap.focusKey)}"]`);
    if (target && typeof target.focus === 'function') target.focus({preventScroll: true});
  } catch (e) {}
}

function restoreNavStateSync() {
  let tab = 'flux';
  let inv = '';
  const rawHash = String(window.location.hash || '').replace(/^#/, '');
  if (rawHash) {
    const params = new URLSearchParams(rawHash);
    if (params.get('tab')) tab = _normalizeTabId(params.get('tab'));
    if (params.get('inv')) inv = String(params.get('inv') || '');
  }
  if (!rawHash || (!rawHash.includes('tab=') && !rawHash.includes('inv='))) {
    try {
      const saved = JSON.parse(sessionStorage.getItem(NAV_STORAGE_KEY) || 'null');
      if (saved && typeof saved === 'object') {
        if (saved.activeTab) tab = _normalizeTabId(saved.activeTab);
        if (saved.activeInvId) inv = String(saved.activeInvId || '');
        if (saved.scrollByTab && typeof saved.scrollByTab === 'object') {
          NAV_STATE.scrollByTab = saved.scrollByTab;
        }
      }
    } catch (e) {}
  }
  NAV_STATE.activeTab = tab;
  NAV_STATE.activeInvId = inv;
  NAV_STATE.userLockedTab = true;
  if (inv) HubState.invId = inv;
  switchTab(tab, {explicit: true, skipPersist: false, isInitialRestore: true});
}

function switchTab(name, btnOrOpts) {
  const targetTab = _normalizeTabId(name);
  let explicit = true;
  let btn = null;
  let isInitialRestore = false;
  if (btnOrOpts && typeof btnOrOpts === 'object' && !(btnOrOpts instanceof Element)) {
    explicit = btnOrOpts.explicit !== false;
    btn = btnOrOpts.btn || null;
    isInitialRestore = !!btnOrOpts.isInitialRestore;
  } else if (btnOrOpts instanceof Element) {
    btn = btnOrOpts;
    explicit = true;
  }

  // Garde-fou anti-détournement : un appel non explicite ne quitte jamais l'onglet choisi par l'utilisateur
  if (!explicit && NAV_STATE.activeTab !== targetTab) {
    _markTabActivity(targetTab);
    renderTopbarRunningBanner();
    return false;
  }

  const prevTab = NAV_STATE.activeTab;
  if (prevTab && !isInitialRestore) {
    NAV_STATE.scrollByTab[prevTab] = window.scrollY || document.documentElement.scrollTop || 0;
  }

  NAV_STATE.activeTab = targetTab;
  if (explicit) NAV_STATE.userLockedTab = true;
  _clearTabActivity(targetTab);

  document.querySelectorAll('.tab-panel').forEach(p => p.classList.remove('active'));
  document.querySelectorAll('.tab-btn, .rail-btn, .bottom-bar button, .mobile-more-panel button').forEach(b => b.classList.remove('active'));
  const panel = document.getElementById('tab-' + targetTab);
  if (panel) panel.classList.add('active');
  document.querySelectorAll('.rail-btn[data-tab], .bottom-bar button[data-tab], .mobile-more-panel button[data-tab]').forEach(navButton => {
    if (navButton.getAttribute('data-tab') === targetTab) navButton.setAttribute('aria-current', 'page');
    else navButton.removeAttribute('aria-current');
  });
  const isMobileMenuView = !document.querySelector(`.bottom-bar button[data-tab="${CSS.escape(targetTab)}"]`);
  const mobileMoreButton = document.getElementById('btn-mobile-more');
  if (mobileMoreButton) {
    if (isMobileMenuView) mobileMoreButton.setAttribute('aria-current', 'page');
    else mobileMoreButton.removeAttribute('aria-current');
  }
  if (typeof closeMobileMore === 'function') closeMobileMore(!!(btn && btn.closest && btn.closest('.mobile-more-panel')), true);
  const targetBtn = btn || document.querySelector(`.tab-btn[data-tab="${targetTab}"]`);
  if (targetBtn) targetBtn.classList.add('active');
  document.querySelectorAll(`.rail-btn[data-tab="${targetTab}"]`).forEach(b => b.classList.add('active'));
  document.querySelectorAll(`.bottom-bar button[data-tab="${targetTab}"]`).forEach(b => b.classList.add('active'));
  document.body.classList.toggle('view-flux', targetTab === 'flux');
  const savedY = Number(NAV_STATE.scrollByTab[targetTab] || 0);
  window.scrollTo({top: savedY, behavior: 'instant'});
  syncTopbarHeight();
  persistNavState();
  renderTopbarRunningBanner();

  if (targetTab === 'flux' && typeof fluxRefresh === 'function') fluxRefresh();
  if (targetTab === 'vault' && typeof loadVault === 'function') loadVault();
  if (targetTab === 'graph' && typeof loadGraph === 'function') loadGraph();
  if (targetTab === 'spiderfoot' && typeof loadSpiderfootScans === 'function') loadSpiderfootScans();
  if (targetTab === 'dossiers' && typeof loadDossiers === 'function') loadDossiers();
  if (targetTab === 'tools') {
    if (typeof renderToolsCards === 'function') renderToolsCards();
    if (typeof loadActivityFeed === 'function') loadActivityFeed();
  }
  return true;
}

function pivotTarget(val, preset = 'general') {
  // Pivot sur UNE seule information : elle est ajoutée aux informations recherchées, puis recherchée
  switchTab('flux');
  fluxPivotInfo(String(val || ''), fluxInferKind(String(val || '')));
}

const _QUAL_ICONS = {
  email: '✉', domain: '◎', ip: '⌘', username: '@',
  location: '⌖', role: '◈', year: '◷', postal_code: '#', keyword: '•',
};

const HubState = {
  invId: null,
  invTarget: '',
  tokens: [],            // [{id, label, token, tier, mode: 'required'|'context'|'exclude'}]
  appliedTokens: [],     // tokens déjà envoyés au backend pour le dossier courant
  rejectedDomains: new Set(),  // domaines racines (eTLD+1) refusés
  executedQueries: new Set(),  // requêtes déjà émises pour le dossier courant
  localFilterTags: [],   // filtrage instantané en mémoire (< 5 ms)
  autoCompleteOnTagClick: false,
  pendingNewCount: 0,
  lastTotalFindings: 0,
  selectedCardId: null,
  feed: [],
  treeData: null,
  termGroups: {},
  searchRunning: null,   // {target, startedAt, invId} — UNE recherche max à la fois, toujours affichée
  confBefore: {},
  theme: 'dim',
  engines: {web: true, social: true, archives: true, deep: true, spiderfoot: true, darkweb: true},
  autopivotDepth: 2,
};

// Normalisation canonique anti-retour des refus (sans accents, minuscules, sans -/+/@ ni ponctuation)
function cleanTokenStr(val) {
  return String(val || '').trim().replace(/^[-+~]+/, '').trim();
}
function normMatchKey(val) {
  return String(val || '')
    .normalize('NFKD')
    .replace(/[\u0300-\u036f]/g, '')
    .toLowerCase()
    .trim()
    .replace(/^[-+~@\s]+/, '')
    .replace(/[\s_\-]+/g, ' ')
    .replace(/^[,.;:"'()\[\]{}]+|[,.;:"'()\[\]{}]+$/g, '');
}

// Extraction du domaine racine (eTLD+1) sans sous-domaines ni sous-sous-domaines
const _MULTI_TLDS = new Set([
  'co.uk','org.uk','ac.uk','gov.uk','me.uk','net.uk',
  'gouv.fr','asso.fr','com.fr','nom.fr','tm.fr',
  'com.au','net.au','org.au','edu.au','gov.au',
  'co.jp','ne.jp','or.jp','ac.jp','go.jp',
  'com.br','org.br','net.br','gov.br',
  'co.nz','org.nz','net.nz','govt.nz',
  'co.in','org.in','net.in','gov.in',
  'com.mx','org.mx','gob.mx',
  'com.cn','org.cn','net.cn','gov.cn',
  'co.za','org.za','gov.za',
  'com.es','org.es','gob.es',
]);
function extractRootDomain(urlOrHost) {
  let raw = String(urlOrHost || '').trim().toLowerCase();
  if (!raw) return '';
  let host = raw;
  if (raw.includes('://')) {
    try { host = new URL(raw).hostname.toLowerCase(); } catch (e) { host = raw; }
  } else {
    host = raw.split(/[\/?#]/)[0];
    if (host.includes('@')) host = host.split('@').pop();
    if (host.includes(':') && !host.startsWith('[')) host = host.split(':')[0];
  }
  host = host.replace(/^\.+|\.+$/g, '');
  if (!host) return '';
  if (/^(?:\d{1,3}\.){3}\d{1,3}$/.test(host) || host.includes(':')) return host;
  const parts = host.split('.').filter(Boolean);
  if (parts.length <= 2) return parts.join('.');
  const last2 = parts.slice(-2).join('.');
  if (_MULTI_TLDS.has(last2) && parts.length >= 3) return parts.slice(-3).join('.');
  return last2;
}
let _fluxTokenSeq = 0;
let _fluxParseTimer = null;
let _lastScrollY = 0;
let _lastFluxPlan = null;
const _TOKEN_MODE_CYCLE = ['required', 'context', 'exclude'];
const _TOKEN_MODE_UI = {
  required: {ic: '🔒', tip: 'Noyau (+) — obligatoire dans les requêtes ciblées'},
  context:  {ic: '~',  tip: 'Contexte (OR) — augmente le score s\'il est présent'},
  exclude:  {ic: '−',  tip: 'Exclu (−) — filtre négatif immédiat'},
};
// Type d'information affiché sur chaque tag (zones de termes ET cartes de résultats)
const _TIER_RANK = {common: 0, characteristic: 1, era: 1, rare: 2, unique: 3};
const _CHIP_KIND_LABEL = {
  uid: 'UID', email: 'E-mail', phone: 'Tél.', handle: '@Pseudo', domain: 'Domaine',
  ip: 'IP', date: 'Date', era: 'Époque', vitality: 'Vitalité', postal: 'CP',
  location: 'Lieu', role: 'Métier', art: 'Art', type: 'Type', archive: 'Scellé',
  keyword: 'Terme', person: 'Nom', name: 'Nom',
  siren: 'SIREN', siret: 'SIRET',
};
function fluxKindLabel(kind) {
  return _CHIP_KIND_LABEL[kind] || _CHIP_KIND_LABEL.keyword;
}
function fluxInferKind(token) {
  const t = String(token || '').trim().toLowerCase();
  if (!t) return 'keyword';
  if (/^[^\s@]+@[^\s@]+\.[a-z]{2,}$/i.test(t)) return 'email';
  if (t.startsWith('@')) return 'handle';
  if (/^\d{5}$/.test(t)) return 'postal';
  if (/^(19|20)\d{2}$/.test(t)) return 'date';
  // date tapée en plusieurs groupes : « 01 02 1990 », « 01/02/90 » -> UN seul type date (jamais 3 mots)
  if (/^\d{1,2}[\s\/.-]\d{1,2}[\s\/.-]\d{2,4}$/.test(t)) return 'date';
  if (/^\d{14}$/.test(t)) return 'siret';
  if (/^\d{9}$/.test(t)) return 'siren';
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(t)) return 'ip';
  if (/^[a-z0-9-]+(\.[a-z0-9-]+)+$/i.test(t) && !t.includes(' ')) return 'domain';
  return 'keyword';
}
const _QUAL_KIND = {email: 'email', phone: 'phone', username: 'handle', handle: 'handle', domain: 'domain', ip: 'ip', location: 'location', role: 'role', year: 'date', postal_code: 'postal', keyword: 'keyword'};
function fluxQualKind(t) { return _QUAL_KIND[t] || 'keyword'; }

// Changement du type d'une information à la volée : clic sur le type du tag -> menu (date, lieu, métier…)
const _EDITABLE_KINDS = [
  ['person', '👤 Nom'], ['email', '✉️ E-mail'], ['phone', '📞 Tél.'], ['handle', '@ Pseudo'],
  ['domain', '🌐 Domaine'], ['ip', '🖥️ IP'], ['date', '📅 Date'], ['postal', '🏷️ CP'],
  ['location', '📍 Lieu'], ['role', '💼 Métier'], ['art', '🎨 Art'], ['keyword', '🔎 Terme'],
  ['siren', '🏢 SIRENE'], ['siret', '🏢 SIRET'],
];
let _kindMenuFor = null;
function fluxOpenKindMenu(anchorEl, payload) {
  _kindMenuFor = payload || null;
  const m = document.getElementById('kind-menu');
  if (!m || !_kindMenuFor) return;
  const r = anchorEl.getBoundingClientRect();
  m.style.display = 'block';
  m.style.left = Math.max(8, Math.min(window.innerWidth - 230, r.left + window.scrollX)) + 'px';
  m.style.top = (r.bottom + window.scrollY + 4) + 'px';
  const cur = _kindMenuFor.kind || '';
  m.innerHTML = `<div class="kind-menu-title">Type de l'information « ${esc(_kindMenuFor.token || _kindMenuFor.label || '')} »</div>` +
    _EDITABLE_KINDS.map(([k, l]) =>
      `<button type="button" class="kind-menu-item ${cur === k ? 'active' : ''}" data-action="run-registered" data-reg="${regAction(() => fluxSetKind(k))}">${esc(l)}${cur === k ? ' ✓' : ''}</button>`
    ).join('');
}
function fluxSetKind(kind) {
  const p = _kindMenuFor;
  closeKindMenu();
  if (!p || !kind) return;
  if (p.id) {
    const t = HubState.tokens.find(x => x.id === p.id);
    if (t) {
      t.kind = kind;
      renderTokenChips();
      scheduleFluxParse();
      fluxConfirmTerm(t.token, '', kind, t.label);
      toast(`Type de « ${t.label} » → ${fluxKindLabel(kind)}`);
    }
  } else if (p.token) {
    const existing = HubState.tokens.find(t => t.token.toLowerCase() === String(p.token).toLowerCase());
    if (existing) {
      existing.kind = kind;
      renderTokenChips();
      fluxConfirmTerm(existing.token, '', kind, existing.label);
    } else {
      fluxAddToken(p.token, p.tier || 'common', kind, null, true);
    }
    toast(`Information « ${p.token} » typée ${fluxKindLabel(kind)}`);
  }
}
function closeKindMenu() {
  const m = document.getElementById('kind-menu');
  if (m) m.style.display = 'none';
  _kindMenuFor = null;
}
const _SRC_AVATAR = {
  searxng: '🔍', spiderfoot: '🕷️', socmint: '🧑‍💻', webcheck: '🌐', forensics: '🧬',
  gravatar: '🖼️', github: '💻', opendata: '🏛️', ahmia: '🕶️', tor: '🧅', autopivot: '🔀',
};

function setTheme(name) {
  if (['lights-out', 'dim', 'light'].indexOf(name) < 0) name = 'dim';
  HubState.theme = name;
  document.documentElement.dataset.theme = name;
  try { localStorage.setItem('hub-theme', name); } catch (e) {}
  document.querySelectorAll('[data-theme-btn]').forEach(b => b.classList.toggle('active', b.getAttribute('data-theme-btn') === name));
}

function fluxTokensQuery() {
  const seen = new Set();
  const out = [];
  (HubState.tokens || []).forEach(t => {
    const clean = cleanTokenStr(t.token);
    const nk = normMatchKey(clean);
    if (!clean || !nk || (clean.length > 180 && clean.split(/\s+/).length > 12) || seen.has(nk)) return;
    seen.add(nk);
    out.push(t.mode === 'exclude' ? '-' + clean : clean);
  });
  return out.join(' ').trim();
}
function fluxComposeTarget() {
  const raw = (document.getElementById('flux-input') ? document.getElementById('flux-input').value.trim() : '');
  const q = fluxTokensQuery();
  return [q, raw].filter(Boolean).join(' ').trim();
}

