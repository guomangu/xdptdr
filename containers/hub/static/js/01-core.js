let currentHealth = null;
let currentLinkedSfId = null;

function toast(msg) {
  const el = document.getElementById('toast');
  el.textContent = msg;
  el.style.display = 'block';
  clearTimeout(window._toastTimer);
  window._toastTimer = setTimeout(() => { el.style.display = 'none'; }, 3600);
}

function esc(s) {
  return String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}

// Registre sûr d'arguments JS pour les boutons dynamiques (évite toute rupture sur guillemets/retours ligne)
const _actionStore = new Map();
let _actionSeq = 0;
function regData(obj) {
  const id = 'a' + (++_actionSeq);
  _actionStore.set(id, obj);
  if (_actionStore.size > 2000) {
    const firstKey = _actionStore.keys().next().value;
    _actionStore.delete(firstKey);
  }
  return id;
}

async function api(path, opts) {
  // Fiabilité : timeout 30 s pour ne jamais bloquer l'UI sur un appel pendu
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), 30000);
  try {
    const r = await fetch(path, Object.assign({}, opts || {}, {signal: ctrl.signal}));
    return await r.json();
  } finally {
    clearTimeout(timer);
  }
}

function syncTopbarHeight() {
  const tb = document.getElementById('topbar');
  if (tb) document.documentElement.style.setProperty('--topbar-h', tb.offsetHeight + 'px');
}
window.addEventListener('resize', syncTopbarHeight, {passive: true});

function switchTab(name, btn) {
  if (name === 'search') name = 'flux'; // page unique « Investigation » (ex-Recherche fusionnée dans Flux)
  document.querySelectorAll('.tab-panel').forEach(p => p.classList.remove('active'));
  document.querySelectorAll('.tab-btn, .rail-btn, .bottom-bar button').forEach(b => b.classList.remove('active'));
  const panel = document.getElementById('tab-' + name);
  if (panel) panel.classList.add('active');
  const targetBtn = btn || document.querySelector(`.tab-btn[data-tab="${name}"]`);
  if (targetBtn) targetBtn.classList.add('active');
  document.querySelectorAll(`.rail-btn[data-tab="${name}"]`).forEach(b => b.classList.add('active'));
  document.querySelectorAll(`.bottom-bar button[data-tab="${name}"]`).forEach(b => b.classList.add('active'));
  document.body.classList.toggle('view-flux', name === 'flux');
  window.scrollTo({top: 0, behavior: 'instant'});
  syncTopbarHeight();
  if (name === 'flux') fluxRefresh();
  if (name === 'vault') loadVault();
  if (name === 'graph') loadGraph();
  if (name === 'spiderfoot') loadSpiderfootScans();
  if (name === 'dossiers') loadDossiers();
  if (name === 'tools') { renderToolsCards(); loadActivityFeed(); }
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
  engines: {web: true, social: true, archives: true, deep: false, spiderfoot: false, darkweb: false},
  autopivotDepth: 2,
};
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
      `<button type="button" class="kind-menu-item ${cur === k ? 'active' : ''}" onclick="fluxSetKind('${k}')">${esc(l)}${cur === k ? ' ✓' : ''}</button>`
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
      fluxAddToken(p.token, p.tier || 'common', kind);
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
  return HubState.tokens.map(t => t.mode === 'exclude' ? '-' + t.token : t.token).join(' ').trim();
}

function fluxComposeTarget() {
  const raw = (document.getElementById('flux-input') ? document.getElementById('flux-input').value.trim() : '');
  const q = fluxTokensQuery();
  return [q, raw].filter(Boolean).join(' ').trim();
}

