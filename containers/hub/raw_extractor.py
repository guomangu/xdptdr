#!/usr/bin/env python3
"""
Extraction profonde sur textes bruts (HTML, OCR, sorties deep_sources) — 100 % stdlib Python 3.11.
Spécification Lot 2 :
  - Nettoyage HTML structurel (sans script/style/nav/footer/header/aside/form)
  - Entités structurées avec validation algorithmique (Luhn SIREN/SIRET, mod97 IBAN, RNA, PGP, SSH, GPS, adresses FR, Analytics, UID)
  - Entités nommées composées, organisations & mots-clés discriminants (RAKE)
  - Score d'ancrage contextuel S_ctx vis-à-vis de core_entity pour contrôler l'explosion des pivots
"""

import html
import re
import unicodedata
from collections import defaultdict
from html.parser import HTMLParser


# Balises bruitées ignorées lors de l'extraction de texte propre
_IGNORED_TAGS = frozenset({
    "script", "style", "noscript", "svg", "nav", "footer", "header", "aside", "form",
})

_BLOCK_TAGS = frozenset({
    "p", "div", "li", "tr", "br", "h1", "h2", "h3", "h4", "h5", "h6",
    "article", "section", "blockquote", "dt", "dd", "td", "th", "hr",
})

# Types appartenant à la strate tier:unique (promus automatiquement en pivot)
UNIQUE_ENTITY_TYPES = frozenset({
    "type:email", "type:phone", "type:siren", "type:siret", "type:iban",
    "type:pgp_key", "type:ssh_key", "type:analytics_id", "type:external_uid",
    "type:username",
})

# Plateformes génériques exclues de la promotion automatique en pivot seul
GENERIC_EXCLUDED_PLATFORMS = frozenset({
    "facebook", "facebook.com", "twitter", "twitter.com", "x.com", "instagram",
    "instagram.com", "linkedin", "linkedin.com", "youtube", "youtube.com",
    "wikipedia", "wikipedia.org", "google", "google.com", "google.fr",
    "amazon", "amazon.fr", "amazon.com", "tiktok", "tiktok.com", "reddit",
    "reddit.com", "pinterest", "pinterest.com", "github", "github.com",
    "medium", "medium.com", "pagesjaunes", "pagesjaunes.fr", "societe.com",
    "pappers.fr", "infogreffe.fr", "verif.com", "linkedin.fr",
})

# Mots-outils FR/EN pour filtrer les entités nommées & RAKE
_STOPWORDS = frozenset({
    # Français
    "le", "la", "les", "un", "une", "des", "du", "de", "d", "l", "au", "aux",
    "ce", "cet", "cette", "ces", "mon", "ton", "son", "ma", "ta", "sa", "mes",
    "tes", "ses", "notre", "votre", "leur", "leurs", "nos", "vos", "je", "tu",
    "il", "elle", "on", "nous", "vous", "ils", "elles", "se", "me", "te", "lui",
    "en", "y", "qui", "que", "quoi", "dont", "ou", "où", "et", "mais", "donc",
    "or", "ni", "car", "pour", "dans", "avec", "sans", "sous", "sur", "par",
    "vers", "chez", "entre", "contre", "depuis", "pendant", "avant", "apres",
    "après", "selon", "comme", "plus", "moins", "tres", "très", "bien", "aussi",
    "tout", "tous", "toute", "toutes", "autre", "autres", "meme", "même",
    "etre", "être", "avoir", "faire", "est", "sont", "etait", "était", "ete",
    "été", "sera", "seront", "ont", "avait", "fait", "peut", "peuvent", "pas",
    "ne", "non", "oui", "si", "qu", "auquel", "duquel", "ainsi", "alors",
    "afin", "cependant", "toutefois", "lors", "lorsque", "tandis", "chaque",
    "quelque", "quelques", "plusieurs", "aucun", "aucune", "ici", "la", "là",
    # Anglais
    "the", "this", "that", "these", "those", "a", "an", "and", "or", "but",
    "for", "nor", "on", "at", "to", "from", "by", "of", "in", "out", "with",
    "without", "about", "into", "over", "after", "before", "under", "between",
    "through", "during", "is", "are", "was", "were", "be", "been", "being",
    "have", "has", "had", "do", "does", "did", "will", "would", "shall",
    "should", "can", "could", "may", "might", "must", "not", "no", "yes",
    "it", "its", "he", "she", "they", "them", "their", "we", "our", "you",
    "your", "his", "her", "my", "me", "him", "who", "whom", "whose", "which",
    "what", "when", "where", "why", "how", "all", "any", "both", "each",
    "few", "more", "most", "other", "some", "such", "than", "too", "very",
    "just", "also", "as", "if", "so", "up", "down", "here", "there", "new",
    "cookie", "cookies", "privacy", "policy", "terms", "login", "sign", "menu",
})

_SENTENCE_START_SKIP = frozenset({
    "Le", "La", "Les", "Un", "Une", "Des", "Du", "De", "Au", "Aux", "Ce", "Cet",
    "Cette", "Ces", "Pour", "Dans", "Avec", "Sans", "Sous", "Sur", "Par", "Mais",
    "Donc", "Or", "Ni", "Car", "Depuis", "Pendant", "Avant", "Après", "Selon",
    "Comme", "Plus", "Moins", "Très", "Bien", "Aussi", "Tout", "Tous", "Toute",
    "Toutes", "Autre", "Autres", "The", "This", "That", "These", "Those", "For",
    "With", "Without", "From", "Into", "Over", "After", "Before", "Under",
    "When", "Where", "While", "Here", "There", "However", "Although", "Because",
})

# Marqueurs contextuels pour SIREN
_SIREN_MARKERS_RE = re.compile(
    r"\b(?:siren|rcs|immatricul\w*|soci[eé]t[eé]|entreprise|sas|sarl|sa|eurl|snc|sci)\b",
    re.IGNORECASE,
)

# Marqueurs d'organisations
_ORG_SUFFIX_RE = re.compile(
    r"\b([A-ZÀ-Ÿ][A-Za-zÀ-ÿ0-9&'\-]{1,30}(?:\s+[A-ZÀ-Ÿa-zà-ÿ0-9&'\-]{1,30}){0,4})\s+"
    r"(SASU|SAS|SARL|EURL|SA|SNC|SCI)\b"
)
_ORG_PREFIX_RE = re.compile(
    r"\b(Association|Fondation|Mairie\s+de|Ville\s+de|Universit[eé](?:\s+de)?|"
    r"[EÉ]cole(?:\s+de)?|Institut(?:\s+de)?|Groupe|Cabinet|Studio|Agence)\s+"
    r"([A-ZÀ-Ÿ][A-Za-zÀ-ÿ0-9&'\-]{1,30}(?:\s+[A-ZÀ-Ÿa-zà-ÿ0-9&'\-]{1,30}){0,3})\b"
)


class _CleanHTMLParser(HTMLParser):
    """Extracteur HTML -> texte propre en stdlib pure, ignorant les balises bruitées."""

    def __init__(self):
        super().__init__(convert_charrefs=False)
        self._skip_depth = 0
        self._chunks = []

    def handle_starttag(self, tag, attrs):
        t = tag.lower()
        if t in _IGNORED_TAGS:
            self._skip_depth += 1
        elif self._skip_depth == 0 and t in _BLOCK_TAGS:
            self._chunks.append("\n")

    def handle_endtag(self, tag):
        t = tag.lower()
        if t in _IGNORED_TAGS:
            if self._skip_depth > 0:
                self._skip_depth -= 1
        elif self._skip_depth == 0 and t in _BLOCK_TAGS:
            self._chunks.append("\n")

    def handle_data(self, data):
        if self._skip_depth > 0:
            return
        if data:
            self._chunks.append(data)

    def handle_entityref(self, name):
        if self._skip_depth == 0:
            self._chunks.append(html.unescape(f"&{name};"))

    def handle_charref(self, name):
        if self._skip_depth == 0:
            self._chunks.append(html.unescape(f"&#{name};"))

    def get_text(self) -> str:
        raw = html.unescape("".join(self._chunks))
        raw = raw.replace("\r\n", "\n").replace("\r", "\n")
        lines = []
        for line in raw.split("\n"):
            cleaned = re.sub(r"[ \t\u00a0]+", " ", line).strip()
            if cleaned:
                lines.append(cleaned)
        return "\n".join(lines)


def extract_clean_text(raw_html: str) -> str:
    """Nettoie un HTML brut en supprimant scripts/styles/nav/footer/header/aside/form."""
    if not raw_html:
        return ""
    parser = _CleanHTMLParser()
    try:
        parser.feed(str(raw_html))
        parser.close()
    except Exception:
        # Repli regex minimal si HTML très malformé
        stripped = re.sub(
            r"<(script|style|noscript|svg|nav|footer|header|aside|form)\b[^>]*>[\s\S]*?</\1>",
            "\n",
            str(raw_html),
            flags=re.IGNORECASE,
        )
        stripped = re.sub(r"<[^>]+>", " ", stripped)
        return re.sub(r"[ \t]+", " ", html.unescape(stripped)).strip()
    return parser.get_text()


# ==============================================================================
# Validateurs algorithmiques (Luhn, IBAN mod 97)
# ==============================================================================
def luhn_is_valid(digits: str) -> bool:
    """Vérifie la clé de Luhn sur une chaîne de chiffres (SIREN 9 chiffres, SIRET 14 chiffres)."""
    d = re.sub(r"\s+", "", str(digits or ""))
    if not d.isdigit() or len(d) < 2:
        return False
    # Cas spécial historique La Poste pour SIRET (commençant par 356000000) : somme des chiffres % 5 == 0
    if len(d) == 14 and d.startswith("356000000"):
        return sum(int(ch) for ch in d) % 5 == 0
    total = 0
    for idx, ch in enumerate(reversed(d)):
        n = int(ch)
        if idx % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return (total % 10) == 0


def iban_is_valid(raw_iban: str) -> bool:
    """Valide un IBAN selon la norme ISO 13616 (déplacement des 4 premiers chars + modulo 97 == 1)."""
    iban = re.sub(r"\s+", "", str(raw_iban or "")).upper()
    if not re.match(r"^[A-Z]{2}\d{2}[A-Z0-9]{11,30}$", iban):
        return False
    rearranged = iban[4:] + iban[:4]
    numeric = []
    for ch in rearranged:
        if ch.isdigit():
            numeric.append(ch)
        elif "A" <= ch <= "Z":
            numeric.append(str(ord(ch) - 55))
        else:
            return False
    try:
        return int("".join(numeric)) % 97 == 1
    except ValueError:
        return False


def _norm_key(val: str) -> str:
    s = unicodedata.normalize("NFKC", str(val or "")).strip().lower()
    return re.sub(r"\s+", " ", s)


def _strip_accents(s: str) -> str:
    return "".join(
        ch for ch in unicodedata.normalize("NFD", str(s or ""))
        if unicodedata.category(ch) != "Mn"
    )


# ==============================================================================
# Extracteurs d'entités structurées (Lot 2 §2.2.B)
# ==============================================================================
_SIRET_RE = re.compile(r"\b(\d{3}\s?\d{3}\s?\d{3}\s?\d{5})\b")
_SIREN_RE = re.compile(r"\b(\d{9})\b")
_RNA_RE = re.compile(r"\b(W\d{9})\b")
_IBAN_RE = re.compile(r"\b([A-Z]{2}\d{2}(?:[ \t]?[A-Z0-9]){11,30})\b")
_PGP_FP_RE = re.compile(
    r"(?:pgp|gpg|fingerprint|key\s*id)\s*[:=#]?\s*(?:0x)?([0-9A-Fa-f]{16}|[0-9A-Fa-f]{40})\b",
    re.IGNORECASE,
)
_PGP_BLOCK_RE = re.compile(r"-----BEGIN PGP [A-Z ]+-----")
_SSH_KEY_RE = re.compile(r"\b(ssh-(?:ed25519|rsa|ecdsa)\s+[A-Za-z0-9+/=]{20,})\b")
_GPS_DEC_RE = re.compile(r"(?<![0-9.])([-+]?\d{1,2}\.\d{4,7})\s*,\s*([-+]?\d{1,3}\.\d{4,7})(?![0-9.])")
_GPS_DMS_RE = re.compile(
    r"\b(\d{1,2}°\s*\d{1,2}['′]\s*\d{1,2}(?:\.\d+)?[\"″]?\s*[NS]\s*,?\s*"
    r"\d{1,3}°\s*\d{1,2}['′]\s*\d{1,2}(?:\.\d+)?[\"″]?\s*[EW])\b"
)
_POSTAL_ADDR_RE = re.compile(
    r"\b(\d{1,4}(?:\s*(?:bis|ter))?\s+"
    r"(?:rue|avenue|av\.|boulevard|bd|place|chemin|all[eé]e|impasse|route)\s+"
    r"[^,\n]{3,60}?\s+\d{5}\s+[A-ZÀ-Ÿa-zà-ÿ\-']{2,35}(?:\s+[A-ZÀ-Ÿa-zà-ÿ\-']{2,20})?)\b",
    re.IGNORECASE,
)
_ANALYTICS_RE = re.compile(
    r"\b(UA-\d{4,10}-\d{1,4}|G-[A-Z0-9]{8,12}|GTM-[A-Z0-9]{6,10}|pub-\d{10,16})\b"
)
_EXT_UID_PATTERNS = (
    re.compile(r"(?:user_id=|profile\.php\?id=)(\d{3,20})\b", re.IGNORECASE),
    re.compile(r"/(?:users|u)/([A-Za-z0-9._-]{3,40})(?:/|\b)", re.IGNORECASE),
    re.compile(r"(orcid\.org/\d{4}-\d{4}-\d{4}-\d{3}[\dX])\b", re.IGNORECASE),
)
_EMAIL_RE = re.compile(r"\b([A-Za-z0-9._%+\-]{1,64}@[A-Za-z0-9.\-]+\.[A-Za-z]{2,12})\b")
_PHONE_FR_RE = re.compile(
    r"(?<!\d)((?:\+33|0033|0)[ \t.\-]?[1-9](?:[ \t.\-]?\d{2}){4})(?!\d)"
)
_USERNAME_RE = re.compile(r"(?<![A-Za-z0-9._%+\-])@([A-Za-z0-9_][A-Za-z0-9_.\-]{2,29})\b")


def extract_structured_entities(text: str) -> list:
    """Extrait toutes les entités structurées avec validation algorithmique."""
    if not text:
        return []
    txt = str(text)
    found = []
    seen = set()

    def _add(etype: str, raw: str, norm: str = "", tier: str = ""):
        raw_clean = re.sub(r"\s+", " ", str(raw or "")).strip()
        if not raw_clean:
            return
        n = norm or _norm_key(raw_clean)
        key = (etype, n)
        if key in seen:
            return
        seen.add(key)
        t = tier or ("tier:unique" if etype in UNIQUE_ENTITY_TYPES else "tier:rare")
        found.append({
            "entity_type": etype,
            "value_raw": raw_clean,
            "value_norm": n,
            "tier": t,
        })

    # 1. SIRET (14 chiffres + Luhn) -> génère aussi le SIREN parent (9 premiers chiffres)
    siret_spans = []
    for m in _SIRET_RE.finditer(txt):
        digits = re.sub(r"\s+", "", m.group(1))
        if len(digits) == 14 and luhn_is_valid(digits):
            siret_spans.append(m.span())
            _add("type:siret", digits, digits, "tier:unique")
            parent_siren = digits[:9]
            if luhn_is_valid(parent_siren):
                _add("type:siren", parent_siren, parent_siren, "tier:unique")

    # 2. SIREN (9 chiffres + marqueur dans un rayon de 40 chars + Luhn)
    for m in _SIREN_RE.finditer(txt):
        start, end = m.span()
        if any(s <= start and end <= e for s, e in siret_spans):
            continue
        digits = m.group(1)
        window = txt[max(0, start - 40):min(len(txt), end + 40)]
        if _SIREN_MARKERS_RE.search(window) and luhn_is_valid(digits):
            _add("type:siren", digits, digits, "tier:unique")

    # 3. RNA (W + 9 chiffres)
    for m in _RNA_RE.finditer(txt):
        _add("type:rna", m.group(1), m.group(1).upper(), "tier:rare")

    # 4. IBAN (modulo 97 == 1)
    for m in _IBAN_RE.finditer(txt):
        compact = re.sub(r"\s+", "", m.group(1)).upper()
        if iban_is_valid(compact):
            _add("type:iban", compact, compact, "tier:unique")

    # 5. Clés PGP & SSH
    for m in _PGP_FP_RE.finditer(txt):
        fp = m.group(1).upper()
        _add("type:pgp_key", fp, fp.lower(), "tier:unique")
    if _PGP_BLOCK_RE.search(txt):
        _add("type:pgp_key", "PGP_PUBLIC_KEY_BLOCK", "pgp_public_key_block", "tier:unique")
    for m in _SSH_KEY_RE.finditer(txt):
        key_val = re.sub(r"\s+", " ", m.group(1)).strip()
        _add("type:ssh_key", key_val[:96], key_val[:96], "tier:unique")

    # 6. Coordonnées GPS (décimales & DMS)
    for m in _GPS_DEC_RE.finditer(txt):
        try:
            lat = float(m.group(1))
            lon = float(m.group(2))
            if -90.0 <= lat <= 90.0 and -180.0 <= lon <= 180.0 and (lat != 0.0 or lon != 0.0):
                val = f"{lat:.6f},{lon:.6f}"
                _add("type:gps_coord", val, val, "tier:rare")
        except ValueError:
            pass
    for m in _GPS_DMS_RE.finditer(txt):
        _add("type:gps_coord", m.group(1), _norm_key(m.group(1)), "tier:rare")

    # 7. Adresses postales françaises
    for m in _POSTAL_ADDR_RE.finditer(txt):
        addr = re.sub(r"\s+", " ", m.group(1)).strip(" ,.;:")
        _add("type:postal_address", addr, _norm_key(addr), "tier:rare")

    # 8. Identifiants Analytics & externes
    for m in _ANALYTICS_RE.finditer(txt):
        _add("type:analytics_id", m.group(1), m.group(1).upper(), "tier:unique")
    for pat in _EXT_UID_PATTERNS:
        for m in pat.finditer(txt):
            val = m.group(1).strip()
            if val and val.lower() not in ("login", "register", "signup", "admin", "search"):
                _add("type:external_uid", val, val.lower(), "tier:unique")

    # 9. Emails, téléphones FR, pseudos @handle
    for m in _EMAIL_RE.finditer(txt):
        em = m.group(1).lower()
        if not em.endswith((".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".css", ".js")):
            _add("type:email", em, em, "tier:unique")
    for m in _PHONE_FR_RE.finditer(txt):
        raw_p = m.group(1).strip()
        digits = re.sub(r"\D+", "", raw_p)
        if digits.startswith("0033") and len(digits) == 13:
            e164 = "+33" + digits[4:]
        elif digits.startswith("33") and len(digits) == 11:
            e164 = "+" + digits
        elif digits.startswith("0") and len(digits) == 10:
            e164 = "+33" + digits[1:]
        else:
            continue
        _add("type:phone", e164, e164, "tier:unique")
    for m in _USERNAME_RE.finditer(txt):
        handle = m.group(1)
        if handle.lower() not in GENERIC_EXCLUDED_PLATFORMS and not handle.isdigit():
            _add("type:username", "@" + handle, handle.lower(), "tier:unique")

    return found


# ==============================================================================
# Entités nommées, organisations & mots-clés discriminants RAKE (Lot 2 §2.2.C)
# ==============================================================================
_CAP_SEQ_RE = re.compile(
    r"\b([A-ZÀ-Ÿ][a-zà-ÿ\-]{1,25}(?:\s+[A-ZÀ-Ÿ][a-zà-ÿ\-]{1,25}){1,3})\b"
)


def extract_salient_terms(text: str, max_terms: int = 12) -> list:
    """Algorithme RAKE en stdlib pure : score deg(w)/freq(w) sur phrases filtrées."""
    if not text:
        return []
    sentences = re.split(r"[.!?\n;:\(\)\[\]\"«»]+", str(text))
    phrases = []
    for sent in sentences:
        words = re.findall(r"[A-Za-zÀ-ÿ0-9][A-Za-zÀ-ÿ0-9\-']{1,30}", sent)
        cur = []
        for w in words:
            wl = w.lower().strip("-'")
            if len(wl) < 3 or wl in _STOPWORDS or wl.isdigit():
                if cur:
                    phrases.append(cur)
                    cur = []
            else:
                cur.append(wl)
        if cur:
            phrases.append(cur)

    if not phrases:
        return []

    word_freq = defaultdict(int)
    word_deg = defaultdict(int)
    for ph in phrases:
        # Limiter à des bi-grammes/tri-grammes cohérents
        sub = ph[:3]
        deg = len(sub) - 1
        for w in sub:
            word_freq[w] += 1
            word_deg[w] += deg

    word_score = {w: (word_deg[w] + word_freq[w]) / float(word_freq[w]) for w in word_freq}
    phrase_scores = {}
    for ph in phrases:
        sub = ph[:2] if len(ph) >= 2 else ph
        key = " ".join(sub)
        if len(key) < 3 or key in GENERIC_EXCLUDED_PLATFORMS:
            continue
        score = sum(word_score.get(w, 0.0) for w in sub)
        if score > phrase_scores.get(key, 0.0):
            phrase_scores[key] = score

    ranked = sorted(phrase_scores.items(), key=lambda kv: (-kv[1], kv[0]))[:max_terms]
    return [
        {
            "entity_type": "type:keyword",
            "value_raw": term,
            "value_norm": term,
            "tier": "tier:characteristic",
            "rake_score": round(score, 3),
        }
        for term, score in ranked
    ]


def extract_contextual_keywords(text: str, core_entity: str = "") -> list:
    """Extrait entités composées capitalisées, organisations et termes saillants RAKE."""
    if not text:
        return []
    txt = str(text)
    core_norm = _norm_key(core_entity)
    out = []
    seen = set()

    def _add(etype: str, raw: str, tier: str = "tier:characteristic"):
        clean = re.sub(r"\s+", " ", str(raw or "")).strip(" ,.;:-")
        if len(clean) < 3:
            return
        norm = _norm_key(clean)
        if not norm or norm == core_norm or norm in _STOPWORDS or norm in GENERIC_EXCLUDED_PLATFORMS:
            return
        if (etype, norm) in seen:
            return
        seen.add((etype, norm))
        out.append({
            "entity_type": etype,
            "value_raw": clean,
            "value_norm": norm,
            "tier": tier,
        })

    # 1. Organisations (suffixes juridiques & préfixes institutionnels)
    for m in _ORG_SUFFIX_RE.finditer(txt):
        org_name = f"{m.group(1).strip()} {m.group(2).strip()}"
        _add("type:organization", org_name, "tier:rare")
    for m in _ORG_PREFIX_RE.finditer(txt):
        org_name = f"{m.group(1).strip()} {m.group(2).strip()}"
        _add("type:organization", org_name, "tier:rare")

    # 2. Entités composées capitalisées (2 à 4 mots)
    for m in _CAP_SEQ_RE.finditer(txt):
        seq = m.group(1).strip()
        parts = seq.split()
        # Si le 1er mot est un mot-outil de début de phrase, on le retire
        while len(parts) > 1 and parts[0] in _SENTENCE_START_SKIP:
            parts = parts[1:]
        if len(parts) < 2:
            continue
        if all(p.lower() in _STOPWORDS for p in parts):
            continue
        _add("type:named_entity", " ".join(parts), "tier:characteristic")

    # 3. Termes discriminants RAKE (top 12)
    for item in extract_salient_terms(txt, max_terms=12):
        _add(item["entity_type"], item["value_raw"], item["tier"])

    return out


# ==============================================================================
# Score d'ancrage contextuel S_ctx (Lot 2 §2.2.D)
# ==============================================================================
_TOKEN_RE = re.compile(r"[A-Za-zÀ-ÿ0-9@._\-]+")


def _tokenize_with_positions(text: str) -> list:
    return [m.group(0).lower() for m in _TOKEN_RE.finditer(text)]


def compute_context_score(text: str, entity_value: str, core_entity: str) -> tuple:
    """
    Calcule S_ctx(e, D) entre entity_value et core_entity dans text :
      - 1.00 si même phrase
      - 0.75 si distance <= 40 tokens
      - 0.45 si distance <= 120 tokens
      - 0.20 sinon
    Retourne (score, snippet_ctx).
    """
    if not text or not entity_value:
        return 0.20, ""
    if not core_entity or not str(core_entity).strip():
        return 0.50, str(text)[:180].strip()

    txt = str(text)
    ent_norm = _strip_accents(str(entity_value).strip().lower())
    core_norm = _strip_accents(str(core_entity).strip().lower())
    core_tokens = [t for t in re.findall(r"[a-z0-9]+", core_norm) if len(t) >= 2]
    ent_tokens = [t for t in re.findall(r"[a-z0-9]+", ent_norm) if len(t) >= 2]
    if not ent_tokens or not core_tokens:
        return 0.20, ""

    # 1. Vérification même phrase -> 1.00
    sentences = [s.strip() for s in re.split(r"(?<=[.!?])\s+|\n+", txt) if s.strip()]
    for sent in sentences:
        s_norm = _strip_accents(sent.lower())
        if ent_norm in s_norm and (core_norm in s_norm or all(ct in s_norm for ct in core_tokens)):
            return 1.00, sent[:220]

    # 2. Calcul de la distance minimale en tokens
    doc_tokens = [_strip_accents(t) for t in _tokenize_with_positions(txt)]
    core_positions = []
    ent_positions = []
    c_len = len(core_tokens)
    e_len = len(ent_tokens)
    c0 = core_tokens[0]
    e0 = ent_tokens[0]

    for i, tok in enumerate(doc_tokens):
        if c0 in tok:
            window = " ".join(doc_tokens[i:i + c_len + 1])
            if all(ct in window for ct in core_tokens):
                core_positions.append(i)
        if e0 in tok:
            window = " ".join(doc_tokens[i:i + e_len + 1])
            if all(et in window for et in ent_tokens):
                ent_positions.append(i)

    if not core_positions or not ent_positions:
        # Extrait autour de l'entité si trouvée
        idx = _strip_accents(txt.lower()).find(ent_norm)
        snip = txt[max(0, idx - 60):min(len(txt), idx + len(entity_value) + 80)].strip() if idx >= 0 else ""
        return 0.20, snip[:220]

    min_dist = min(abs(ep - cp) for ep in ent_positions for cp in core_positions)
    best_ep = min(ent_positions, key=lambda ep: min(abs(ep - cp) for cp in core_positions))
    snip = " ".join(doc_tokens[max(0, best_ep - 10):min(len(doc_tokens), best_ep + 18)])[:220]

    if min_dist <= 40:
        return 0.75, snip
    if min_dist <= 120:
        return 0.45, snip
    return 0.20, snip


def should_promote_to_pivot(entity: dict) -> bool:
    """Règle Niveau 2 : tier:unique OU (S_ctx >= 0.75 et hors plateformes génériques)."""
    etype = entity.get("entity_type", "")
    norm = _norm_key(entity.get("value_norm") or entity.get("value_raw") or "")
    if not norm or norm in GENERIC_EXCLUDED_PLATFORMS:
        return False
    if etype in UNIQUE_ENTITY_TYPES or entity.get("tier") == "tier:unique":
        return True
    return float(entity.get("context_score", 0.0)) >= 0.75


def extract_all_from_document(raw_content: str, core_entity: str = "", is_html: bool = False) -> dict:
    """
    Pipeline complet Lot 2 :
      1. Nettoyage HTML si is_html=True (ou détection automatique de balises)
      2. Extraction des entités structurées + contextuelles/RAKE
      3. Calcul du score d'ancrage S_ctx et règle de promotion à deux niveaux
    """
    if not raw_content:
        return {"clean_text": "", "entities": [], "promoted": [], "display_chips": []}

    looks_html = is_html or ("<html" in raw_content[:600].lower() or "<body" in raw_content[:600].lower() or "<div" in raw_content[:600].lower())
    clean = extract_clean_text(raw_content) if looks_html else str(raw_content)

    structured = extract_structured_entities(clean)
    contextual = extract_contextual_keywords(clean, core_entity=core_entity)

    merged = []
    seen = set()
    for item in structured + contextual:
        key = (item["entity_type"], item["value_norm"])
        if key in seen:
            continue
        seen.add(key)
        score, snippet = compute_context_score(clean, item["value_raw"], core_entity)
        enriched = {
            "entity_type": item["entity_type"],
            "value_raw": item["value_raw"],
            "value_norm": item["value_norm"],
            "tier": item.get("tier", "tier:characteristic"),
            "context_score": round(score, 2),
            "snippet_ctx": snippet,
        }
        enriched["promoted_to_pivot"] = 1 if should_promote_to_pivot(enriched) else 0
        merged.append(enriched)

    merged.sort(key=lambda e: (e["promoted_to_pivot"], e["tier"] == "tier:unique", e["context_score"]), reverse=True)
    promoted = [e for e in merged if e["promoted_to_pivot"]]

    # Micro-tags cliquables pour le front-end
    _ICON_BY_TYPE = {
        "type:siren": "🏢", "type:siret": "🏢", "type:rna": "🏛️", "type:iban": "💳",
        "type:pgp_key": "🔐", "type:ssh_key": "🔑", "type:gps_coord": "📍",
        "type:postal_address": "🏠", "type:analytics_id": "📊", "type:external_uid": "🆔",
        "type:email": "✉", "type:phone": "📞", "type:username": "@",
        "type:organization": "🏢", "type:named_entity": "🏷️", "type:keyword": "•",
    }
    _KIND_BY_TYPE = {
        "type:siren": "siren", "type:siret": "siret", "type:rna": "keyword",
        "type:iban": "uid", "type:pgp_key": "uid", "type:ssh_key": "uid",
        "type:gps_coord": "location", "type:postal_address": "location",
        "type:analytics_id": "uid", "type:external_uid": "uid",
        "type:email": "email", "type:phone": "phone", "type:username": "handle",
        "type:organization": "role", "type:named_entity": "keyword", "type:keyword": "keyword",
    }
    chips = []
    for e in merged[:24]:
        chips.append({
            "token": e["value_raw"],
            "label": e["value_raw"][:42],
            "tier": e["tier"].replace("tier:", ""),
            "kind": _KIND_BY_TYPE.get(e["entity_type"], "keyword"),
            "icon": _ICON_BY_TYPE.get(e["entity_type"], "•"),
            "entity_type": e["entity_type"],
            "context_score": e["context_score"],
            "promoted": bool(e["promoted_to_pivot"]),
        })

    return {
        "clean_text": clean,
        "entities": merged,
        "promoted": promoted,
        "display_chips": chips,
    }


# ==============================================================================
# Spec V2 §4 — Wayback CDX : fichiers oubliés & analyse différentielle d'identité
# ==============================================================================

# Extensions de fichiers sensibles / oubliés et chemins suspects (§4.1)
FORGOTTEN_FILE_EXTS = (
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".txt", ".json",
    ".xml", ".sql", ".bak", ".zip", ".tar", ".gz", ".7z", ".rar", ".env", ".cfg", ".ini", ".log",
)
FORGOTTEN_PATH_MARKERS = ("/backup", "/old", "/dev", "/staging", "/test", "/tmp", "/admin", "/config", "/.git", "/.env")

# Pages institutionnelles pour la diff d'identité ancien vs récent (§4.2)
INSTITUTIONAL_PATH_RE = re.compile(
    r"/(mentions-legales|legal|about|a-propos|team|contact|dirigeants?|equipe|qui-sommes-nous|organigramme)",
    re.IGNORECASE,
)


def filter_forgotten_files(urls) -> list:
    """Filtre les URLs historiques d'archives/fichiers oubliés (§4.1)."""
    out = []
    for u in urls or []:
        low = str(u or "").lower()
        path = low.split("?")[0]
        if path.endswith(FORGOTTEN_FILE_EXTS) or any(m in low for m in FORGOTTEN_PATH_MARKERS):
            out.append(str(u))
    return out


def is_institutional_url(url: str) -> bool:
    return bool(INSTITUTIONAL_PATH_RE.search(str(url or "")))


def _extract_identity_facts(html_text: str) -> dict:
    """Extrait emails, téléphones, noms de dirigeants et identifiants légaux d'une page HTML."""
    # nettoyage léger local (évite la dépendance circulaire)
    txt = re.sub(r"<script[\s\S]*?</script>|<style[\s\S]*?</style>", " ", str(html_text or ""), flags=re.IGNORECASE)
    txt = re.sub(r"<[^>]+>", " ", txt)
    txt = html.unescape(txt)
    facts = {"emails": [], "phones": [], "siren": [], "siret": [], "names": []}
    for m in re.finditer(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}", txt):
        e = m.group(0).lower()
        if e not in facts["emails"]:
            facts["emails"].append(e)
    for m in re.finditer(r"(?:\+33|0)[\s.-]?[1-9](?:[\s.-]?\d{2}){4}", txt):
        p = re.sub(r"\D", "", m.group(0))
        if p not in facts["phones"]:
            facts["phones"].append(p)
    for m in re.finditer(r"\b\d{9}\b", txt):
        v = m.group(0)
        if _luhn_ok(v):
            if v not in facts["siren"]:
                facts["siren"].append(v)
    for m in re.finditer(r"\b\d{14}\b", txt):
        v = m.group(0)
        if _luhn_ok(v[:9]) and _luhn_ok(v):
            if v not in facts["siret"]:
                facts["siret"].append(v)
    for m in re.finditer(r"\b([A-Z][a-zàâäéèêëîïôöùûüç]+)\s+([A-Z][a-zàâäéèê Natureïôöùûüç'-]+)\b", txt):
        n = f"{m.group(1)} {m.group(2)}"
        if len(n) > 6 and n not in facts["names"]:
            facts["names"].append(n)
    facts["names"] = facts["names"][:15]
    return facts


def _luhn_ok(num: str) -> bool:
    try:
        digits = [int(c) for c in str(num)]
    except ValueError:
        return False
    if len(digits) < 9:
        return False
    s = 0
    parity = len(digits) % 2
    for i, d in enumerate(digits):
        if i % 2 == parity:
            d *= 2
            if d > 9:
                d -= 9
        s += d
    return s % 10 == 0


def diff_institutional_identity(old_html: str, new_html: str) -> dict:
    """
    Analyse différentielle d'identité entre la capture la plus ancienne et la
    plus récente d'une page institutionnelle (§4.2) : changements d'emails,
    téléphones, dirigeants et identifiants légaux (SIREN/SIRET).
    """
    old = _extract_identity_facts(old_html)
    new = _extract_identity_facts(new_html)

    def _diff(a, b):
        sa, sb = set(a), set(b)
        return {"added": sorted(sb - sa), "removed": sorted(sa - sb), "unchanged": sorted(sa & sb)}

    return {
        "ok": True,
        "emails": _diff(old["emails"], new["emails"]),
        "phones": _diff(old["phones"], new["phones"]),
        "siren": _diff(old["siren"], new["siren"]),
        "siret": _diff(old["siret"], new["siret"]),
        "names": _diff(old["names"], new["names"]),
        "owner_changed": bool(set(old["siren"] + old["siret"]) != set(new["siren"] + new["siret"])),
    }
