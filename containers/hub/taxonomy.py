#!/usr/bin/env python3
"""
Moteur de Taxonomie Multi-Axes & Scoring d'Ancrage OSINT.
100 % bibliothèque standard Python 3.11 (zéro dépendance pip, exécution déterministe).

Axes normalisés :
  - Axe 1 (`type:*`)   : nature technique intrinsèque de l'artefact
  - Axe 2 (`domain:*`) : sphère fonctionnelle / sémantique
  - Axe 3 (`qual:*`, `src:*`) : qualification du lien et provenance
"""

import re
import unicodedata
import urllib.parse
from datetime import datetime, timezone
from pathlib import Path

# ==============================================================================
# Référentiels de labels & groupes (utilisés par l'API, les exports et l'UI)
# ==============================================================================
FAMILY_LABELS = {
    "family:direct": "🎯 Cible directe",
    "family:ecosystem": "🔗 Écosystème lié & Pivots validés",
    "family:homonym": "👥 Homonymes & Collisions sémantiques",
    "family:noise": "🌫️ Bruit lexical & Annuaires génériques",
}

FAMILY_ORDER = (
    "family:direct",
    "family:ecosystem",
    "family:homonym",
    "family:noise",
)

DOMAIN_LABELS = {
    "domain:web_presence": "🌐 Présence Web",
    "domain:social_network": "💬 Réseaux Sociaux",
    "domain:code_devops": "💻 Code & DevOps",
    "domain:network_infra": "🖥️ Infra & DNS",
    "domain:documentary_meta": "📄 Documents & Métadonnées",
    "domain:security_exposure": "⚠️ Sécurité & Fuites",
    "domain:corporate_legal": "⚖️ Juridique & WHOIS",
    "domain:identity_civil": "👤 Identité & Biographie",
    "domain:darkweb": "🧅 Dark Web & Tor",
}

TYPE_LABELS = {
    # Identité & Personne
    "type:person_name": "Nom de personne",
    "type:username": "Pseudonyme",
    "type:social_profile": "Profil social",
    "type:avatar": "Avatar",
    "type:bio_text": "Biographie",
    # Contact & Messagerie
    "type:email": "E-mail",
    "type:phone": "Téléphone",
    "type:pgp_key": "Clé PGP",
    "type:ssh_key": "Clé SSH publique",
    "type:postal_address": "Adresse postale",
    # Réseau & Infrastructure
    "type:domain": "Domaine",
    "type:subdomain": "Sous-domaine",
    "type:ip_v4": "IPv4",
    "type:ip_v6": "IPv6",
    "type:asn": "ASN / BGP",
    "type:dns_record": "Enregistrement DNS",
    "type:open_port": "Port ouvert",
    "type:onion_service": "Service .onion",
    # Web & Applicatif
    "type:web_page": "Page web",
    "type:tls_cert": "Certificat TLS",
    "type:http_header": "En-tête HTTP",
    "type:tech_stack": "Stack technique",
    "type:analytics_id": "ID Analytics",
    "type:api_endpoint": "Endpoint API",
    # Documents & Médias
    "type:document_pdf": "Document PDF",
    "type:document_office": "Document Office",
    "type:spreadsheet": "Tableur",
    "type:image_exif": "Image / EXIF",
    "type:archive_file": "Archive fichier",
    "type:source_code": "Code source",
    # Risques & Expositions
    "type:credential_leak": "Fuite d'identifiants",
    "type:paste": "Paste / Dump",
    "type:vulnerability": "Vulnérabilité / CVE",
    "type:secret_token": "Jeton / Secret",
}

# ==============================================================================
# V3 (Spec 06) — Référentiels Entropie (tier:*), Art (art:*), Temps (era:*, vitality:*) & Preuve (char:*)
# ==============================================================================
SPECIFICITY_TIER_LABELS = {
    "tier:unique": "🔑 Info Unique",
    "tier:rare": "💎 Info Rare",
    "tier:common": "🏷️ Info Commune",
    "tier:characteristic": "🧭 Caractéristique",
}

ART_LABELS = {
    "art:ingenierie_code": "💻 Ingénierie & Code",
    "art:creation_son_image": "🎵 Création, Son & Image",
    "art:business_juridique": "⚖️ Business, Finance & Droit",
    "art:science_academique": "🔬 Sciences & Recherche",
    "art:citoyen_associatif": "🏛️ Vie Civique & Associative",
    "art:gaming_communaute": "🎮 Gaming & Communautés",
    "art:general": "🌐 Général",
}

PLATFORM_TO_ART = {
    # Ingénierie & Code
    "github.com": "art:ingenierie_code",
    "gitlab.com": "art:ingenierie_code",
    "bitbucket.org": "art:ingenierie_code",
    "stackoverflow.com": "art:ingenierie_code",
    "stackexchange.com": "art:ingenierie_code",
    "npmjs.com": "art:ingenierie_code",
    "pypi.org": "art:ingenierie_code",
    "hub.docker.com": "art:ingenierie_code",
    "crates.io": "art:ingenierie_code",
    "codeberg.org": "art:ingenierie_code",
    "gist.github.com": "art:ingenierie_code",
    # Création, Son & Image
    "soundcloud.com": "art:creation_son_image",
    "bandcamp.com": "art:creation_son_image",
    "youtube.com": "art:creation_son_image",
    "vimeo.com": "art:creation_son_image",
    "behance.net": "art:creation_son_image",
    "deviantart.com": "art:creation_son_image",
    "flickr.com": "art:creation_son_image",
    "dribbble.com": "art:creation_son_image",
    "spotify.com": "art:creation_son_image",
    "artstation.com": "art:creation_son_image",
    # Business, Finance & Droit
    "linkedin.com": "art:business_juridique",
    "societe.com": "art:business_juridique",
    "pappers.fr": "art:business_juridique",
    "infogreffe.fr": "art:business_juridique",
    "crunchbase.com": "art:business_juridique",
    "annuaire-entreprises.data.gouv.fr": "art:business_juridique",
    "bodacc.fr": "art:business_juridique",
    "opencorporates.com": "art:business_juridique",
    # Sciences & Recherche
    "orcid.org": "art:science_academique",
    "hal.science": "art:science_academique",
    "arxiv.org": "art:science_academique",
    "researchgate.net": "art:science_academique",
    "scholar.google.com": "art:science_academique",
    "pubmed.ncbi.nlm.nih.gov": "art:science_academique",
    # Vie Civique & Associative
    "journal-officiel.gouv.fr": "art:citoyen_associatif",
    "helloasso.com": "art:citoyen_associatif",
    "dna.fr": "art:citoyen_associatif",
    "ouest-france.fr": "art:citoyen_associatif",
    "lalsace.fr": "art:citoyen_associatif",
    # Gaming & Communautés
    "steamcommunity.com": "art:gaming_communaute",
    "twitch.tv": "art:gaming_communaute",
    "discord.com": "art:gaming_communaute",
    "discord.gg": "art:gaming_communaute",
    "reddit.com": "art:gaming_communaute",
    "root-me.org": "art:gaming_communaute",
}

ART_KEYWORDS = {
    "art:ingenierie_code": (
        "developpeur", "developer", "devops", "python", "rust", "linux", "architecture",
        "api", "sysadmin", "software", "fullstack", "frontend", "backend", "docker",
        "kubernetes", "javascript", "typescript", "java", "php", "code", "git", "cybersecurite",
    ),
    "art:creation_son_image": (
        "musique", "musicien", "compositeur", "photographe", "design", "graphiste",
        "video", "studio", "mix", "beatmaker", "illustrateur", "cinema", "album", "soundcloud",
    ),
    "art:business_juridique": (
        "gerant", "associe", "comptable", "avocat", "consultant", "sas", "sarl",
        "directeur", "dirigeant", "siren", "siret", "rcs", "entreprise", "finance", "juriste",
    ),
    "art:science_academique": (
        "these", "doctorant", "laboratoire", "publication", "universite", "chercheur",
        "cnrs", "orcid", "arxiv", "scientifique", "phd", "professeur", "academique",
    ),
    "art:citoyen_associatif": (
        "association", "president", "benevole", "mairie", "election", "club",
        "federation", "conseil municipal", "syndicat", "journal officiel",
    ),
    "art:gaming_communaute": (
        "joueur", "guilde", "ctf", "stream", "streamer", "esport", "forum",
        "moderateur", "gaming", "steam", "twitch", "discord",
    ),
}

ERA_LABELS = {
    "era:courant": "⚡ Courant (< 12 mois)",
    "era:recent_1_3_ans": "🕒 Récent (1–3 ans)",
    "era:historique_3_7_ans": "📜 Historique (3–7 ans)",
    "era:archive_ancienne": "🏛️ Archive ancienne (> 7 ans)",
    "era:date_inconnue": "❓ Date inconnue",
}

VITALITY_LABELS = {
    "vitality:actif_recent": "🟢 Actif récent (< 90 j)",
    "vitality:dormant": "🟡 Dormant (> 365 j)",
    "vitality:clos_archive": "🔴 Clos / Archivé",
    "vitality:date_inconnue": "⚪ Vitalité inconnue",
}

CHAR_LABELS = {
    "char:auto_declare": "🗣️ Auto-déclaré",
    "char:tiers_officiel": "🏛️ Tiers officiel",
    "char:exposition_fuite": "⚠️ Exposition / Fuite",
    "char:inference_technique": "🔬 Inférence technique",
    "char:immuable": "🔒 Immuable",
    "char:archive_scellee": "🛡️ Archive scellée HMAC",
    "char:volatil": "💨 Volatil",
    "char:geo_exacte": "📍 Géo exacte (GPS/Adresse)",
    "char:geo_regionale": "🗺️ Géo régionale (Ville/CP)",
    "char:geo_inferee": "🧭 Géo inférée (E.164/UTC)",
    "char:contient_cle_unique": "🔑 Contient clé unique",
}

_STOPWORDS_FR_EN = {
    "le", "la", "les", "un", "une", "des", "du", "de", "d", "et", "ou", "en", "au", "aux",
    "pour", "par", "sur", "dans", "avec", "sans", "sous", "chez", "vers", "est", "sont",
    "qui", "que", "quoi", "dont", "ce", "cet", "cette", "ces", "son", "sa", "ses", "mon",
    "ma", "mes", "ton", "ta", "tes", "il", "elle", "ils", "elles", "nous", "vous", "je", "tu",
    "ne", "pas", "plus", "très", "tres", "aussi", "mais", "car", "donc", "ni", "si", "depuis",
    "avant", "apres", "pendant", "entre", "tout", "tous", "toute", "toutes", "comme", "etre",
    "avoir", "fait", "faire", "travaille", "habite", "vivant", "base", "basé", "actuellement",
    "the", "and", "for", "with", "from", "that", "this", "are", "was", "were", "has", "have",
    "had", "not", "but", "about", "into", "over", "after", "before", "under", "between",
    "working", "based", "living", "located", "currently", "profile", "profil", "contact",
}

# Suffixes publics multi-niveaux courants pour l'extraction du domaine enregistrable
_MULTI_PART_TLDS = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "net.uk",
    "com.au", "net.au", "org.au", "edu.au", "gov.au",
    "co.jp", "ne.jp", "or.jp", "go.jp", "ac.jp",
    "com.br", "org.br", "gov.br", "net.br",
    "co.nz", "org.nz", "govt.nz",
    "co.za", "org.za", "gov.za",
    "com.mx", "org.mx", "gob.mx",
    "com.cn", "net.cn", "org.cn", "gov.cn",
    "com.tw", "org.tw", "gov.tw",
    "com.hk", "org.hk", "gov.hk",
    "com.sg", "org.sg", "gov.sg",
    "co.in", "org.in", "gov.in", "net.in",
    "co.kr", "or.kr", "go.kr",
    "gouv.fr", "asso.fr", "tm.fr", "nom.fr",
    "com.es", "org.es", "gob.es",
    "co.il", "org.il", "gov.il",
    "com.tr", "org.tr", "gov.tr",
    "com.ar", "org.ar", "gob.ar",
    "com.pl", "net.pl", "org.pl",
    "co.id", "or.id", "go.id",
    "eu.org", "github.io", "gitlab.io", "pages.dev", "vercel.app", "netlify.app",
}

SOCIAL_HOSTS = (
    "linkedin.com", "x.com", "twitter.com", "reddit.com", "instagram.com",
    "facebook.com", "tiktok.com", "youtube.com", "t.me", "telegram.me",
    "mastodon.", "medium.com", "keybase.io", "pinterest.", "twitch.tv",
    "discord.com", "discord.gg", "bsky.app", "threads.net", "quora.com",
    "vk.com", "snapchat.com", "tumblr.com", "flickr.com", "vimeo.com",
)

CODE_DEVOPS_HOSTS = (
    "github.com", "gitlab.com", "bitbucket.org", "npmjs.com", "pypi.org",
    "hub.docker.com", "docker.com", "stackoverflow.com", "stackexchange.com",
    "crates.io", "rubygems.org", "packagist.org", "sourceforge.net",
    "codeberg.org", "gist.github.com", "codepen.io", "replit.com",
)

PASTE_HOSTS = (
    "pastebin.com", "paste.ee", "ghostbin.", "hastebin.", "dpaste.",
    "rentry.co", "justpaste.it", "controlc.com", "privatebin.",
)

LEGAL_CORPORATE_HOSTS = (
    "societe.com", "pappers.fr", "infogreffe.fr", "verif.com", "opencorporates.com",
    "crunchbase.com", "annuaire-entreprises.data.gouv.fr", "whois.", "rdap.",
    "insee.fr", "bodacc.fr", "companieshouse.gov.uk", "sec.gov",
)

DIRECTORY_NOISE_HOSTS = (
    "pagesjaunes.fr", "pagesblanches.fr", "118712.fr", "copainsdavant.",
    "whitepages.com", "spokeo.com", "beenverified.com", "yellowpages.",
)

LEGAL_URL_MARKERS = (
    "/mentions-legales", "/mentions_legales", "/legal", "/cgu", "/cgv",
    "/privacy", "/confidentialite", "/imprint", "/impressum", "/whois", "/rdap",
)

LEAK_KEYWORDS = (
    "pastebin.com", "paste.ee", "ghostbin", "hastebin", "leak", "breach",
    "dump", "combo", "credential", "password", "exposed", "cve-", "exploit",
    "vuln", "index of /", "combolist", "stealer", "ransomware",
)

SECRET_RE = re.compile(
    r"(?:ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|sk-[A-Za-z0-9]{20,}|"
    r"AIza[0-9A-Za-z\-_]{30,}|-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----)"
)
EMAIL_RE = re.compile(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}")
IPV4_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")
IPV6_RE = re.compile(r"^[0-9a-fA-F:]{2,39}$")
PHONE_RE = re.compile(r"(?:\+\d{1,3}[\s.-]?)?(?:\(?\d{2,4}\)?[\s.-]?){2,4}\d{2,4}")
ASN_RE = re.compile(r"\bAS\d{2,7}\b", re.IGNORECASE)
CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
ANALYTICS_RE = re.compile(r"\b(?:UA-\d{4,10}-\d{1,4}|G-[A-Z0-9]{6,12}|GTM-[A-Z0-9]{5,10})\b")
DOMAIN_RE = re.compile(r"^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9-]+)+$")

PDF_EXTS = (".pdf",)
OFFICE_EXTS = (".doc", ".docx", ".odt", ".rtf", ".ppt", ".pptx", ".odp")
SPREADSHEET_EXTS = (".xls", ".xlsx", ".csv", ".ods", ".tsv")
IMAGE_EXTS = (".jpg", ".jpeg", ".png", ".gif", ".webp", ".tiff", ".bmp", ".heic")
ARCHIVE_EXTS = (".zip", ".tar", ".gz", ".tgz", ".7z", ".rar", ".bz2", ".xz")
CODE_EXTS = (".py", ".js", ".ts", ".go", ".rs", ".java", ".c", ".cpp", ".sh", ".sql", ".json", ".xml", ".yaml", ".yml", ".env", ".ini", ".conf")

# Lexiques déterministes pour l'analyse automatique de requêtes composées multi-termes
# (ex: "guillaume anguenot 1998 developpeur web colmar")
MULTIWORD_ROLES = (
    "developpeur web", "developpeur fullstack", "developpeur full stack", "developpeur frontend",
    "developpeur front end", "developpeur backend", "developpeur back end", "developpeur mobile",
    "developpeur logiciel", "developpeur python", "developpeur java", "developpeur php",
    "web developer", "software engineer", "full stack developer", "frontend developer",
    "backend developer", "data scientist", "data analyst", "data engineer", "product manager",
    "project manager", "chef de projet", "directeur technique", "directeur general",
    "assistant comptable", "expert comptable", "community manager", "business developer",
    "charge de communication", "charge de projet", "ressources humaines", "system administrator",
    "administrateur systeme", "administrateur reseau", "ingenieur logiciel", "ingenieur informatique",
    "ingenieur devops", "ingenieur reseau", "ingenieur securite", "analyste cybersecurite",
    "ux designer", "ui designer", "graphic designer", "motion designer", "web designer",
)

SINGLE_ROLES = {
    "developpeur", "developer", "dev", "programmeur", "codeur", "integrateur", "webmaster",
    "ingenieur", "engineer", "architecte", "devops", "sysadmin", "pentester", "cybersecurite",
    "designer", "graphiste", "illustrateur", "photographe", "videaste", "realisateur", "musicien",
    "artiste", "auteur", "ecrivain", "journaliste", "redacteur", "traducteur",
    "consultant", "freelance", "independant", "entrepreneur", "fondateur", "cofondateur",
    "directeur", "dirigeant", "gerant", "president", "manager", "cto", "ceo", "cfo", "cio", "coo",
    "avocat", "juriste", "notaire", "huissier", "magistrat",
    "medecin", "docteur", "chirurgien", "dentiste", "pharmacien", "infirmier", "kinesitherapeute",
    "comptable", "auditeur", "banquier", "courtier", "assureur", "commercial", "vendeur",
    "professeur", "enseignant", "formateur", "chercheur", "doctorant", "etudiant", "eleve", "stagiaire",
    "technicien", "electricien", "plombier", "mecanicien", "artisan", "commercant", "agriculteur",
    "recruteur", "coach", "analyste", "administrateur", "responsable", "coordinateur", "assistant",
}

KNOWN_LOCATIONS = {
    # Villes & régions francophones courantes
    "paris", "lyon", "marseille", "toulouse", "nice", "nantes", "strasbourg", "montpellier",
    "bordeaux", "lille", "rennes", "reims", "toulon", "grenoble", "dijon", "angers", "nimes",
    "clermont", "tours", "amiens", "limoges", "annecy", "perpignan", "besancon", "metz", "orleans",
    "rouen", "mulhouse", "caen", "nancy", "avignon", "poitiers", "versailles", "colmar", "pau",
    "bayonne", "biarritz", "brest", "lorient", "vannes", "quimper", "troyes", "valence", "chambery",
    "calais", "dunkerque", "ajaccio", "bastia", "selestat", "haguenau", "guebwiller", "belfort",
    "epinal", "chalon", "macon", "aix", "cannes", "antibes", "monaco",
    "alsace", "lorraine", "bretagne", "normandie", "occitanie", "aquitaine", "auvergne", "savoie",
    "provence", "corse", "bourgogne", "champagne", "picardie", "vendee", "vosges", "jura",
    # Pays & capitales internationales
    "france", "suisse", "belgique", "luxembourg", "canada", "quebec", "montreal", "ottawa",
    "geneve", "lausanne", "zurich", "bale", "berne", "bruxelles", "liege", "namur", "anvers",
    "londres", "london", "berlin", "munich", "hambourg", "francfort", "madrid", "barcelone",
    "rome", "milan", "turin", "amsterdam", "rotterdam", "lisbonne", "dublin", "vienne", "prague",
    "varsovie", "stockholm", "oslo", "copenhague", "helsinki", "athenes", "tokyo", "seoul",
    "singapour", "sydney", "melbourne", "dubai", "maroc", "casablanca", "rabat", "tunis", "alger",
    "dakar", "abidjan", "allemagne", "espagne", "italie", "portugal", "angleterre", "usa",
}

YEAR_RE = re.compile(r"\b((?:19|20)\d{2})\b")
POSTAL_RE = re.compile(r"\b(\d{5})\b")
HANDLE_RE = re.compile(r"(?:^|\s)(@[a-zA-Z0-9._-]{2,35})(?=$|\s)")

SPACED_NUMBER_RE = re.compile(r"\b(\d{1,3})((?:[ \u00a0]\d{3})+)\b")


def collapse_spaced_numbers(text):
    """Normalise les nombres écrits avec séparateurs d'espaces : « 68 000 » -> « 68000 », « 1 000 000 » -> « 1000000 »."""
    if not text or " " not in text:
        return text
    return SPACED_NUMBER_RE.sub(lambda m: m.group(1) + re.sub(r"[ \u00a0]", "", m.group(2)), text)


# Départements français (préfixe CP 2 chiffres -> nom) — permet l'enrichissement statique
# « 68000 -> Haut-Rhin » sans aucun appel externe ; la ville est apprise par co-occurrence.
DEPARTMENTS = {
    "01": "Ain", "02": "Aisne", "03": "Allier", "04": "Alpes-de-Haute-Provence", "05": "Hautes-Alpes",
    "06": "Alpes-Maritimes", "07": "Ardèche", "08": "Ardennes", "09": "Ariège", "10": "Aube",
    "11": "Aude", "12": "Aveyron", "13": "Bouches-du-Rhône", "14": "Calvados", "15": "Cantal",
    "16": "Charente", "17": "Charente-Maritime", "18": "Cher", "19": "Corrèze", "2A": "Corse-du-Sud",
    "2B": "Haute-Corse", "21": "Côte-d'Or", "22": "Côtes-d'Armor", "23": "Creuse", "24": "Dordogne",
    "25": "Doubs", "26": "Drôme", "27": "Eure", "28": "Eure-et-Loir", "29": "Finistère", "30": "Gard",
    "31": "Haute-Garonne", "32": "Gers", "33": "Gironde", "34": "Hérault", "35": "Ille-et-Vilaine",
    "36": "Indre", "37": "Indre-et-Loire", "38": "Isère", "39": "Jura", "40": "Landes",
    "41": "Loir-et-Cher", "42": "Loire", "43": "Haute-Loire", "44": "Loire-Atlantique", "45": "Loiret",
    "46": "Lot", "47": "Lot-et-Garonne", "48": "Lozère", "49": "Maine-et-Loire", "50": "Manche",
    "51": "Marne", "52": "Haute-Marne", "53": "Mayenne", "54": "Meurthe-et-Moselle", "55": "Meuse",
    "56": "Morbihan", "57": "Moselle", "58": "Nièvre", "59": "Nord", "60": "Oise",
    "61": "Orne", "62": "Pas-de-Calais", "63": "Puy-de-Dôme", "64": "Pyrénées-Atlantiques",
    "65": "Hautes-Pyrénées", "66": "Pyrénées-Orientales", "67": "Bas-Rhin", "68": "Haut-Rhin", "69": "Rhône",
    "70": "Haute-Saône", "71": "Saône-et-Loire", "72": "Sarthe", "73": "Savoie", "74": "Haute-Savoie",
    "75": "Paris", "76": "Seine-Maritime", "77": "Seine-et-Marne", "78": "Yvelines", "79": "Deux-Sèvres",
    "80": "Somme", "81": "Tarn", "82": "Tarn-et-Garonne", "83": "Var", "84": "Vaucluse",
    "85": "Vendée", "86": "Vienne", "87": "Haute-Vienne", "88": "Vosges", "89": "Yonne",
    "90": "Territoire de Belfort", "91": "Essonne", "92": "Hauts-de-Seine", "93": "Seine-Saint-Denis",
    "94": "Val-de-Marne", "95": "Val-d'Oise", "971": "Guadeloupe", "972": "Martinique", "973": "Guyane",
    "974": "La Réunion", "976": "Mayotte",
}

# Les noms de départements sont aussi des lieux reconnus (boucle d'enrichissement ville <-> département)
# (mise à jour différée ci-dessous, après la définition de normalize_text)


def postal_to_department(cp):
    """Déduit le département d'un code postal français (préfixe à 2 chiffres ; 20 -> Corse)."""
    digits = re.sub(r"\D", "", str(cp or ""))
    if len(digits) != 5:
        return ""
    prefix = digits[:2]
    if prefix == "20":
        return "Corse"
    if prefix == "97":
        return DEPARTMENTS.get(digits[:3], "")
    return DEPARTMENTS.get(prefix, "")


def filter_name_collisions(results, target_spec):
    """
    Anti-faux-positifs nominatifs : pour une cible personne à noyau multi-mots (ex. « anguenot guillaume »),
    supprime tout résultat qui contient UN SEUL token du nom sans jamais la phrase complète (dans un
    sens ou l'autre, y compris en slug d'URL) — un « Guillaume » ou un « Anguenot » seul ne peut pas être
    la personne recherchée. Les résultats sans aucun token du nom (pseudo, e-mail, UID, domaine) sont
    conservés. Retourne `(kept, dropped_count)`.
    """
    spec = target_spec or {}
    kind = spec.get("kind", "")
    core_tokens = [t for t in (spec.get("core_tokens") or []) if len(t) >= 3]
    if kind not in ("person", "username") or len(core_tokens) < 2:
        return list(results or []), 0
    phrases = {normalize_text(spec.get("core_norm") or "")}
    phrases.add(" ".join(reversed(core_tokens)))
    phrases.discard("")
    compact_phrases = {re.sub(r"[^a-z0-9]", "", p) for p in phrases if p}
    kept = []
    dropped = 0
    for r in results or []:
        blob = f"{r.get('title', '')} {r.get('content', '')} {r.get('url', '')} {r.get('value', '')}"
        norm = normalize_text(blob)
        compact = re.sub(r"[^a-z0-9]", "", norm)
        padded = f" {norm} "
        present = [t for t in core_tokens if f" {t} " in padded or f"-{t}" in padded or f"_{t}" in padded or f".{t}" in padded or t in compact]
        phrase_hit = any(p in norm for p in phrases) or any(pc and pc in compact for pc in compact_phrases)
        if present and not phrase_hit:
            dropped += 1
            continue
        kept.append(r)
    return kept, dropped


def extract_term_cooccurrences(text):
    """
    Boucle d'auto-enrichissement (Spec 06 — index des termes) : détecte dans un texte brut les
    co-occurrences « code postal <-> ville <-> département » et renvoie les termes à apprendre :
    `[{term, kind, expansion, label}]` (ex. « Colmar (Haut-Rhin), CP 68000 » -> 68000->colmar,
    68000->haut-rhin, colmar->haut-rhin). 100 % déterministe, sans appel externe.
    """
    out = []
    if not text:
        return out
    blob = collapse_spaced_numbers(str(text))
    norm = normalize_text(blob)
    padded = f" {norm} "
    cps = POSTAL_RE.findall(norm)[:3]
    locs = []
    for loc in sorted(KNOWN_LOCATIONS, key=len, reverse=True):
        if len(locs) >= 4:
            break
        if f" {loc} " in padded or f" {loc}," in padded or f" {loc}." in padded or f"({loc})" in padded:
            locs.append(loc)
    seen_pairs = set()

    def _emit(term, kind, expansion, label):
        key = (term, expansion)
        if not term or not expansion or key in seen_pairs or expansion == term:
            return
        seen_pairs.add(key)
        out.append({"term": term, "kind": kind, "expansion": expansion, "label": label[:120]})

    for cp in cps:
        dept = postal_to_department(cp)
        dept_n = normalize_text(dept) if dept else ""
        for loc in locs:
            if loc != dept_n:
                lbl = f"CP {cp} — {loc.capitalize()}" + (f" ({dept})" if dept else "")
                _emit(cp, "postal_code", loc, lbl)
                # Enrichissement transitif : la ville co-occurrente hérite du département du CP
                if dept_n:
                    _emit(loc, "location", dept_n, f"{loc.capitalize()} — {dept}")
        if dept_n:
            _emit(cp, "postal_code", dept_n, f"CP {cp} — {dept}")
    dept_norms = {normalize_text(d) for d in DEPARTMENTS.values()}
    for loc in locs:
        if loc in dept_norms:
            continue  # un nom de département n'apprend pas lui-même
        for dept_name in DEPARTMENTS.values():
            dn = normalize_text(dept_name)
            if dn and (f" {dn} " in padded or f"({dn})" in padded or f" {dn}," in padded or f" {dn}-" in padded):
                _emit(loc, "location", dn, f"{loc.capitalize()} — {dept_name}")
                break
    return out


# ==============================================================================
# Normalisation Unicode, URL & Cible
# ==============================================================================
def normalize_text(text):
    """Translittération NFD -> ASCII sans accents, minuscules, espaces normalisés (chemin rapide ASCII)."""
    if not text:
        return ""
    s = str(text)
    if not s.isascii():
        s = unicodedata.normalize("NFD", s)
        s = "".join(ch for ch in s if unicodedata.category(ch) != "Mn")
    s = s.lower()
    if "  " in s or "\n" in s or "\t" in s:
        s = re.sub(r"\s+", " ", s)
    return s.strip()


# Les noms de départements sont aussi des lieux reconnus (boucle d'enrichissement ville <-> département)
KNOWN_LOCATIONS.update(normalize_text(d) for d in DEPARTMENTS.values())
KNOWN_LOCATIONS.add("corse")


def extract_host(url_or_host):
    """Extrait l'hôte normalisé (minuscules, sans port ni www. optionnel) d'une URL ou d'un domaine."""
    raw = (url_or_host or "").strip()
    if not raw:
        return ""
    if "://" in raw:
        host = urllib.parse.urlparse(raw).hostname or ""
    elif "/" in raw:
        host = urllib.parse.urlparse("https://" + raw).hostname or ""
    else:
        host = raw.split(":")[0]
    return host.lower().strip(".")


def extract_registrable_domain(host_or_url):
    """Extrait le domaine racine enregistrable (eTLD+1 approximé stdlib)."""
    host = extract_host(host_or_url)
    if not host or IPV4_RE.match(host) or ":" in host:
        return host
    parts = [p for p in host.split(".") if p]
    if len(parts) <= 2:
        return host
    last2 = ".".join(parts[-2:])
    if last2 in _MULTI_PART_TLDS and len(parts) >= 3:
        return ".".join(parts[-3:])
    return last2


def extract_domain_radical(domain):
    """Retourne le radical principal d'un domaine (ex: 'exemple.fr' -> 'exemple')."""
    reg = extract_registrable_domain(domain)
    if not reg or "." not in reg:
        return reg
    return reg.split(".")[0]


# ==============================================================================
# V2.5 — Normalisation Téléphonique E.164 & Variantes de Recherche Booléennes
# ==============================================================================
_DIAL_CODE_TO_ISO = {
    "33": "FR",
    "1": "US",
    "44": "GB",
    "32": "BE",
    "41": "CH",
    "49": "DE",
    "34": "ES",
    "39": "IT",
    "352": "LU",
    "31": "NL",
    "351": "PT",
    "212": "MA",
    "213": "DZ",
    "216": "TN",
    "81": "JP",
    "82": "KR",
    "61": "AU",
    "55": "BR",
}

_ISO_TO_DIAL_CODE = {
    "FR": "33",
    "US": "1",
    "CA": "1",
    "GB": "44",
    "BE": "32",
    "CH": "41",
    "DE": "49",
    "ES": "34",
    "IT": "39",
    "LU": "352",
    "NL": "31",
    "PT": "351",
}

_PHONE_CANDIDATE_RE = re.compile(
    r"(?<!\d)(?:\+\d{1,3}[\s.-]?|00\d{1,3}[\s.-]?|0[1-9][\s.-]?)(?:\(?\d{1,4}\)?[\s.-]?){2,6}\d{2,4}(?!\d)"
)


def normalize_phone_e164(raw_phone, default_country="FR"):
    """
    V2.5 — Normalise un numéro de téléphone vers le format canonique E.164 (+33612345678),
    déduit l'indicatif pays (`country_iso`) et génère des variantes de recherche booléennes.
    100 % bibliothèque standard Python.
    """
    raw = str(raw_phone or "").strip()
    if not raw:
        return {"ok": False, "error": "Numéro vide"}

    cleaned = re.sub(r"[\s.\-()/]+", "", raw)
    if cleaned.startswith("00") and len(cleaned) >= 10:
        cleaned = "+" + cleaned[2:]

    dial_code = ""
    country_iso = (default_country or "FR").upper()
    national_digits = ""

    if cleaned.startswith("+"):
        digits = re.sub(r"\D", "", cleaned[1:])
        if len(digits) < 8 or len(digits) > 15:
            return {"ok": False, "error": "Longueur E.164 invalide"}
        # Trouver l'indicatif le plus long correspondant (3, 2 ou 1 chiffres)
        for ln in (3, 2, 1):
            pref = digits[:ln]
            if pref in _DIAL_CODE_TO_ISO:
                dial_code = pref
                country_iso = _DIAL_CODE_TO_ISO[pref]
                national_digits = digits[ln:]
                break
        if not dial_code:
            dial_code = digits[:2]
            country_iso = "INTL"
            national_digits = digits[2:]
        e164 = "+" + digits
    else:
        digits = re.sub(r"\D", "", cleaned)
        if len(digits) < 8 or len(digits) > 15:
            return {"ok": False, "error": "Longueur nationale invalide"}
        dial_code = _ISO_TO_DIAL_CODE.get(country_iso, "33")
        if country_iso in ("FR", "BE", "CH", "GB", "DE") and digits.startswith("0") and len(digits) >= 9:
            national_digits = digits[1:]
            e164 = f"+{dial_code}{national_digits}"
        elif digits.startswith(dial_code) and len(digits) >= 10:
            national_digits = digits[len(dial_code):]
            e164 = f"+{digits}"
        else:
            national_digits = digits
            e164 = f"+{dial_code}{national_digits}"

    variants = [e164]
    # Variantes nationales & formatées (spécialement adaptées FR 06 12 34 56 78 / 06.12.34.56.78)
    if country_iso == "FR" and len(national_digits) == 9:
        nat10 = "0" + national_digits
        pairs = [nat10[i:i + 2] for i in range(0, 10, 2)]
        variants.extend([
            " ".join(pairs),
            ".".join(pairs),
            "-".join(pairs),
            nat10,
            f"+33 {national_digits[0]} " + " ".join(national_digits[i:i + 2] for i in range(1, 9, 2)),
        ])
    elif country_iso in ("US", "CA") and len(national_digits) == 10:
        a, b, c = national_digits[:3], national_digits[3:6], national_digits[6:]
        variants.extend([
            f"({a}) {b}-{c}",
            f"{a}-{b}-{c}",
            f"{a}.{b}.{c}",
            national_digits,
        ])
    else:
        if national_digits:
            variants.append("0" + national_digits if not national_digits.startswith("0") else national_digits)

    unique_variants = []
    seen = set()
    for v in variants:
        if v and v not in seen:
            seen.add(v)
            unique_variants.append(v)

    bool_query = " OR ".join(f'"{v}"' for v in unique_variants[:4])
    return {
        "ok": True,
        "raw": raw,
        "e164": e164,
        "country_iso": country_iso,
        "dial_code": f"+{dial_code}",
        "national": ("0" + national_digits) if (country_iso == "FR" and len(national_digits) == 9) else national_digits,
        "search_variants": unique_variants,
        "boolean_query": bool_query,
    }


def parse_target_spec(target):
    """
    Compilateur d'Entropie (Spec 06) — Analyse automatiquement une saisie compacte ou un
    paragraphe brut multi-lignes (*Raw Dump Parser*), stratifie chaque fragment selon sa rareté
    (`tier:unique`, `tier:rare`, `tier:common`, `tier:characteristic`), calcule l'indice de
    résolvabilité `R_Q` (`chirurgical` / `cible` / `exploration`) et produit le plan d'exécution.
    100 % rétrocompatible avec les champs historiques (`kind`, `core_entity`, `sf_target`, `qualifiers`).
    """
    raw = (target or "").strip()
    unquoted = raw.strip('"\' ')
    is_raw_dump = ("\n" in raw) or (len(re.findall(r"\S+", unquoted)) > 12)
    norm = normalize_text(unquoted)

    # 0. Extraction des caractéristiques directives (`tier:characteristic`) :
    #    - exclusions négatives (`-homonyme`), opérateurs (`site:github.com`, `filetype:pdf`),
    #      contraintes temporelles (`2020..2026`, `avant 2021`, `depuis 2023`).
    exclusions = []
    operators = []
    temporal_constraints = []
    working = collapse_spaced_numbers(unquoted)  # « 68 000 » -> « 68000 »

    for m in re.finditer(r"(?:^|\s)((?:site|filetype|ext|inurl|intitle):[^\s\"']+)", working, flags=re.IGNORECASE):
        operators.append(m.group(1).strip())
    working = re.sub(r"(?:^|\s)(?:site|filetype|ext|inurl|intitle):[^\s\"']+", " ", working, flags=re.IGNORECASE)

    for m in re.finditer(r"(?:^|\s)-([a-zA-ZÀ-ÿ0-9._-]{2,40})(?=$|\s)", working):
        ex = normalize_text(m.group(1))
        if ex and ex not in exclusions:
            exclusions.append(ex)
    working = re.sub(r"(?:^|\s)-[a-zA-ZÀ-ÿ0-9._-]{2,40}(?=$|\s)", " ", working)

    for m in re.finditer(r"\b((?:19|20)\d{2})\.\.((?:19|20)\d{2})\b", working):
        temporal_constraints.append(f"{m.group(1)}..{m.group(2)}")
    working = re.sub(r"\b(?:19|20)\d{2}\.\.(?:19|20)\d{2}\b", " ", working)

    for m in re.finditer(r"\b(avant|depuis|apres|après)\s+((?:19|20)\d{2})\b", working, flags=re.IGNORECASE):
        temporal_constraints.append(f"{normalize_text(m.group(1))} {m.group(2)}")
    working = re.sub(r"\b(?:avant|depuis|apres|après)\s+(?:19|20)\d{2}\b", " ", working, flags=re.IGNORECASE)

    # 1. Extraction des Infos Uniques (`tier:unique`) : e-mails, URLs, IP, @handles, téléphones E.164, domaines, ORCID/SIREN
    urls_found = sorted({m.strip('.,;()[]"\'') for m in re.findall(r"https?://[^\s\"'<>]+", working, flags=re.IGNORECASE)})
    for u in urls_found:
        working = working.replace(u, " ")

    emails = sorted({m.lower() for m in EMAIL_RE.findall(working)})
    ips = sorted({m for m in re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", working)})
    handles = sorted({h.lstrip("@").rstrip(".,;:!?)]").lower() for h in HANDLE_RE.findall(" " + working + " ") if len(h.lstrip("@").rstrip(".,;:!?)]")) >= 2})
    orcids = sorted(set(re.findall(r"\b\d{4}-\d{4}-\d{4}-\d{3}[\dX]\b", working)))
    sirens = sorted(set(re.findall(r"\b(?:siren|siret)\s*[:#]?\s*(\d{9}(?:\d{5})?)\b", working, flags=re.IGNORECASE)))

    # Extraction des numéros de téléphone (normalisation E.164)
    phones_raw = []
    phones = []
    seen_e164 = set()
    for pm in _PHONE_CANDIDATE_RE.findall(working):
        pm_s = pm.strip()
        if IPV4_RE.fullmatch(pm_s) or pm_s in ips:
            continue
        digit_cnt = sum(c.isdigit() for c in pm_s)
        if digit_cnt < 9 or digit_cnt > 15:
            continue
        norm_p = normalize_phone_e164(pm_s)
        if norm_p.get("ok") and norm_p["e164"] not in seen_e164:
            seen_e164.add(norm_p["e164"])
            phones_raw.append(pm_s)
            phones.append(norm_p)

    domains = []
    for tok in re.split(r"\s+", working):
        t_clean = tok.strip('"\',;()[]')
        if "@" in t_clean or IPV4_RE.fullmatch(t_clean):
            continue
        if DOMAIN_RE.fullmatch(t_clean) and "." in t_clean and not t_clean.startswith("@"):
            domains.append(t_clean.lower())
    for u in urls_found:
        uh = extract_host(u)
        if uh and uh not in domains:
            domains.append(uh)
    domains = sorted(set(domains))

    # Retirer les entités techniques déjà capturées pour analyser le texte résiduel
    residual = working
    for em in emails:
        residual = re.sub(re.escape(em), " ", residual, flags=re.IGNORECASE)
    for ip in ips:
        residual = re.sub(re.escape(ip), " ", residual)
    for pr in phones_raw:
        residual = residual.replace(pr, " ")
    for h in handles:
        residual = re.sub(r"@" + re.escape(h), " ", residual, flags=re.IGNORECASE)
    for d in domains:
        residual = re.sub(re.escape(d), " ", residual, flags=re.IGNORECASE)
    for oid in orcids:
        residual = residual.replace(oid, " ")

    # En mode paragraphe brut, repérer les noms propres capitalisés (Prénom Nom) avant normalisation
    capitalized_names = []
    if is_raw_dump:
        for m in re.finditer(r"\b([A-ZÀ-Ý][a-zà-ÿ]{2,20})\s+([A-ZÀ-Ý][a-zà-ÿ]{2,24})\b", residual):
            pair_norm = normalize_text(f"{m.group(1)} {m.group(2)}")
            p1, p2 = pair_norm.split(" ", 1)
            if p1 not in _STOPWORDS_FR_EN and p2 not in _STOPWORDS_FR_EN and p1 not in KNOWN_LOCATIONS and p2 not in KNOWN_LOCATIONS:
                if p1 not in SINGLE_ROLES and p2 not in SINGLE_ROLES and pair_norm not in capitalized_names:
                    capitalized_names.append(pair_norm)

    res_norm = normalize_text(residual)

    # 2. Extraction des dates complètes, années & codes postaux (`tier:rare`)
    birth_dates = sorted(set(re.findall(r"\b\d{1,2}/\d{1,2}/(?:19|20)\d{2}\b", residual)))
    years = sorted(set(YEAR_RE.findall(res_norm)))
    for y in years:
        res_norm = re.sub(r"\b" + re.escape(y) + r"\b", " ", res_norm)

    postal_codes = sorted(set(POSTAL_RE.findall(res_norm)))
    for pc in postal_codes:
        res_norm = re.sub(r"\b" + re.escape(pc) + r"\b", " ", res_norm)

    # 3. Extraction des métiers / rôles, lieux & mots-clés d'art (`tier:common`)
    roles = []
    for phrase in sorted(MULTIWORD_ROLES, key=len, reverse=True):
        if re.search(r"\b" + re.escape(phrase) + r"\b", res_norm):
            roles.append(phrase)
            res_norm = re.sub(r"\b" + re.escape(phrase) + r"\b", " ", res_norm)

    res_tokens = [t for t in re.split(r"[^a-z0-9]+", res_norm) if len(t) >= 2]
    remaining_tokens = []
    locations = []
    art_hints = []
    all_art_kws = {kw: art_k for art_k, kws in ART_KEYWORDS.items() for kw in kws}
    type_hints = []

    for tok in res_tokens:
        if tok in SINGLE_ROLES:
            if tok not in roles:
                roles.append(tok)
        elif tok in KNOWN_LOCATIONS:
            if tok not in locations:
                locations.append(tok)
        elif tok in ("profil", "fuite", "cv", "pdf", "leak", "breach"):
            if tok not in type_hints:
                type_hints.append(tok)
        elif is_raw_dump and tok in _STOPWORDS_FR_EN:
            continue
        elif tok in all_art_kws and is_raw_dump:
            if tok not in art_hints:
                art_hints.append(tok)
        else:
            remaining_tokens.append(tok)

    # En mode Raw Dump, privilégier le premier couple capitalisé `Prénom Nom` comme noyau nominatif
    if is_raw_dump and capitalized_names:
        cn_tokens = capitalized_names[0].split()
        rem_other = [t for t in remaining_tokens if t not in cn_tokens]
        remaining_tokens = cn_tokens + rem_other

    # 4. Détermination du type principal (`kind`) et de l'identité noyau (`core_entity`)
    kind = "keyword"
    reg_domain = ""
    radical = ""
    email_domain = ""
    core_entity = unquoted
    context_keywords = []

    if EMAIL_RE.fullmatch(unquoted):
        kind = "email"
        email_domain = unquoted.split("@", 1)[1].lower()
        reg_domain = extract_registrable_domain(email_domain)
        radical = extract_domain_radical(reg_domain)
        core_entity = unquoted.lower()
    elif IPV4_RE.fullmatch(unquoted):
        kind = "ip"
        core_entity = unquoted
    elif phones and not remaining_tokens and not emails and not domains and not ips and not handles:
        kind = "phone"
        core_entity = phones[0]["e164"]
    elif " " not in unquoted and DOMAIN_RE.fullmatch(unquoted) and not unquoted.startswith("@"):
        kind = "domain"
        reg_domain = extract_registrable_domain(unquoted)
        radical = extract_domain_radical(reg_domain)
        core_entity = unquoted.lower()
    elif " " not in unquoted and re.fullmatch(r"@?[a-zA-Z0-9._-]{3,40}", unquoted):
        kind = "username"
        norm = norm.lstrip("@")
        unquoted = unquoted.lstrip("@")
        core_entity = unquoted
    else:
        # Cible composée, multi-termes ou paragraphe brut
        if len(remaining_tokens) >= 2:
            kind = "person"
            core_entity = " ".join(remaining_tokens[:2])
            context_keywords = remaining_tokens[2:8]
        elif emails:
            kind = "email"
            core_entity = emails[0]
            email_domain = core_entity.split("@", 1)[1]
            reg_domain = extract_registrable_domain(email_domain)
            radical = extract_domain_radical(reg_domain)
            context_keywords = remaining_tokens
        elif domains:
            kind = "domain"
            core_entity = domains[0]
            reg_domain = extract_registrable_domain(core_entity)
            radical = extract_domain_radical(reg_domain)
            context_keywords = remaining_tokens
        elif ips:
            kind = "ip"
            core_entity = ips[0]
            context_keywords = remaining_tokens
        elif handles:
            kind = "username"
            core_entity = handles[0]
            context_keywords = remaining_tokens
        elif phones:
            kind = "phone"
            core_entity = phones[0]["e164"]
            context_keywords = remaining_tokens
        elif len(remaining_tokens) == 1:
            core_entity = remaining_tokens[0]
            kind = "username" if (years or roles or locations) else "keyword"
        else:
            kind = "keyword"
            core_entity = " ".join((roles[:2] + locations[:2])) or unquoted[:80]

    # 5. Stratification d'Entropie (`tiered_tokens`) + Indice de Résolvabilité `R_Q` (Spec 06 §2.2–2.4)
    unique_items = []
    rare_items = []
    common_items = []
    char_items = []

    for em in emails:
        unique_items.append({"type": "email", "value": em, "tier": "tier:unique", "score": 1.0})
    for ph in phones:
        unique_items.append({"type": "phone", "value": ph["e164"], "tier": "tier:unique", "score": 0.98})
    for ip in ips:
        unique_items.append({"type": "ip", "value": ip, "tier": "tier:unique", "score": 0.98})
    for d in domains:
        unique_items.append({"type": "domain", "value": d, "tier": "tier:unique", "score": 0.96})
    for h in handles:
        unique_items.append({"type": "username", "value": f"@{h}", "tier": "tier:unique", "score": 0.95})
    for oid in orcids:
        unique_items.append({"type": "orcid", "value": oid, "tier": "tier:unique", "score": 1.0})
    for sr in sirens:
        unique_items.append({"type": "siren", "value": sr, "tier": "tier:unique", "score": 0.99})

    if kind == "person" and core_entity:
        rare_items.append({"type": "person", "value": core_entity, "tier": "tier:rare", "score": 0.80})
    elif kind == "username" and core_entity and not handles:
        rare_items.append({"type": "username", "value": core_entity, "tier": "tier:rare", "score": 0.78})
    for bd in birth_dates:
        rare_items.append({"type": "birth_date", "value": bd, "tier": "tier:rare", "score": 0.85})
    for y in years:
        rare_items.append({"type": "year", "value": y, "tier": "tier:rare", "score": 0.72})
    for pc in postal_codes:
        rare_items.append({"type": "postal_code", "value": pc, "tier": "tier:rare", "score": 0.75})

    for role in roles:
        common_items.append({"type": "role", "value": role, "tier": "tier:common", "score": 0.35})
    for loc in locations:
        common_items.append({"type": "location", "value": loc, "tier": "tier:common", "score": 0.30})
    for ah in art_hints:
        common_items.append({"type": "art_hint", "value": ah, "tier": "tier:common", "score": 0.25})

    for ex in exclusions:
        char_items.append({"type": "exclusion", "value": f"-{ex}", "tier": "tier:characteristic", "score": 0.50})
    for op in operators:
        char_items.append({"type": "operator", "value": op, "tier": "tier:characteristic", "score": 0.50})
    for tc in temporal_constraints:
        char_items.append({"type": "temporal", "value": tc, "tier": "tier:characteristic", "score": 0.50})
    for th in type_hints:
        char_items.append({"type": "type_hint", "value": th, "tier": "tier:characteristic", "score": 0.40})

    # Plafonnement anti-explosion combinatoire (5 Unique, 4 Rare, 5 Commun)
    unique_items = unique_items[:5]
    rare_items = rare_items[:4]
    common_items = common_items[:5]

    n_u = len(unique_items)
    n_r = len(rare_items)
    n_c = len(common_items)
    r_q = round(min(1.0, (1.0 if n_u >= 1 else 0.0) + 0.45 * n_r + 0.15 * min(n_c, 3)), 4)
    if r_q >= 0.85:
        exec_mode = "chirurgical"
    elif r_q >= 0.55:
        exec_mode = "cible"
    else:
        exec_mode = "exploration"

    connectors_to_run = ["searxng"]
    if n_u >= 1 or n_r >= 1:
        connectors_to_run.append("spiderfoot")
    if emails or handles or kind == "username":
        connectors_to_run.append("socmint")
    if domains or kind == "domain":
        connectors_to_run.append("webcheck")
    if emails or domains or handles or kind in ("person", "username"):
        connectors_to_run.append("deep_sources")

    # 6. Construction de la liste structurée des qualificateurs pondérés (rétrocompatibilité)
    qualifiers = []
    seen_q = set()

    def _add_qual(qtype, val, weight):
        v_norm = normalize_text(val)
        if not v_norm or v_norm == normalize_text(core_entity) or v_norm in seen_q:
            return
        seen_q.add(v_norm)
        qualifiers.append({"type": qtype, "value": val, "norm": v_norm, "weight": weight})

    for em in emails:
        _add_qual("email", em, 1.0)
    for ph in phones:
        _add_qual("phone", ph["e164"], 0.95)
    for d in domains:
        _add_qual("domain", d, 1.0)
    for ip in ips:
        _add_qual("ip", ip, 1.0)
    for h in handles:
        _add_qual("username", h, 0.95)
    for loc in locations:
        _add_qual("location", loc, 0.90)
    for role in roles:
        _add_qual("role", role, 0.85)
    for y in years:
        _add_qual("year", y, 0.80)
    for pc in postal_codes:
        _add_qual("postal_code", pc, 0.80)
    for kw in context_keywords:
        _add_qual("keyword", kw, 0.70)

    tokens = [t for t in re.split(r"[^a-z0-9]+", norm) if len(t) >= 2]
    core_norm = normalize_text(core_entity)
    core_tokens = [t for t in re.split(r"[^a-z0-9]+", core_norm) if len(t) >= 2]

    core_slugs = set()
    if core_tokens:
        core_slugs = {
            s for s in (
                "-".join(core_tokens),
                "_".join(core_tokens),
                ".".join(core_tokens),
                "".join(core_tokens),
                core_norm,
            )
            if len(s) >= 3
        }

    all_slugs = set(core_slugs)
    if tokens:
        all_slugs.update({
            s for s in ("-".join(tokens), "_".join(tokens), ".".join(tokens), "".join(tokens), norm)
            if len(s) >= 3
        })

    sf_target = core_entity
    if kind == "person" and " " in core_entity:
        sf_target = f'"{core_entity}"'

    return {
        "raw": raw,
        "clean": unquoted,
        "norm": norm,
        "kind": kind,
        "is_raw_dump": is_raw_dump,
        "core_entity": core_entity,
        "core_norm": core_norm,
        "core_phrase": core_norm if (kind == "person" and len(core_tokens) >= 2) else "",
        "core_tokens": core_tokens,
        "core_slugs": sorted(core_slugs),
        "sf_target": sf_target,
        "registrable_domain": reg_domain,
        "radical": radical,
        "email_domain": email_domain,
        "tokens": tokens,
        "slugs": sorted(all_slugs),
        "emails": emails,
        "phones": phones,
        "domains": domains,
        "ips": ips,
        "usernames": handles,
        "years": years,
        "postal_codes": postal_codes,
        "roles": roles,
        "locations": locations,
        "context_keywords": context_keywords,
        "context_tokens": [q["norm"] for q in qualifiers],
        "qualifiers": qualifiers,
        "exclusions": exclusions,
        "operators": operators,
        "temporal_constraints": temporal_constraints,
        "tiered_tokens": {
            "unique": unique_items,
            "rare": rare_items,
            "common": common_items,
            "characteristics": char_items,
        },
        "resolvability": {
            "score": r_q,
            "mode": exec_mode,
        },
        "execution_plan": {
            "mode": exec_mode,
            "connectors_to_run": connectors_to_run,
        },
    }


def normalize_source_tag(source):
    """Mappe un champ `source` vers un tag normalisé `src:*`."""
    s = (source or "searxng").strip().lower()
    if "autopivot" in s:
        return "src:autopivot"
    if "spiderfoot" in s or s == "sf":
        return "src:spiderfoot"
    if "socmint" in s or "maigret" in s or "holehe" in s:
        return "src:socmint"
    if "webcheck" in s:
        return "src:webcheck"
    if "forensics" in s or "exif" in s:
        return "src:forensics"
    if "tor" in s or "onion" in s or "darkweb" in s:
        return "src:tor_onion"
    if "ahmia" in s:
        return "src:ahmia"
    if "telegram" in s:
        return "src:telegram"
    if "pgp" in s or "hkp" in s:
        return "src:pgp_hkp"
    if "crtsh" in s or "crt.sh" in s:
        return "src:crtsh"
    if "wayback" in s:
        return "src:wayback"
    if "github" in s or "gitlab" in s or "git_keys" in s:
        return "src:github"
    if "paste" in s or "gist" in s:
        return "src:paste"
    return "src:searxng"


def parse_tags_field(tags_raw):
    """Accepte une chaîne CSV/espace ou un itérable et retourne une liste triée unique."""
    if not tags_raw:
        return []
    if isinstance(tags_raw, (list, tuple, set)):
        items = [str(t).strip() for t in tags_raw if str(t).strip()]
    else:
        # Supporte les séparateurs virgule et espace tout en conservant `namespace:val`
        items = [t.strip() for t in re.split(r"[,\s]+", str(tags_raw)) if t.strip()]
    return sorted(set(items))


def serialize_tags(tags_iter):
    """Sérialise les tags de manière compacte et compatible (CSV trié)."""
    return ",".join(parse_tags_field(tags_iter))


# ==============================================================================
# Classification Bi-Axiale Déterministe (Axe 1 type:* & Axe 2 domain:*)
# ==============================================================================
def _detect_type_and_category(title, value, url, snippet, sf_type, source):
    """Détermine `(legacy_category, primary_type_tag, extra_type_tags)`."""
    sf_u = (sf_type or "").upper()
    url_l = (url or "").lower()
    val_s = str(value or "").strip()
    val_l = val_s.lower()
    blob = f"{title} {value} {url} {snippet}".lower()
    host = extract_host(url_l)
    path = urllib.parse.urlparse(url_l).path if url_l else ""
    extra = []

    # 1. Règles prioritaires SpiderFoot
    if sf_u:
        if any(k in sf_u for k in ("LEAK", "BREACH", "PASSWORD", "COMPROMISED", "DARKNET")):
            return "leak", "type:credential_leak", extra
        if any(k in sf_u for k in ("VULN", "CVE", "EXPLOIT", "MALICIOUS", "BLACKLIST", "DEFACED")):
            return "leak", "type:vulnerability", extra
        if "PASTE" in sf_u:
            return "leak", "type:paste", extra
        if "PGP" in sf_u:
            return "contact", "type:pgp_key", extra
        if "EMAIL" in sf_u:
            return "contact", "type:email", extra
        if "PHONE" in sf_u:
            return "contact", "type:phone", extra
        if "PHYSICAL_ADDRESS" in sf_u or "GEOINFO" in sf_u:
            return "contact", "type:postal_address", extra
        if "HUMAN_NAME" in sf_u:
            return "identity", "type:person_name", extra
        if "USERNAME" in sf_u:
            return "identity", "type:username", extra
        if any(k in sf_u for k in ("SOCIAL", "ACCOUNT_EXTERNAL", "AFFILIATE_WEB")):
            return "identity", "type:social_profile", extra
        if "SSL" in sf_u or "CERT" in sf_u:
            return "infra", "type:tls_cert", extra
        if "TCP_PORT" in sf_u or "UDP_PORT" in sf_u or "PORT" in sf_u:
            return "infra", "type:open_port", extra
        if "BGP" in sf_u or "ASN" in sf_u or "NETBLOCK" in sf_u:
            return "infra", "type:asn", extra
        if "IPV6" in sf_u:
            return "infra", "type:ip_v6", extra
        if "IP_ADDRESS" in sf_u:
            return "infra", "type:ip_v4", extra
        if "DNS" in sf_u:
            return "infra", "type:dns_record", extra
        if "WEBSERVER" in sf_u or "HTTP_HEADER" in sf_u:
            return "infra", "type:http_header", extra
        if "INTERNET_NAME" in sf_u:
            reg = extract_registrable_domain(val_l)
            t_tag = "type:subdomain" if (val_l and reg and val_l != reg and "." in val_l) else "type:domain"
            return "infra", t_tag, extra
        if "DOMAIN" in sf_u:
            return "infra", "type:domain", extra
        if "PUBLIC_CODE_REPO" in sf_u:
            return "document", "type:source_code", extra
        if any(k in sf_u for k in ("INTERESTING_FILE", "LINKED_URL_INTERNAL")):
            return "document", _doc_type_from_path(path, blob), extra

    # 2. Sources spécialisées (Web-Check, SOCMINT, Forensics)
    src_l = (source or "").lower()
    if "webcheck" in src_l:
        if "tls san" in blob or "certificat" in blob or "x.509" in blob:
            return "infra", "type:tls_cert", ["type:subdomain"] if "." in val_l else []
        if "analytics" in blob or ANALYTICS_RE.search(val_s):
            return "infra", "type:analytics_id", extra
        if "empreinte technique" in blob or "server=" in blob or "x-powered-by" in blob:
            return "infra", "type:tech_stack", ["type:http_header"]
        if "security.txt" in blob and EMAIL_RE.search(val_s):
            return "contact", "type:email", extra
    if "socmint" in src_l or "maigret" in src_l or "holehe" in src_l or "github-api" in src_l:
        if "holehe" in src_l and EMAIL_RE.search(val_s):
            return "identity", "type:social_profile", ["type:email"]
        return "identity", "type:social_profile", ["type:username"]
    if "forensics" in src_l:
        if "gps" in blob:
            return "infra", "type:image_exif", extra
        if "auteur/créateur" in blob or "author" in blob:
            return "identity", "type:person_name", extra
        if EMAIL_RE.fullmatch(val_s):
            return "contact", "type:email", extra
        return "document", _doc_type_from_path(path, blob), extra

    # 2b. Services .onion (Dark Web) & Clés SSH publiques
    if host.endswith(".onion") or ".onion" in val_l or "tor_onion" in src_l or "ahmia" in src_l:
        return "web", "type:onion_service", extra
    if "ssh-" in val_l or "ssh_key" in blob or "clé ssh" in blob or "git_keys" in src_l:
        return "contact", "type:ssh_key", extra

    # 3. Détection par risques & expositions
    if SECRET_RE.search(f"{title} {value} {snippet}"):
        return "leak", "type:secret_token", extra
    if any(h in host for h in PASTE_HOSTS):
        return "leak", "type:paste", extra
    if CVE_RE.search(blob):
        return "leak", "type:vulnerability", extra
    if any(k in blob for k in LEAK_KEYWORDS):
        if any(k in blob for k in ("vuln", "exploit", "cve-", "index of /")):
            return "leak", "type:vulnerability", extra
        return "leak", "type:credential_leak", extra

    # 4. Documents & Médias par extension / dork
    doc_type = _doc_type_from_path(path, blob, strict=True)
    if doc_type:
        return "document", doc_type, extra

    # 5. Contacts (E-mail, PGP, Téléphone)
    if "pgp" in blob and ("key" in blob or "clé" in blob or "-----begin pgp" in blob):
        return "contact", "type:pgp_key", extra
    if EMAIL_RE.search(str(value or title)):
        return "contact", "type:email", extra
    if not url_l and PHONE_RE.fullmatch(val_s) and sum(c.isdigit() for c in val_s) >= 8:
        return "contact", "type:phone", extra

    # 6. Réseau & Infrastructure
    if IPV4_RE.fullmatch(val_s):
        return "infra", "type:ip_v4", extra
    if ":" in val_s and IPV6_RE.fullmatch(val_s) and val_s.count(":") >= 2:
        return "infra", "type:ip_v6", extra
    if ASN_RE.search(val_s) and len(val_s) <= 40:
        return "infra", "type:asn", extra
    if ANALYTICS_RE.search(val_s):
        return "infra", "type:analytics_id", extra
    if "/api/" in path or path.startswith("/api") or host.startswith("api."):
        return "web", "type:api_endpoint", extra

    # 7. Identité & Social / Code
    if any(h in host for h in SOCIAL_HOSTS):
        return "identity", "type:social_profile", extra
    if any(h in host for h in CODE_DEVOPS_HOSTS):
        if any(seg in path for seg in ("/blob/", "/tree/", "/commit/", "/raw/")):
            return "document", "type:source_code", extra
        return "identity", "type:social_profile", ["type:username"]

    # 8. Domaine nu sans URL
    if not url_l and DOMAIN_RE.fullmatch(val_s):
        reg = extract_registrable_domain(val_l)
        return "infra", ("type:subdomain" if reg and val_l != reg else "type:domain"), extra

    # 9. Défaut : page web
    return "web", "type:web_page", extra


def _doc_type_from_path(path, blob, strict=False):
    p = (path or "").lower()
    if any(p.endswith(e) for e in PDF_EXTS) or "filetype:pdf" in blob:
        return "type:document_pdf"
    if any(p.endswith(e) for e in OFFICE_EXTS) or any(f"filetype:{e[1:]}" in blob for e in (".doc", ".docx", ".ppt", ".pptx")):
        return "type:document_office"
    if any(p.endswith(e) for e in SPREADSHEET_EXTS) or any(f"filetype:{e[1:]}" in blob for e in (".xls", ".xlsx", ".csv")):
        return "type:spreadsheet"
    if any(p.endswith(e) for e in IMAGE_EXTS):
        return "type:image_exif"
    if any(p.endswith(e) for e in ARCHIVE_EXTS):
        return "type:archive_file"
    if any(p.endswith(e) for e in CODE_EXTS):
        return "type:source_code"
    if not strict:
        return "type:document_pdf"
    return None


def _detect_domain_tag(primary_type, title, value, url, snippet, source, target_spec=None):
    """Détermine le tag principal de l'Axe 2 (`domain:*`) et les tags `domain:*` secondaires."""
    url_l = (url or "").lower()
    host = extract_host(url_l)
    path = urllib.parse.urlparse(url_l).path if url_l else ""
    blob = f"{title} {value} {url} {snippet}".lower()
    src_l = (source or "").lower()
    secondary = []

    # 0. Dark Web & Tor (.onion)
    if primary_type == "type:onion_service" or host.endswith(".onion") or "tor_onion" in src_l or "ahmia" in src_l or "darkweb" in src_l:
        return "domain:darkweb", secondary

    # 1. Sécurité & Expositions
    if primary_type in ("type:credential_leak", "type:paste", "type:vulnerability", "type:secret_token"):
        return "domain:security_exposure", secondary
    if "security.txt" in blob or "index of /" in blob:
        return "domain:security_exposure", secondary

    # 2. Code & DevOps
    if primary_type in ("type:source_code", "type:api_endpoint", "type:ssh_key") or any(h in host for h in CODE_DEVOPS_HOSTS):
        return "domain:code_devops", secondary

    # 3. Documents & Métadonnées
    if primary_type in ("type:document_pdf", "type:document_office", "type:spreadsheet", "type:image_exif", "type:archive_file") or "forensics" in src_l:
        if primary_type == "type:person_name":
            return "domain:identity_civil", ["domain:documentary_meta"]
        return "domain:documentary_meta", secondary

    # 4. Juridique & WHOIS / Corporate
    if (
        any(h in host for h in LEGAL_CORPORATE_HOSTS)
        or any(m in path for m in LEGAL_URL_MARKERS)
        or any(k in blob for k in ("whois", "rdap", "siren", "siret", "mentions légales", "registre du commerce", "rcs "))
    ):
        return "domain:corporate_legal", secondary

    # 5. Réseaux Sociaux
    if primary_type == "type:social_profile" or any(h in host for h in SOCIAL_HOSTS) or "socmint" in src_l:
        return "domain:social_network", secondary

    # 6. Infrastructure Réseau & DNS
    if primary_type in (
        "type:domain", "type:subdomain", "type:ip_v4", "type:ip_v6",
        "type:asn", "type:dns_record", "type:open_port", "type:tls_cert",
        "type:http_header", "type:tech_stack", "type:analytics_id",
    ):
        return "domain:network_infra", secondary

    # 7. Identité civile / Biographie
    if primary_type in ("type:person_name", "type:username", "type:bio_text", "type:avatar"):
        return "domain:identity_civil", secondary
    if target_spec and target_spec.get("kind") == "person":
        if any(k in blob for k in ("wikipedia", "biographie", "biography", "cv", "parcours", "directeur", "fondateur", "dirigeant")):
            return "domain:identity_civil", secondary

    # 8. Contact -> raccorder à corporate_legal ou web_presence / identity_civil
    if primary_type in ("type:email", "type:phone", "type:pgp_key", "type:postal_address"):
        if target_spec and target_spec.get("kind") == "person":
            return "domain:identity_civil", secondary
        return "domain:corporate_legal", secondary

    # 9. Défaut : Présence Web
    return "domain:web_presence", secondary


# ==============================================================================
# Score d'Ancrage Lexical et Structurel (Section 3.1)
# ==============================================================================
def _match_qualifiers(combined_norm, qualifiers):
    """
    Évalue quels qualificateurs structurés (année, métier, lieu, e-mail, mot-clé...)
    corroborent un résultat donné. Retourne `(matched_values, weight_sum)`.
    """
    matched = []
    weight_sum = 0.0
    for q in qualifiers or ():
        qn = q.get("norm", "")
        if not qn:
            continue
        if qn in combined_norm:
            matched.append(q["value"])
            weight_sum += float(q.get("weight", 0.75))
        elif " " in qn:
            # Correspondance partielle sur un métier composé (ex: "developpeur" pour "developpeur web")
            sub_toks = [t for t in qn.split() if len(t) >= 4]
            if sub_toks and any(st in combined_norm for st in sub_toks):
                matched.append(q["value"])
                weight_sum += float(q.get("weight", 0.75)) * 0.6
    return matched, round(weight_sum, 4)


def compute_anchor_details(finding, target_spec):
    """
    Calcule S_anchor ∈ [0.05, 1.00], les tags `qual:*` associés et `matched_qualifiers`
    pour classer les résultats du plus probablement pertinent au moins pertinent.
    """
    if not target_spec or not target_spec.get("norm"):
        return {"score": 0.65, "qual_tags": [], "matched_qualifiers": [], "core_matched": False}

    kind = target_spec["kind"]
    t_norm = target_spec["norm"]
    core_norm = target_spec.get("core_norm") or t_norm
    t_reg = target_spec.get("registrable_domain", "")
    t_rad = target_spec.get("radical", "")
    t_tokens = target_spec.get("tokens") or []
    core_tokens = target_spec.get("core_tokens") or t_tokens
    t_slugs = target_spec.get("slugs") or []
    core_slugs = target_spec.get("core_slugs") or t_slugs
    qualifiers = target_spec.get("qualifiers") or []

    url = str(finding.get("url") or "")
    title = str(finding.get("title") or "")
    value = str(finding.get("value") or "")
    snippet = str(finding.get("snippet") or "")
    source = str(finding.get("source") or "").lower()
    sf_type = str(finding.get("sf_type") or "").upper()
    data_type = str(finding.get("data_type") or "")

    host = extract_host(url)
    val_host = extract_host(value) if ("." in value and " " not in value and "@" not in value) else ""
    url_norm = normalize_text(url)
    title_norm = normalize_text(title)
    value_norm = normalize_text(value)
    snippet_norm = normalize_text(snippet)
    combined = f"{title_norm} {snippet_norm} {url_norm} {value_norm}"

    matched_quals, qual_weight = _match_qualifiers(combined, qualifiers)
    qual = []

    # 1. Cible de type Domaine (exemple.fr)
    if kind == "domain":
        target_host = extract_host(target_spec.get("core_entity") or target_spec["clean"])
        if host and (host == target_host or host.endswith("." + target_host) or (t_reg and (host == t_reg or host.endswith("." + t_reg)))):
            qual.append("qual:exact_anchor")
            return {"score": 1.00, "qual_tags": qual, "matched_qualifiers": matched_quals, "core_matched": True}
        if val_host and (val_host == target_host or val_host.endswith("." + target_host) or (t_reg and (val_host == t_reg or val_host.endswith("." + t_reg)))):
            qual.append("qual:exact_anchor")
            return {"score": 1.00, "qual_tags": qual, "matched_qualifiers": matched_quals, "core_matched": True}

        is_tech_proof = (
            "webcheck" in source
            or "spiderfoot" in source
            or data_type in ("type:tls_cert", "type:dns_record", "type:http_header", "type:tech_stack", "type:analytics_id")
            or any(k in sf_type for k in ("SSL", "DNS", "DOMAIN", "INTERNET_NAME", "WHOIS"))
        )
        if is_tech_proof and (core_norm in value_norm or core_norm in title_norm or core_norm in snippet_norm or (t_reg and t_reg in snippet_norm)):
            qual.append("qual:exact_anchor")
            return {"score": 0.90, "qual_tags": qual, "matched_qualifiers": matched_quals, "core_matched": True}

        if core_norm in title_norm or core_norm in snippet_norm or core_norm in value_norm or (t_reg and (t_reg in title_norm or t_reg in snippet_norm)):
            qual.append("qual:phrase_match")
            boost = min(0.22, qual_weight * 0.12)
            return {"score": round(min(0.95, 0.65 + boost), 4), "qual_tags": qual, "matched_qualifiers": matched_quals, "core_matched": True}

        if t_rad and len(t_rad) >= 3:
            if t_rad in url_norm or t_rad in title_norm or t_rad in snippet_norm:
                qual.append("qual:partial_match")
                return {"score": 0.25, "qual_tags": qual, "matched_qualifiers": matched_quals, "core_matched": False}

        return {"score": 0.15, "qual_tags": ["qual:partial_match"], "matched_qualifiers": matched_quals, "core_matched": False}

    # 2. Cible de type E-mail ou Adresse IP
    if kind in ("email", "ip"):
        if core_norm in value_norm or core_norm in title_norm or core_norm in snippet_norm or core_norm in url_norm:
            qual.append("qual:exact_anchor")
            return {"score": 1.00, "qual_tags": qual, "matched_qualifiers": matched_quals, "core_matched": True}
        if kind == "email":
            em_dom = target_spec.get("email_domain", "")
            if em_dom and (host == em_dom or host.endswith("." + em_dom) or em_dom in title_norm):
                qual.append("qual:phrase_match")
                return {"score": 0.65, "qual_tags": qual, "matched_qualifiers": matched_quals, "core_matched": False}
            local_part = core_norm.split("@", 1)[0]
            if len(local_part) >= 4 and (local_part in title_norm or local_part in url_norm):
                qual.append("qual:partial_match")
                return {"score": 0.40, "qual_tags": qual, "matched_qualifiers": matched_quals, "core_matched": False}
        return {"score": 0.15, "qual_tags": ["qual:partial_match"], "matched_qualifiers": matched_quals, "core_matched": False}

    # 3. Cible de type Personne ou Pseudonyme (simple ou composée multi-termes)
    if kind in ("person", "username"):
        url_path_norm = normalize_text(urllib.parse.urlparse(url).path) if url else ""
        is_profile_host = any(h in host for h in SOCIAL_HOSTS) or any(h in host for h in CODE_DEVOPS_HOSTS) or "socmint" in source

        # Variantes d'ordre du nom (Nom Prénom <-> Prénom Nom) + slugs des deux ordres :
        # une page « Guillaume Anguenot » doit reconnaître le noyau « anguenot guillaume » et inversement.
        core_phrases = {core_norm}
        core_slugs_ext = set(core_slugs)
        if len(core_tokens) >= 2:
            core_phrases.add(" ".join(reversed(core_tokens)))
        for ph in list(core_phrases):
            ph_toks = [t for t in re.split(r"[^a-z0-9]+", ph) if len(t) >= 2]
            if ph_toks:
                core_slugs_ext.update({
                    s for s in ("-".join(ph_toks), "_".join(ph_toks), ".".join(ph_toks), "".join(ph_toks))
                    if len(s) >= 3
                })

        # Correspondance sur l'identité noyau (ex: "guillaume anguenot") — phrase complète ou slug complet
        core_in_slug = is_profile_host and any(sl in url_path_norm or sl in value_norm for sl in core_slugs_ext if len(sl) >= 4)
        core_in_title = any(ph in title_norm for ph in core_phrases) or any(sl in title_norm for sl in core_slugs_ext if len(sl) >= 4)
        core_in_snippet = any(ph in snippet_norm or ph in url_norm for ph in core_phrases) or any(sl in snippet_norm for sl in core_slugs_ext if len(sl) >= 5)
        full_in_title = (t_norm != core_norm) and (t_norm in title_norm)

        has_qualifiers = len(qualifiers) > 0
        n_q = len(matched_quals)

        if full_in_title or (kind == "username" and core_norm == value_norm):
            qual.extend(["qual:phrase_match", "qual:exact_anchor"])
            score = min(1.00, 0.94 + min(0.06, qual_weight * 0.03))
            return {"score": round(score, 4), "qual_tags": sorted(set(qual)), "matched_qualifiers": matched_quals, "core_matched": True}

        if core_in_slug or core_in_title:
            qual.append("qual:phrase_match")
            if not has_qualifiers:
                # Requête simple ("Prénom Nom") sans qualificateur additionnel
                if core_in_slug:
                    qual.append("qual:exact_anchor")
                return {"score": 0.92, "qual_tags": sorted(set(qual)), "matched_qualifiers": matched_quals, "core_matched": True}
            # Requête enrichie de qualificateurs (année, métier, ville...)
            if n_q >= 2:
                qual.extend(["qual:exact_anchor", "qual:context_match"])
                score = min(0.99, 0.94 + min(0.05, (qual_weight - 1.0) * 0.03))
                return {"score": round(score, 4), "qual_tags": sorted(set(qual)), "matched_qualifiers": matched_quals, "core_matched": True}
            if n_q == 1:
                qual.extend(["qual:exact_anchor", "qual:context_match"])
                score = min(0.94, 0.89 + min(0.05, qual_weight * 0.04))
                return {"score": round(score, 4), "qual_tags": sorted(set(qual)), "matched_qualifiers": matched_quals, "core_matched": True}
            # Nom exact dans le titre/slug mais 0 qualificateur confirmé -> Homonyme probable
            return {"score": 0.74 if core_in_slug else 0.70, "qual_tags": qual, "matched_qualifiers": [], "core_matched": True}

        if core_in_snippet:
            qual.append("qual:phrase_match")
            if has_qualifiers and n_q >= 1:
                qual.append("qual:context_match")
                # Anti-faux-positifs : un match en snippet seul reste sous le seuil `family:direct`
                # (0.85) — seul un titre/slug (ou le graphe) peut confirmer la cible directe.
                score = min(0.84, 0.80 + min(0.04, qual_weight * 0.02))
                return {"score": round(score, 4), "qual_tags": sorted(set(qual)), "matched_qualifiers": matched_quals, "core_matched": True}
            return {"score": 0.62, "qual_tags": qual, "matched_qualifiers": matched_quals, "core_matched": True}

        # Mots du noyau présents de manière disjointe
        if core_tokens:
            matched_core = sum(1 for tok in core_tokens if tok in combined)
            if matched_core == len(core_tokens):
                qual.append("qual:partial_match")
                score = 0.20 + (min(0.28, qual_weight * 0.12) if n_q >= 1 else 0.0)
                return {"score": round(score, 4), "qual_tags": qual, "matched_qualifiers": matched_quals, "core_matched": False}
            if matched_core > 0:
                qual.append("qual:partial_match")
                score = 0.12 + (min(0.18, qual_weight * 0.08) if n_q >= 1 else 0.0)
                return {"score": round(score, 4), "qual_tags": qual, "matched_qualifiers": matched_quals, "core_matched": False}

        # Uniquement des qualificateurs sans l'identité noyau -> bruit contextuel
        if n_q >= 1:
            return {"score": round(min(0.24, 0.10 + qual_weight * 0.05), 4), "qual_tags": ["qual:partial_match"], "matched_qualifiers": matched_quals, "core_matched": False}
        return {"score": 0.10, "qual_tags": ["qual:partial_match"], "matched_qualifiers": [], "core_matched": False}

    # 4. Cible mot-clé générique
    if t_norm in title_norm or t_norm in value_norm:
        qual.append("qual:phrase_match")
        return {"score": 0.90, "qual_tags": qual, "matched_qualifiers": matched_quals, "core_matched": True}
    if t_norm in snippet_norm or t_norm in url_norm:
        qual.append("qual:phrase_match")
        return {"score": 0.65, "qual_tags": qual, "matched_qualifiers": matched_quals, "core_matched": True}
    if t_tokens and all(tok in f"{title_norm} {snippet_norm}" for tok in t_tokens):
        qual.append("qual:partial_match")
        return {"score": 0.30, "qual_tags": qual, "matched_qualifiers": matched_quals, "core_matched": False}
    return {"score": 0.15, "qual_tags": ["qual:partial_match"], "matched_qualifiers": matched_quals, "core_matched": False}


def compute_anchor_score(finding, target_spec):
    """Wrapper rétrocompatible retournant `(S_anchor, qual_tags)`."""
    details = compute_anchor_details(finding, target_spec)
    return details["score"], details["qual_tags"]


def assign_family(anchor_score, graph_score=0.0):
    """Affecte la famille de pertinence P0 selon Section 3.3."""
    if anchor_score >= 0.85:
        return "family:direct"
    if graph_score >= 0.60:
        return "family:ecosystem"
    if anchor_score >= 0.55:
        return "family:homonym"
    return "family:noise"


# ==============================================================================
# Spec 06 §4 — Détecteurs déterministes Art (`art:*`), Temps (`era:*`, `vitality:*`),
# Caractéristiques (`char:*`) et Strate de Rareté (`tier:*`)
# ==============================================================================
def detect_art_domain(title="", value="", url="", snippet="", source=""):
    """Classe une découverte selon sa sphère d'activité (`art:*`)."""
    host = extract_host(url)
    reg = extract_registrable_domain(host)
    for plat, art_tag in PLATFORM_TO_ART.items():
        if host == plat or host.endswith("." + plat) or reg == plat:
            return art_tag

    src_l = (source or "").lower()
    if "orcid" in src_l:
        return "art:science_academique"
    if "opendata" in src_l or "entreprises" in src_l:
        return "art:business_juridique"
    if "github" in src_l or "gitlab" in src_l or "git_keys" in src_l:
        return "art:ingenierie_code"

    blob = normalize_text(f"{title} {value} {snippet}")
    best_art = "art:general"
    best_hits = 0
    for art_tag, kws in ART_KEYWORDS.items():
        hits = sum(1 for kw in kws if re.search(r"\b" + re.escape(kw) + r"\b", blob))
        if hits > best_hits:
            best_hits = hits
            best_art = art_tag
    return best_art


def _parse_simple_utc(raw):
    s = str(raw or "").strip()
    if not s:
        return None
    if re.fullmatch(r"\d{14}", s):
        try:
            return datetime.strptime(s, "%Y%m%d%H%M%S").replace(tzinfo=timezone.utc)
        except ValueError:
            return None
    if re.fullmatch(r"(?:19|20)\d{2}", s):
        return datetime(int(s), 1, 1, tzinfo=timezone.utc)
    iso = s[:-1] + "+00:00" if s.endswith("Z") else s
    try:
        dt = datetime.fromisoformat(iso)
        return dt.astimezone(timezone.utc) if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def detect_temporal_tags(created_at_ext="", updated_at_ext="", closed_at_ext="", source="", now_dt=None):
    """Retourne `(era_tag, vitality_tag, ref_year)` à partir des horodatages de cycle de vie."""
    now = now_dt or datetime.now(timezone.utc)
    dt_c = _parse_simple_utc(created_at_ext)
    dt_u = _parse_simple_utc(updated_at_ext)
    dt_x = _parse_simple_utc(closed_at_ext)
    src_l = (source or "").lower()

    ref_dt = dt_u or dt_x or dt_c
    ref_year = str(ref_dt.year) if ref_dt else ""

    # Vitalité
    if dt_x is not None or "wayback" in src_l:
        vitality = "vitality:clos_archive"
    elif dt_u is not None:
        age_days = max(0.0, (now - dt_u).total_seconds() / 86400.0)
        if age_days <= 90.0:
            vitality = "vitality:actif_recent"
        elif age_days > 365.0:
            vitality = "vitality:dormant"
        else:
            vitality = "vitality:actif_recent"
    elif dt_c is not None:
        age_days = max(0.0, (now - dt_c).total_seconds() / 86400.0)
        vitality = "vitality:actif_recent" if age_days <= 365.0 else "vitality:dormant"
    else:
        vitality = "vitality:date_inconnue"

    # Ère temporelle
    if ref_dt is None:
        era = "era:archive_ancienne" if "wayback" in src_l else "era:date_inconnue"
    else:
        age_years = max(0.0, (now - ref_dt).total_seconds() / (86400.0 * 365.25))
        if "wayback" in src_l and age_years > 5.0:
            era = "era:archive_ancienne"
        elif age_years <= 1.0:
            era = "era:courant"
        elif age_years <= 3.0:
            era = "era:recent_1_3_ans"
        elif age_years <= 7.0:
            era = "era:historique_3_7_ans"
        else:
            era = "era:archive_ancienne"

    return era, vitality, ref_year


def detect_finding_specificity(data_type="", value="", url="", external_uid=""):
    """Détermine `(specificity_tier, specificity_score)` pour une découverte stockée."""
    dt = str(data_type or "")
    val = str(value or "").strip()
    if external_uid or dt in (
        "type:email", "type:phone", "type:ip_v4", "type:ip_v6", "type:ssh_key",
        "type:pgp_key", "type:analytics_id", "type:secret_token", "type:onion_service",
    ):
        return "tier:unique", 0.98
    if dt in ("type:domain", "type:subdomain", "type:tls_cert"):
        return "tier:unique", 0.95
    if dt in ("type:username", "type:social_profile", "type:person_name", "type:document_pdf", "type:credential_leak"):
        return "tier:rare", 0.78
    if EMAIL_RE.search(val):
        return "tier:unique", 0.96
    return "tier:common", 0.40


def detect_characteristics(
    title="",
    value="",
    url="",
    snippet="",
    source="",
    data_type="",
    has_archive=False,
    has_gps=False,
    external_uid="",
):
    """Calcule les caractéristiques épistémiques (`char:*`) d'une découverte."""
    chars = set()
    src_l = (source or "").lower()
    host = extract_host(url)
    blob = normalize_text(f"{title} {value} {snippet}")

    # 1. Origine épistémique
    if data_type in ("type:credential_leak", "type:paste", "type:secret_token") or "paste" in src_l or "ahmia" in src_l:
        chars.add("char:exposition_fuite")
    elif (
        any(h in host for h in LEGAL_CORPORATE_HOSTS)
        or "crtsh" in src_l
        or "opendata" in src_l
        or "orcid" in src_l
        or data_type == "type:tls_cert"
    ):
        chars.add("char:tiers_officiel")
    elif "webcheck" in src_l or "forensics" in src_l or "gravatar" in src_l or "spiderfoot" in src_l:
        chars.add("char:inference_technique")
    else:
        chars.add("char:auto_declare")

    # 2. Persistance
    if has_archive:
        chars.add("char:archive_scellee")
    if data_type in ("type:tls_cert", "type:ssh_key", "type:pgp_key") or any(k in src_l for k in ("crtsh", "pgp", "git_keys", "github-commits", "wayback")):
        chars.add("char:immuable")
    elif not has_archive:
        chars.add("char:volatil")

    # 3. Ancrage spatial
    if has_gps or data_type == "type:postal_address":
        chars.add("char:geo_exacte")
    elif any(tok in KNOWN_LOCATIONS for tok in re.split(r"[^a-z0-9]+", blob)) or POSTAL_RE.search(blob):
        chars.add("char:geo_regionale")
    elif data_type == "type:phone" or (host and host.endswith((".fr", ".ch", ".be", ".de", ".uk", ".ca"))):
        chars.add("char:geo_inferee")

    # 4. Potentiel de pivot
    tier, _ = detect_finding_specificity(data_type, value, url, external_uid)
    if tier == "tier:unique" or EMAIL_RE.search(f"{title} {value} {snippet}"):
        chars.add("char:contient_cle_unique")

    return sorted(chars)


def classify_and_tag(
    title="",
    value="",
    url="",
    snippet="",
    sf_type="",
    source="searxng",
    target="",
    target_spec=None,
    custom_category="",
    custom_tags=None,
    has_archive=False,
    created_at_ext="",
    updated_at_ext="",
    closed_at_ext="",
    external_uid="",
):
    """
    Pipeline complet déterministe d'ingestion :
    - Calcule la catégorie historique (6 valeurs)
    - Calcule les tags Axe 1 (`type:*`), Axe 2 (`domain:*`), Axe 3 (`qual:*`, `src:*`)
    - Calcule `anchor_score` et la famille initiale `family:*`
    """
    spec = target_spec or (parse_target_spec(target) if target else None)
    cat, primary_type, extra_types = _detect_type_and_category(title, value, url, snippet, sf_type, source)
    if custom_category in ("identity", "contact", "infra", "document", "leak", "web"):
        cat = custom_category

    primary_domain, extra_domains = _detect_domain_tag(
        primary_type, title, value, url, snippet, source, target_spec=spec
    )
    src_tag = normalize_source_tag(source)

    finding_stub = {
        "title": title,
        "value": value,
        "url": url,
        "snippet": snippet,
        "source": source,
        "sf_type": sf_type,
        "data_type": primary_type,
    }
    details = compute_anchor_details(finding_stub, spec)
    anchor_score = details["score"]
    qual_tags = list(details["qual_tags"])
    matched_qualifiers = list(details["matched_qualifiers"])

    # Garde-fou anti-faux positifs pour les pseudonymes dérivés (P1)
    parsed_custom = parse_tags_field(custom_tags) if custom_tags else []
    if "qual:derived_variant" in parsed_custom and not matched_qualifiers:
        anchor_score = min(anchor_score, 0.74)

    # Pénalité annuaire générique pour les cibles non-annuaire (réduit le bruit)
    host = extract_host(url)
    if host and any(dh in host for dh in DIRECTORY_NOISE_HOSTS) and anchor_score < 0.85:
        anchor_score = min(anchor_score, 0.45)

    if has_archive:
        qual_tags.append("qual:archived_offline")

    blob_l = f"{title} {value} {snippet}".lower()
    if "gps" in blob_l and ("exif" in blob_l or "coordonnées" in blob_l or "forensics" in (source or "").lower()):
        qual_tags.append("qual:has_gps")
    if ("auteur/créateur" in blob_l or "author" in blob_l) and "forensics" in (source or "").lower():
        qual_tags.append("qual:has_author_meta")

    family = assign_family(anchor_score, 0.0)

    # Spec 06 §4 : Art (`art:*`), Temps (`era:*`, `vitality:*`), Rareté (`tier:*`) & Preuve (`char:*`)
    art_domain = detect_art_domain(title=title, value=value, url=url, snippet=snippet, source=source)
    temporal_era, vitality_state, ref_year = detect_temporal_tags(
        created_at_ext=created_at_ext,
        updated_at_ext=updated_at_ext,
        closed_at_ext=closed_at_ext,
        source=source,
    )
    specificity_tier, specificity_score = detect_finding_specificity(
        data_type=primary_type, value=value, url=url, external_uid=external_uid
    )
    characteristics = detect_characteristics(
        title=title,
        value=value,
        url=url,
        snippet=snippet,
        source=source,
        data_type=primary_type,
        has_archive=has_archive,
        has_gps=("qual:has_gps" in qual_tags),
        external_uid=external_uid,
    )

    all_tags = set()
    all_tags.add(primary_type)
    all_tags.update(extra_types)
    all_tags.add(primary_domain)
    all_tags.update(extra_domains)
    all_tags.add(art_domain)
    all_tags.add(temporal_era)
    all_tags.add(vitality_state)
    all_tags.add(specificity_tier)
    all_tags.update(characteristics)
    all_tags.add(src_tag)
    all_tags.update(qual_tags)
    if sf_type:
        all_tags.add(sf_type.lower())
    if custom_tags:
        for t in parse_tags_field(custom_tags):
            all_tags.add(t)

    return {
        "category": cat,
        "data_type": primary_type,
        "data_domain": primary_domain,
        "art_domain": art_domain,
        "temporal_era": temporal_era,
        "vitality_state": vitality_state,
        "ref_year": ref_year,
        "specificity_tier": specificity_tier,
        "specificity_score": specificity_score,
        "characteristics": characteristics,
        "anchor_score": round(float(anchor_score), 4),
        "family": family,
        "src_tag": src_tag,
        "qual_tags": sorted(set(qual_tags)),
        "matched_qualifiers": matched_qualifiers,
        "tags": sorted(all_tags),
    }


def _chip_icon_from_label(label_dict, key, fallback):
    raw = str(label_dict.get(key) or key)
    parts = raw.split(" ", 1)
    return parts[0] if parts and not parts[0].isascii() else fallback


def build_display_chips(finding, max_chips=14, term_lookup=None):
    """
    Spec 06 (cahier UX §6.1) — Génère les micro-tags d'affichage (`display_chips`) d'une
    découverte, prêts à être rendus comme pilules cliquables côté navigateur :
    chaque chip porte `{kind, icon, label, token, tier}` où `token` est le fragment de
    requête à injecter dans la barre Token-Chip au clic (ex. `colmar`, `@guomangu`,
    `"developpeur web"`, `2021`, `art:code`).
    Accepte aussi bien une ligne SQLite (tags sérialisés) qu'une feuille d'arbre
    (tags_list) — 100 % déterministe, aucun parsing lourd côté client.
    """
    f = finding or {}
    tags = f.get("tags_list") or parse_tags_field(f.get("tags"))
    tag_set = set(tags)
    title = str(f.get("title") or "")
    value = str(f.get("value") or "")
    url = str(f.get("url") or "")
    snippet = str(f.get("snippet") or "")
    blob = collapse_spaced_numbers(f"{title} {value} {snippet}")
    blob_l = f" {normalize_text(blob)} "

    chips = []
    seen = set()

    def _add(kind, icon, label, token, tier):
        if len(chips) >= max_chips:
            return
        token = str(token or "").strip()
        label = str(label or "").strip()
        if not token or not label or token in seen:
            return
        seen.add(token)
        chips.append({"kind": kind, "icon": icon, "label": label[:60], "token": token[:160], "tier": tier})

    # --- Identifiants immuables & uniques (tier:unique, ambre) ---
    ext_uid = str(f.get("external_uid") or "").strip()
    if ext_uid:
        _add("uid", "\U0001F194", f"UID {ext_uid}", ext_uid, "unique")
    email_m = EMAIL_RE.search(value) or EMAIL_RE.search(blob)
    if email_m:
        _add("email", "✉️", email_m.group(0), email_m.group(0), "unique")
    if "type:phone" in tag_set and value:
        e164 = normalize_phone_e164(value)
        if e164.get("ok"):
            _add("phone", "📞", e164["e164"], e164["e164"], "unique")
    handle_m = re.search(r"(?:^|\s)(@[a-zA-Z0-9._-]{2,35})(?=$|[\s)\],;:!?.\"'])", " " + blob)
    if handle_m:
        _add("handle", "@", handle_m.group(1), handle_m.group(1), "unique")
    elif "type:username" in tag_set and value and "://" not in value and " " not in value and len(value) <= 40:
        handle = value if value.startswith("@") else "@" + value
        _add("handle", "@", handle, handle, "unique")
    host = extract_host(url) or (value if DOMAIN_RE.match(value or "") else "")
    if host:
        try:
            import vault_correlator
            host = vault_correlator.extract_root_domain(host) or host
        except Exception:
            pass
        _add("domain", "🌐", host, host, "unique")
    if IPV4_RE.match(value or ""):
        _add("ip", "🖧️", value, value, "unique")
    for sr_m in re.finditer(r"(?:siren|siret)\s*[:#]?\s*(\d{9}(?:\d{5})?)", blob, flags=re.IGNORECASE):
        sr = sr_m.group(1)
        _add("siren" if len(sr) == 9 else "siret", "🏢", ("SIREN " if len(sr) == 9 else "SIRET ") + sr, sr, "unique")

    # --- Cycle de vie & temps (Chrono-OSINT) ---
    for field, icon, prefix in (
        ("created_at_ext", "📅", "Créé"),
        ("updated_at_ext", "🔄", "MAJ"),
        ("closed_at_ext", "🧪", "Fermé"),
    ):
        raw_ts = str(f.get(field) or "").strip()
        if not raw_ts:
            continue
        ym = re.match(r"(\d{4})(?:-(\d{2}))?", raw_ts)
        if ym:
            year = ym.group(1)
            label = f"{prefix} : {ym.group(2) + '/' + year if ym.group(2) else year}"
            _add("date", icon, label, year, "rare")
    era = str(f.get("temporal_era") or "")
    if era and era != "era:date_inconnue":
        era_token = str(f.get("ref_year") or era.replace("era:", "")).strip()
        _add("era", "🗓️", ERA_LABELS.get(era, era), era_token or era, "rare")

    # --- Entités & attributs (lieux, métiers) — tier:common, bleu ardoise ---
    loc_count = 0
    for loc in sorted(KNOWN_LOCATIONS, key=len, reverse=True):
        if loc_count >= 2:
            break
        if f" {loc} " in blob_l or f" {loc}," in blob_l or f" {loc}." in blob_l:
            loc_label = loc.capitalize()
            if callable(term_lookup):
                try:
                    exps = term_lookup(loc) or []
                    dept_exp = next((e for e in exps if e in {normalize_text(d) for d in DEPARTMENTS.values()} or e == "corse"), "")
                    if dept_exp:
                        loc_label += f" — {dept_exp.capitalize()}"
                except Exception:
                    pass
            _add("location", "📍", loc_label, loc, "common")
            loc_count += 1
    role_count = 0
    for role in sorted(MULTIWORD_ROLES, key=len, reverse=True):
        if role_count >= 2:
            break
        if f" {role} " in blob_l:
            token = f'"{role}"' if " " in role else role
            _add("role", "💼", role.capitalize(), token, "common")
            role_count += 1
    if role_count < 2:
        for role in sorted(SINGLE_ROLES, key=len, reverse=True):
            if role_count >= 2:
                break
            if f" {role} " in blob_l:
                _add("role", "💼", role.capitalize(), role, "common")
                role_count += 1

    if "qual:archived_offline" in tag_set:
        _add("archive", "🛡️", "Scellé HMAC", "qual:archived_offline", "characteristic")
    vitality = str(f.get("vitality_state") or "")
    if vitality and vitality != "vitality:date_inconnue":
        _add("vitality", "⏱️", VITALITY_LABELS.get(vitality, vitality), vitality, "characteristic")
    year_m = YEAR_RE.search(blob)
    if year_m:
        _add("date", "📅", f"Année {year_m.group(1)}", year_m.group(1), "rare")
    postal_m = POSTAL_RE.search(blob)
    if postal_m:
        cp = postal_m.group(1)
        dept = postal_to_department(cp)
        cp_label = f"CP {cp}"
        if dept:
            cp_label += f" — {dept}"
        if callable(term_lookup):
            try:
                extra = term_lookup(cp) or []
                cities = [e for e in extra if e and not e.startswith(("haut", "bas", "corse")) and e not in (normalize_text(dept) if dept else "")]
                if cities:
                    cp_label = f"CP {cp} — {cities[0].capitalize()}" + (f" ({dept})" if dept else "")
            except Exception:
                pass
        _add("postal", "🏷️", cp_label, cp, "rare")

    # --- Classification & preuve — tier:characteristic ---
    art = str(f.get("art_domain") or "")
    if art and art != "art:general":
        _add("art", _chip_icon_from_label(ART_LABELS, art, "🎨"), ART_LABELS.get(art, art), art, "characteristic")
    dtype = str(f.get("data_type") or "")
    if dtype and dtype != "type:web_page":
        _add("type", _chip_icon_from_label(TYPE_LABELS, dtype, "🏷️"), TYPE_LABELS.get(dtype, dtype), dtype, "characteristic")

    return chips


def generate_identity_variants(target_spec, max_variants=8):
    """
    P1 — Générateur déterministe de permutations d'identifiants à partir d'une cible nominative
    (100 % stdlib, sans appel externe).
    Actif uniquement si `kind == "person"` et qu'aucun `@pseudo` explicite n'a été fourni.
    """
    if not isinstance(target_spec, dict):
        return []
    if target_spec.get("kind") != "person":
        return []
    if target_spec.get("usernames"):
        return []

    core_tokens = [t for t in (target_spec.get("core_tokens") or []) if len(t) >= 2]
    if len(core_tokens) < 2:
        return []

    first = core_tokens[0]
    last = "".join(core_tokens[1:])  # compacte un éventuel nom composé
    max_v = max(1, min(16, int(max_variants or 8)))

    raw_candidates = [
        # Rang 1 : formats professionnels / standards
        (f"{first}.{last}", "first_dot_last", 0.78),
        (f"{first}{last}", "first_last", 0.76),
        (f"{first[0]}{last}", "initial_last", 0.74),
        (f"{first}_{last}", "first_underscore_last", 0.72),
        # Rang 2 : formats inversés
        (f"{last}.{first}", "last_dot_first", 0.68),
        (f"{last}{first[0]}", "last_initial", 0.66),
    ]

    # Rang 3 : variantes qualifiées par indice numérique (année ou code postal)
    years = target_spec.get("years") or []
    if years:
        y_full = str(years[0])
        yy = y_full[-2:]
        raw_candidates.extend([
            (f"{first}.{last}{yy}", "first_dot_last_yy", 0.74),
            (f"{first[0]}{last}{yy}", "initial_last_yy", 0.72),
            (f"{first}{last}{y_full}", "first_last_year", 0.70),
        ])

    postal_codes = target_spec.get("postal_codes") or []
    if postal_codes:
        dept = str(postal_codes[0])[:2]
        raw_candidates.append((f"{first}{last}{dept}", "first_last_dept", 0.69))

    variants = []
    seen = set()
    for uname, pattern, prior in raw_candidates:
        u_clean = uname.strip().lower()
        if len(u_clean) < 3 or len(u_clean) > 40 or u_clean in seen:
            continue
        seen.add(u_clean)
        variants.append({
            "username": u_clean,
            "pattern": pattern,
            "prior_confidence": prior,
            "requires_corroboration": True,
        })
        if len(variants) >= max_v:
            break
    return variants


def extract_context_markers(finding):
    """
    Extrait des marqueurs contextuels discriminants (plateforme, organisation, ville/pays)
    pour regrouper proprement les homonymes dans P1.
    """
    markers = set()
    url = str(finding.get("url") or "")
    host = extract_host(url)
    reg = extract_registrable_domain(host)
    if reg and reg not in ("google.com", "bing.com", "duckduckgo.com"):
        if any(h in host for h in SOCIAL_HOSTS) or any(h in host for h in CODE_DEVOPS_HOSTS):
            # Pour les plateformes sociales, utiliser le premier segment de profil si présent
            segs = [s for s in urllib.parse.urlparse(url).path.strip("/").split("/") if s]
            if segs:
                slug = normalize_text(segs[-1] if segs[0] in ("in", "u", "user", "users", "p", "profile") and len(segs) > 1 else segs[0])
                if len(slug) >= 3:
                    markers.add(f"slug:{slug}")
        else:
            markers.add(f"site:{reg}")

    text = f"{finding.get('title', '')} {finding.get('snippet', '')}"
    # Détection de motifs "chez X", "at X", "— X", "| X"
    for pat in (
        r"(?:\bchez\b|\bat\b)\s+([A-Z][A-Za-z0-9&\- ]{2,28})",
        r"(?:\s[-–—|]\s)([A-Z][A-Za-z0-9&\-]{2,24})",
    ):
        for m in re.findall(pat, text):
            cleaned = normalize_text(m).strip()
            if len(cleaned) >= 3 and cleaned not in ("linkedin", "github", "twitter", "facebook", "wikipedia", "youtube", "reddit"):
                markers.add(f"ctx:{cleaned}")
    return markers
