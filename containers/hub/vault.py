#!/usr/bin/env python3
"""
Coffre OSINT persistant (SQLite + FTS5 + Graphe relationnel + Scellement HMAC-SHA256) :
- Classement automatique des découvertes SearXNG, SpiderFoot, Web-Check, SOCMINT & Forensics en 6 catégories OSINT
- Modélisation graphe relationnel (table relations + triplets automatiques + fusion de nœuds + timeline)
- Détection de corrélations critiques (fuites croisées & pivots cross-domaines)
- Archivage hors-ligne ordonné par cible (HTML complet + texte propre + PNG optionnel + SHA-256 + HMAC-SHA256 + IP VPN)
- Recherche plein-texte instantanée (FTS5) sur toutes les découvertes et pages archivées
- Fallback automatique vers headless-renderer (:8092) pour les pages SPA/JavaScript
- Symbiose avec ArchiveBox (:8000) pour archivage communautaire complémentaire
Bibliothèque standard Python 3.11 uniquement.
"""

import base64
import hashlib
import hmac
import ipaddress
import json
import os
import re
import sqlite3
import sys
import threading
import urllib.parse
import urllib.request
import uuid
from datetime import datetime, timezone
from html.parser import HTMLParser
from pathlib import Path

import taxonomy
import tree_engine
import vault_correlator
import vault_crypto
import vault_schema
import vault_storage
import webcheck
_CONTAINERS_ROOT = str(Path(__file__).resolve().parents[1])
if _CONTAINERS_ROOT not in sys.path:
    sys.path.insert(0, _CONTAINERS_ROOT)
from common import url_security

DATA_DIR = Path(os.environ.get("HUB_DATA_DIR", "/data"))
DB_PATH = DATA_DIR / "osint_vault.db"
ARCHIVES_DIR = DATA_DIR / "archives"
SECRET_KEY_PATH = DATA_DIR / "vault_secret.key"
ARCHIVEBOX_URL = os.environ.get("ARCHIVEBOX_INTERNAL_URL", "http://127.0.0.1:8000")
RENDERER_URL = os.environ.get("RENDERER_INTERNAL_URL", "http://127.0.0.1:8092")

class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_PLAIN_INTERNAL_OPENER = urllib.request.build_opener(
    urllib.request.ProxyHandler({}),
    _NoRedirectHandler(),
)


class _VaultSafeOpener:
    """Pin public archive fetches; allow only the configured loopback renderer."""

    def __init__(self):
        self._public = url_security.build_safe_opener()

    def _is_renderer_request(self, request):
        try:
            target = urllib.parse.urlsplit(request.full_url)
            renderer = urllib.parse.urlsplit(RENDERER_URL)
            target_host = ipaddress.ip_address(target.hostname or "")
            renderer_host = ipaddress.ip_address(renderer.hostname or "")
            return (
                target.scheme == renderer.scheme == "http"
                and target_host.is_loopback and renderer_host.is_loopback
                and target.port == renderer.port
                and target.hostname == renderer.hostname
                and target.path == "/render" and not target.query
                and request.get_method().upper() == "POST"
            )
        except (ValueError, TypeError):
            return False

    def open(self, request, timeout=None):
        if self._is_renderer_request(request):
            return _PLAIN_INTERNAL_OPENER.open(request, timeout=timeout)
        return self._public.open(request, timeout=timeout)


_DIRECT_OPENER = _VaultSafeOpener()
_DB_LOCK = threading.RLock()  # RLock : term_lookup/learn_term peuvent être appelés depuis search_vault (même thread)

CATEGORIES = {
    "identity": "👤 Identités & Social",
    "contact": "📧 Contacts & E-mails",
    "infra": "🌐 Infrastructure & Réseau",
    "document": "📄 Documents & Fichiers",
    "leak": "⚠️ Fuites & Sécurité",
    "web": "🔗 Sources Web",
}

SOCIAL_HOSTS = (
    "github.com", "gitlab.com", "linkedin.com", "x.com", "twitter.com",
    "reddit.com", "instagram.com", "facebook.com", "tiktok.com",
    "youtube.com", "t.me", "telegram.me", "mastodon.", "medium.com",
    "keybase.io", "pinterest.", "twitch.tv", "discord.",
)
DOC_EXTS = (
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".csv", ".ppt", ".pptx",
    ".odt", ".ods", ".txt", ".rtf", ".zip", ".tar", ".gz", ".sql", ".xml", ".json", ".env",
)
LEAK_KEYWORDS = (
    "pastebin.com", "paste.ee", "ghostbin", "hastebin", "leak", "breach",
    "dump", "combo", "credential", "password", "exposed", "cve-", "exploit", "vuln",
)
SPA_MARKERS = (
    "__next_data__",
    "window.__initial_state__",
    "enable javascript",
    "you need to enable javascript",
    "please enable javascript",
)


class _TextExtractor(HTMLParser):
    def __init__(self):
        super().__init__()
        self._skip = False
        self._in_title = False
        self.title = ""
        self.chunks = []

    def handle_starttag(self, tag, attrs):
        t = tag.lower()
        if t in ("script", "style", "noscript", "svg"):
            self._skip = True
        elif t == "title":
            self._in_title = True
        elif t in ("p", "div", "br", "li", "h1", "h2", "h3", "h4", "tr", "article", "section"):
            self.chunks.append("\n")

    def handle_endtag(self, tag):
        t = tag.lower()
        if t in ("script", "style", "noscript", "svg"):
            self._skip = False
        elif t == "title":
            self._in_title = False

    def handle_data(self, data):
        if self._skip:
            return
        text = data.strip()
        if not text:
            return
        if self._in_title and not self.title:
            self.title = text[:200]
        self.chunks.append(text + " ")

    def get_text(self):
        raw = "".join(self.chunks)
        raw = re.sub(r"[ \t]+", " ", raw)
        raw = re.sub(r"\n{3,}", "\n\n", raw)
        return raw.strip()


def _utc_now_iso():
    # LOT 5 : délégué à la couche de stockage pure (vault_storage.py)
    return vault_storage.utc_now_iso()


def _connect():
    # LOT 5 : délégué à la couche de stockage pure (vault_storage.py)
    return vault_storage.connect(DB_PATH, DATA_DIR)


# ==============================================================================
# Scellement Cryptographique HMAC-SHA256 (délégué à vault_crypto.py)
# ==============================================================================
def get_or_create_secret_key():
    """Génère ou lit la clé secrète HMAC 32 octets dans hub-data/vault_secret.key (0600)."""
    return vault_crypto.get_or_create_secret_key(DATA_DIR, SECRET_KEY_PATH)


def _executed_query_digest(inv_id, engine, query, secret_key):
    """Return a deterministic, dossier-and-engine scoped pseudonymous key.

    This HMAC supports deduplication; it is still a pseudonymous identifier,
    not anonymization. SQLite WAL files and backups can also retain prior pages.
    """
    canonical = vault_correlator.canonical_query_norm(query)
    if not canonical:
        return ""
    payload = json.dumps(
        ["v1", str(inv_id or ""), str(engine or "searxng"), canonical],
        ensure_ascii=False,
        separators=(",", ":"),
    ).encode("utf-8")
    digest = hmac.new(
        bytes(secret_key), b"xdptdr:executed-query:v1\0" + payload, hashlib.sha256
    ).hexdigest()
    return f"hmac-sha256:v1:{digest}"


def compute_hmac_seal(sha256_content, utc_timestamp, vpn_ip, target):
    """Calcule le scellement HMAC-SHA256 sur (sha256_contenu + utc_timestamp + vpn_ip + target)."""
    return vault_crypto.compute_hmac_seal(sha256_content, utc_timestamp, vpn_ip, target, get_or_create_secret_key())


def format_integrity_block(sha256_content, utc_timestamp, vpn_ip, hmac_seal):
    return vault_crypto.format_integrity_block(sha256_content, utc_timestamp, vpn_ip, hmac_seal)


def seal_export_content(raw_bytes, vpn_ip="Inconnue", target="general"):
    """Calcule l'empreinte SHA-256 et le scellement HMAC-SHA256 pour un export (.md ou .json)."""
    return vault_crypto.seal_export_content(raw_bytes, vpn_ip, target, get_or_create_secret_key(), ts=_utc_now_iso())


# ==============================================================================
# Initialisation & Migrations Idempotentes SQLite (déléguées à vault_schema.py)
# ==============================================================================
def _ensure_column(conn, table_name, column_name, column_def):
    vault_storage.ensure_column(conn, table_name, column_name, column_def)


def init_db():
    secret_key = get_or_create_secret_key()
    with _DB_LOCK:
        # LOT 5 : schéma & migrations délégués à vault_storage (idempotent)
        vault_storage.init_db(DB_PATH, DATA_DIR)
        # Keep initialization/migration outside the public _connect seam: callers
        # may patch that helper to exercise a later domain operation's DB failure.
        conn = vault_storage.connect(DB_PATH, DATA_DIR)
        try:
            vault_schema.migrate_executed_queries(
                conn,
                lambda inv_id, engine, query: _executed_query_digest(
                    inv_id, engine, query, secret_key
                ),
            )
        finally:
            conn.close()


def slugify(text):
    s = re.sub(r"[^a-zA-Z0-9._-]+", "_", (text or "general").strip().lower()).strip("_")
    return s[:48] or "general"


def _detect_value_kind(val):
    return vault_correlator.detect_value_kind(val)


extract_root_domain = vault_correlator.extract_root_domain
normalize_rejection_key = vault_correlator.normalize_rejection_key
canonical_query_norm = vault_correlator.canonical_query_norm


def classify_finding(title="", value="", url="", snippet="", sf_type="", source="searxng", target=""):
    """Classe automatiquement une découverte OSINT via la taxonomie multi-axes (compatible 6 catégories)."""
    res = taxonomy.classify_and_tag(
        title=title,
        value=value,
        url=url,
        snippet=snippet,
        sf_type=sf_type,
        source=source,
        target=target,
    )
    return res["category"], res["tags"]


# ==============================================================================
# Graphe Relationnel : Nœud racine, Triplets automatiques, Fusion & Timeline
# ==============================================================================




def hamming_distance_hex(h1, h2):
    return vault_correlator.hamming_distance_hex(h1, h2)


















# ==============================================================================
# Détection des Corrélations Critiques (déléguée à vault_correlator.py)
# ==============================================================================


# ==============================================================================
# Archivage Hors-Ligne, Rendu SPA Headless & Vérification d'Intégrité
# ==============================================================================




















# ==============================================================================
# Spec 06 — Index des termes auto-enrichi (boucle d'apprentissage : CP <-> ville <-> département,
# alimentée par les termes de recherche saisis ET les termes détectés dans les contenus ingérés)
# ==============================================================================




















# ==============================================================================
# Arbre Récursif Multi-Paliers, Compteurs de Tags & Reclassification
# ==============================================================================




















# ==============================================================================
# Cache Persistant des Appels Externes (SearXNG, SOCMINT, Web-Check, Forensics)
# ==============================================================================












# ==============================================================================
# Lot 2, 3 & 4 : Entités extraites, File de Pivots (pivot_queue) & Triage serveur
# ==============================================================================




















# ==============================================================================
# Déduplication des requêtes déjà exécutées & persistance stricte des refus
# ==============================================================================
















# ==============================================================================
# LOT 6 — Snapshots SingleFile (renderer) référencés dans le Coffre
# ==============================================================================


# --- Façade de ré-exportation (plan d'amélioration §2.2) : les points d'entrée
# --- historiques restent importables sans modification (tests inchangés). ---
import vault_entities as _vault_entities
import vault_timeline as _vault_timeline
import vault_graph as _vault_graph
_MOVED = {
    'store_findings': _vault_entities,
    '_ensure_root_finding': _vault_entities,
    '_infer_relation_type': _vault_entities,
    'link_avatar_dhash': _vault_entities,
    '_correlate_avatar_dhash_in_conn': _vault_entities,
    '_correlate_crypto_and_uid_in_conn': _vault_entities,
    'save_extracted_entities': _vault_entities,
    'get_extracted_entities': _vault_entities,
    'store_identity_contact_candidates': _vault_entities,
    'get_identity_contact_candidates': _vault_entities,
    'set_identity_contact_review': _vault_entities,
    'enqueue_pivot': _vault_entities,
    'list_pivot_queue': _vault_entities,
    'update_pivot_status': _vault_entities,
    'skip_pivots_for_finding': _vault_entities,
    'add_extracted_from_relation': _vault_entities,
    'set_finding_triage': _vault_entities,
    '_merge_tag': _vault_entities,
    'reject_findings_by_source_domain': _vault_entities,
    'add_rejected_item': _vault_entities,
    'remove_rejected_item': _vault_entities,
    'get_rejected_items': _vault_entities,
    'is_rejected_value': _vault_entities,
    'has_executed_query': _vault_entities,
    'record_executed_query': _vault_entities,
    'filter_unexecuted_queries': _vault_entities,
    'list_executed_queries': _vault_entities,
    '_make_call_cache_key': _vault_entities,
    'get_cached_call': _vault_entities,
    'put_cached_call': _vault_entities,
    'get_call_cache_stats': _vault_entities,
    'clear_call_cache': _vault_entities,
    'learn_term': _vault_entities,
    'learn_cooccurrences_from_text': _vault_entities,
    'learn_name_pairing': _vault_entities,
    'get_term': _vault_entities,
    'term_lookup': _vault_entities,
    'search_terms': _vault_entities,
    'get_terms_for_inv': _vault_entities,
    'extend_investigation_root_target': _vault_entities,
    '_resolve_investigation_target': _vault_entities,
    'get_pivoted_entities': _vault_entities,
    'record_autopivot_entity': _vault_entities,
    'archive_url': _vault_timeline,
    'archive_batch_async': _vault_timeline,
    '_send_to_archivebox': _vault_timeline,
    '_render_via_headless': _vault_timeline,
    '_run_webcheck_async': _vault_timeline,
    'verify_archive': _vault_timeline,
    'verify_all_archives': _vault_timeline,
    'get_archive_content': _vault_timeline,
    'store_snapshot_archive': _vault_timeline,
    'get_vault_stats': _vault_timeline,
    'get_investigation_vault_summary': _vault_timeline,
    'get_graph_data': _vault_graph,
    'get_conflicts': _vault_graph,
    'resolve_conflict': _vault_graph,
    'merge_findings': _vault_graph,
    'get_critical_correlations': _vault_graph,
    '_filter_findings_by_tags': _vault_graph,
    'normalize_text_safe': _vault_graph,
    '_attach_display_chips': _vault_graph,
    'search_vault': _vault_graph,
    'get_vault_tree': _vault_graph,
    'get_vault_tags': _vault_graph,
    'get_vault_profiles': _vault_graph,
    'confirm_profile_hypothesis': _vault_graph,
    'build_investigation_portrait': _vault_graph,
    'reclassify_investigation': _vault_graph,
}
for _n, _m in _MOVED.items():
    if hasattr(_m, _n):
        globals()[_n] = getattr(_m, _n)


def archive_url(url, *args, **kwargs):
    """Reject unsafe targets at the public façade before any archive work starts."""
    try:
        validated = url_security.validate_url(url).url
    except url_security.UnsafeURL as exc:
        return {"ok": False, "error": str(exc)}
    return _vault_timeline.archive_url(validated, *args, **kwargs)


def __getattr__(name):
    for _m in _MOVED.values():
        if name in vars(_m):
            return vars(_m)[name]
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
