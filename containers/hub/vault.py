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
import json
import os
import re
import sqlite3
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
import webcheck

DATA_DIR = Path(os.environ.get("HUB_DATA_DIR", "/data"))
DB_PATH = DATA_DIR / "osint_vault.db"
ARCHIVES_DIR = DATA_DIR / "archives"
SECRET_KEY_PATH = DATA_DIR / "vault_secret.key"
ARCHIVEBOX_URL = os.environ.get("ARCHIVEBOX_INTERNAL_URL", "http://127.0.0.1:8000")
RENDERER_URL = os.environ.get("RENDERER_INTERNAL_URL", "http://127.0.0.1:8092")

_DIRECT_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))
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
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _connect():
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    ARCHIVES_DIR.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(DB_PATH), timeout=15.0, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA busy_timeout=10000")
        conn.execute("PRAGMA synchronous=NORMAL")
    except sqlite3.OperationalError:
        pass
    return conn


# ==============================================================================
# Scellement Cryptographique HMAC-SHA256 (délégué à vault_crypto.py)
# ==============================================================================
def get_or_create_secret_key():
    """Génère ou lit la clé secrète HMAC 32 octets dans hub-data/vault_secret.key (0600)."""
    return vault_crypto.get_or_create_secret_key(DATA_DIR, SECRET_KEY_PATH)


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
    vault_schema.ensure_column(conn, table_name, column_name, column_def)


def init_db():
    get_or_create_secret_key()
    with _DB_LOCK:
        conn = _connect()
        try:
            vault_schema.apply_schema_and_migrations(conn)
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
def _ensure_root_finding(conn, inv_id, target, now):
    """Crée ou récupère le nœud racine représentant la cible de l'investigation."""
    if not target:
        return None
    dedup_src = f"{inv_id}|target_root|{target}".lower()
    dedup_key = hashlib.sha256(dedup_src.encode("utf-8")).hexdigest()[:32]
    existing = conn.execute("SELECT id FROM findings WHERE dedup_key = ?", (dedup_key,)).fetchone()
    if existing:
        return existing["id"]

    kind = _detect_value_kind(target)
    cat = "contact" if kind == "email" else ("infra" if kind in ("domain", "ip") else "identity")
    fid = uuid.uuid4().hex[:12]
    conn.execute(
        """
        INSERT OR IGNORE INTO findings
        (id, inv_id, target, source, category, tags, title, value, url, snippet, engine, created_at, archive_id, dedup_key, confidence, observed_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            fid, inv_id, target, "target_root", cat, f"target,{kind}",
            f"Cible : {target}", target, "", f"Nœud racine de l'investigation ({kind})",
            "hub", now, None, dedup_key, 1.0, now,
        ),
    )
    row = conn.execute("SELECT id FROM findings WHERE dedup_key = ?", (dedup_key,)).fetchone()
    return row["id"] if row else fid


def _infer_relation_type(target, category, value, custom_rel=""):
    return vault_correlator.infer_relation_type(target, category, value, custom_rel=custom_rel)


def hamming_distance_hex(h1, h2):
    return vault_correlator.hamming_distance_hex(h1, h2)


def _correlate_avatar_dhash_in_conn(conn, inv_id, fid, dhash_hex, now):
    return vault_correlator.correlate_avatar_dhash_in_conn(conn, inv_id, fid, dhash_hex, now)


def _correlate_crypto_and_uid_in_conn(conn, inv_id, fid, data_type, value, external_uid, now):
    return vault_correlator.correlate_crypto_and_uid_in_conn(conn, inv_id, fid, data_type, value, external_uid, now)


def link_avatar_dhash(finding_id, dhash_hex):
    """Associe un dHash 64-bit à un finding existant et corrèle automatiquement par distance de Hamming."""
    init_db()
    dh = str(dhash_hex or "").strip().lower()
    if not finding_id or len(dh) != 16:
        return {"ok": False, "linked": 0}
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    with _DB_LOCK:
        conn = _connect()
        try:
            row = conn.execute("SELECT inv_id FROM findings WHERE id = ?", (finding_id,)).fetchone()
            if not row:
                return {"ok": False, "linked": 0}
            conn.execute("UPDATE findings SET avatar_dhash = ? WHERE id = ?", (dh, finding_id))
            linked = _correlate_avatar_dhash_in_conn(conn, row["inv_id"], finding_id, dh, now)
            conn.commit()
        finally:
            conn.close()
    tree_engine.invalidate_tree_cache()
    return {"ok": True, "linked": linked}


def store_findings(inv_id, target, items):
    """Insère, enrichit (taxonomie multi-axes + anchor_score), indexe FTS5 et extrait les triplets relationnels."""
    init_db()
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    target_spec = taxonomy.parse_target_spec(target) if target else None
    inserted = 0
    _learn_blobs = []
    with _DB_LOCK:
        conn = _connect()
        try:
            root_id = _ensure_root_finding(conn, inv_id or "global", target, now)
            url_to_fid = {}

            for item in items:
                source = str(item.get("source", "searxng")).strip()[:60]
                title = str(item.get("title", "")).strip()[:300]
                value = str(item.get("value", "")).strip()[:500]
                url = str(item.get("url", "")).strip()[:800]
                snippet = str(item.get("snippet", "")).strip()[:1000]
                engine = str(item.get("engine", "")).strip()[:120]
                sf_type = str(item.get("sf_type", "")).strip()
                custom_cat = str(item.get("category", "")).strip().lower()
                custom_tags = item.get("tags")
                custom_rel = str(item.get("relation_type", "")).strip()
                observed_at = str(item.get("observed_at", "") or "").strip() or now
                _learn_blobs.append(f"{title} {snippet} {value}")

                arch_id = None
                if url:
                    row = conn.execute("SELECT id FROM archives WHERE url = ? ORDER BY captured_at DESC LIMIT 1", (url,)).fetchone()
                    if row:
                        arch_id = row["id"]

                cl = taxonomy.classify_and_tag(
                    title=title,
                    value=value,
                    url=url,
                    snippet=snippet,
                    sf_type=sf_type,
                    source=source,
                    target_spec=target_spec,
                    custom_category=custom_cat if custom_cat in CATEGORIES else "",
                    custom_tags=custom_tags,
                    has_archive=bool(arch_id),
                )
                cat = cl["category"]
                tags = cl["tags"]
                data_type = cl["data_type"]
                data_domain = cl["data_domain"]
                anchor_score = cl["anchor_score"]
                family = cl["family"]

                # Score de confiance initial non uniforme basé sur S_anchor (recalculé avec S_graph dans l'arbre)
                if "confidence" in item and item.get("confidence") is not None:
                    try:
                        explicit_conf = max(0.0, min(1.0, float(item.get("confidence"))))
                    except (TypeError, ValueError):
                        explicit_conf = anchor_score
                    # Si source technique vérifiée avec bon ancrage, conserver le max ; sinon éviter le biais plat 0.85
                    if source.lower() in ("searxng", "autopivot-searxng"):
                        confidence = anchor_score
                    else:
                        confidence = max(anchor_score, explicit_conf) if anchor_score >= 0.55 else anchor_score
                else:
                    confidence = anchor_score

                dedup_src = f"{inv_id}|{source}|{url or value or title}".lower()
                dedup_key = hashlib.sha256(dedup_src.encode("utf-8")).hexdigest()[:32]
                fid = uuid.uuid4().hex[:12]
                tags_serialized = taxonomy.serialize_tags(tags)
                avatar_dhash = str(item.get("avatar_dhash", "") or "").strip().lower()[:16]
                created_at_ext = tree_engine.normalize_timestamp_utc(item.get("created_at_ext", ""))
                updated_at_ext = tree_engine.normalize_timestamp_utc(item.get("updated_at_ext", ""))
                closed_at_ext = tree_engine.normalize_timestamp_utc(item.get("closed_at_ext", ""))
                external_uid = str(item.get("external_uid", "") or "").strip()[:120]
                specificity_tier = cl.get("specificity_tier", "tier:common")
                specificity_score = float(cl.get("specificity_score", 0.40))
                art_domain = cl.get("art_domain", "art:general")
                temporal_era = cl.get("temporal_era", "era:date_inconnue")
                vitality_state = cl.get("vitality_state", "vitality:date_inconnue")
                chars_json = json.dumps(cl.get("characteristics") or [], ensure_ascii=False)

                cur = conn.execute(
                    """
                    INSERT OR IGNORE INTO findings
                    (id, inv_id, target, source, category, tags, title, value, url, snippet, engine, created_at, archive_id, dedup_key, confidence, observed_at, family, cluster_id, data_type, data_domain, anchor_score, avatar_dhash, created_at_ext, updated_at_ext, closed_at_ext, external_uid, specificity_tier, specificity_score, art_domain, temporal_era, vitality_state, characteristics, primary_profile_path, profile_hypotheses)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        fid, inv_id, target, source, cat, tags_serialized, title, value, url, snippet,
                        engine, now, arch_id, dedup_key, confidence, observed_at,
                        family, "", data_type, data_domain, anchor_score, avatar_dhash,
                        created_at_ext, updated_at_ext, closed_at_ext, external_uid,
                        specificity_tier, specificity_score, art_domain, temporal_era,
                        vitality_state, chars_json, "", "[]",
                    ),
                )
                if cur.rowcount > 0:
                    inserted += 1
                    actual_fid = fid
                    fts_tags_tokens = " ".join(tags + [family])
                    fts_content = " ".join([value, url, snippet, fts_tags_tokens, engine, external_uid])
                    conn.execute(
                        "INSERT INTO vault_fts (ref_type, ref_id, target, category, title, content) VALUES (?, ?, ?, ?, ?, ?)",
                        ("finding", actual_fid, target, cat, title or value, fts_content),
                    )
                    if avatar_dhash:
                        _correlate_avatar_dhash_in_conn(conn, inv_id, actual_fid, avatar_dhash, now)
                    if external_uid or data_type in ("type:ssh_key", "type:pgp_key"):
                        _correlate_crypto_and_uid_in_conn(conn, inv_id, actual_fid, data_type, value, external_uid, now)
                else:
                    existing = conn.execute("SELECT id FROM findings WHERE dedup_key = ?", (dedup_key,)).fetchone()
                    actual_fid = existing["id"] if existing else fid
                    # Enrichir les colonnes temporelles / external_uid si elles étaient vides
                    if existing and (created_at_ext or updated_at_ext or closed_at_ext or external_uid):
                        conn.execute(
                            """
                            UPDATE findings SET
                                created_at_ext = CASE WHEN COALESCE(created_at_ext, '') = '' THEN ? ELSE created_at_ext END,
                                updated_at_ext = CASE WHEN COALESCE(updated_at_ext, '') = '' THEN ? ELSE updated_at_ext END,
                                closed_at_ext  = CASE WHEN COALESCE(closed_at_ext, '')  = '' THEN ? ELSE closed_at_ext  END,
                                external_uid   = CASE WHEN COALESCE(external_uid, '')   = '' THEN ? ELSE external_uid   END
                            WHERE id = ?
                            """,
                            (created_at_ext, updated_at_ext, closed_at_ext, external_uid, actual_fid),
                        )

                if url and cat != "contact":
                    url_to_fid[url] = actual_fid

                # Extraction automatique de triplets dans `relations`
                parent_fid = str(item.get("parent_finding_id", "") or "").strip()
                rel_inv = inv_id or "global"
                if parent_fid and parent_fid != actual_fid:
                    p_rel = custom_rel or "PIVOTED_FROM"
                    conn.execute(
                        """
                        INSERT OR IGNORE INTO relations
                        (inv_id, src_finding_id, relation_type, dst_finding_id, confidence, evidence, created_at)
                        VALUES (?, ?, ?, ?, ?, ?, ?)
                        """,
                        (rel_inv, parent_fid, p_rel, actual_fid, confidence, f"autopivot:{source}"[:160], now),
                    )
                if root_id and actual_fid != root_id:
                    if cat == "contact" and url and url in url_to_fid and url_to_fid[url] != actual_fid:
                        conn.execute(
                            """
                            INSERT OR IGNORE INTO relations
                            (inv_id, src_finding_id, relation_type, dst_finding_id, confidence, evidence, created_at)
                            VALUES (?, ?, ?, ?, ?, ?, ?)
                            """,
                            (rel_inv, url_to_fid[url], "CONTAINS_CONTACT", actual_fid, confidence, f"URL: {url[:160]}", now),
                        )
                    else:
                        rel_type = _infer_relation_type(target, cat, value or title, custom_rel=custom_rel)
                        conn.execute(
                            """
                            INSERT OR IGNORE INTO relations
                            (inv_id, src_finding_id, relation_type, dst_finding_id, confidence, evidence, created_at)
                            VALUES (?, ?, ?, ?, ?, ?, ?)
                            """,
                            (rel_inv, root_id, rel_type, actual_fid, confidence, f"{source}:{engine}"[:160], now),
                        )
            conn.commit()
        finally:
            conn.close()
    # Boucle d'auto-enrichissement (hors verrou DB) : apprendre les co-occurrences détectées
    # dans les contenus ingérés (CP <-> ville <-> département, etc.)
    _hint_locs = sorted(taxonomy.KNOWN_LOCATIONS, key=len, reverse=True)[:48]
    for blob in _learn_blobs:
        if not blob:
            continue
        if re.search(r"\d{5}", taxonomy.collapse_spaced_numbers(blob)):
            learn_cooccurrences_from_text(blob, source="ingest", inv_id=inv_id or "")
        else:
            blob_n = f" {taxonomy.normalize_text(blob)} "
            if any(f" {l} " in blob_n or f" {l}," in blob_n for l in _hint_locs):
                learn_cooccurrences_from_text(blob, source="ingest", inv_id=inv_id or "")
    tree_engine.invalidate_tree_cache()
    return inserted


def get_graph_data(inv_id="", limit=220, signal_only=False):
    """Retourne les nœuds, arêtes et la frise chronologique (timeline) pour la vue Graphe & Timeline."""
    init_db()
    with _DB_LOCK:
        conn = _connect()
        try:
            fam_clause = " AND (source = 'target_root' OR family IN ('family:direct', 'family:ecosystem'))" if signal_only else ""
            if inv_id:
                nodes = [
                    dict(r) for r in conn.execute(
                        f"SELECT * FROM findings WHERE inv_id = ?{fam_clause} ORDER BY COALESCE(observed_at, created_at) ASC LIMIT ?",
                        (inv_id, limit),
                    ).fetchall()
                ]
            else:
                nodes = [
                    dict(r) for r in conn.execute(
                        f"SELECT * FROM findings WHERE 1=1{fam_clause} ORDER BY created_at DESC LIMIT ?",
                        (limit,),
                    ).fetchall()
                ]

            node_ids = {n["id"] for n in nodes}
            edges = []
            if node_ids:
                placeholders = ",".join("?" for _ in node_ids)
                if inv_id:
                    raw_edges = conn.execute(
                        f"SELECT * FROM relations WHERE inv_id = ? AND src_finding_id IN ({placeholders}) AND dst_finding_id IN ({placeholders}) LIMIT 600",
                        [inv_id] + list(node_ids) + list(node_ids),
                    ).fetchall()
                else:
                    raw_edges = conn.execute(
                        f"SELECT * FROM relations WHERE src_finding_id IN ({placeholders}) AND dst_finding_id IN ({placeholders}) LIMIT 600",
                        list(node_ids) + list(node_ids),
                    ).fetchall()
                edges = [dict(r) for r in raw_edges]

            timeline = sorted(
                [
                    {
                        "id": n["id"],
                        "ts": n.get("created_at_ext") or n.get("observed_at") or n.get("created_at") or "",
                        "created_at_ext": n.get("created_at_ext") or "",
                        "updated_at_ext": n.get("updated_at_ext") or "",
                        "closed_at_ext": n.get("closed_at_ext") or "",
                        "external_uid": n.get("external_uid") or "",
                        "category": n.get("category", "web"),
                        "family": n.get("family", "family:ecosystem"),
                        "data_type": n.get("data_type", "type:web_page"),
                        "title": n.get("title") or n.get("value") or "",
                        "source": n.get("source", ""),
                        "confidence": n.get("confidence", 0.85),
                    }
                    for n in nodes
                    if n.get("source") != "target_root"
                ],
                key=lambda x: x["ts"],
            )

            # V2.3 / V2.6 : exposer les conflits actifs et le profil circadien
            node_map = {n["id"]: n for n in nodes}
            conflicts = []
            for e in edges:
                if str(e.get("relation_type") or "").upper() == "CONFLICTS_WITH":
                    sn = node_map.get(e["src_finding_id"]) or {}
                    dn = node_map.get(e["dst_finding_id"]) or {}
                    conflicts.append({
                        "id": e.get("id"),
                        "inv_id": e.get("inv_id", inv_id),
                        "src_id": e["src_finding_id"],
                        "dst_id": e["dst_finding_id"],
                        "src_title": sn.get("title") or sn.get("value") or e["src_finding_id"],
                        "src_url": sn.get("url") or "",
                        "src_family": sn.get("family") or "",
                        "dst_title": dn.get("title") or dn.get("value") or e["dst_finding_id"],
                        "dst_url": dn.get("url") or "",
                        "dst_family": dn.get("family") or "",
                        "confidence": e.get("confidence", 0.9),
                        "evidence": e.get("evidence") or "",
                        "resolved": "[ARBITRAGE HUMAIN" in str(e.get("evidence") or ""),
                    })

            temporal_profile = tree_engine.compute_temporal_profile(nodes)

            return {
                "nodes": nodes,
                "edges": edges,
                "timeline": timeline,
                "conflicts": conflicts,
                "temporal_profile": temporal_profile,
            }
        finally:
            conn.close()


def get_conflicts(inv_id=""):
    """V2.6 — Liste toutes les paires de contradictions CONFLICTS_WITH avec résumés des nœuds."""
    init_db()
    with _DB_LOCK:
        conn = _connect()
        try:
            if inv_id:
                rows = conn.execute(
                    "SELECT * FROM relations WHERE inv_id = ? AND relation_type = 'CONFLICTS_WITH' ORDER BY created_at DESC",
                    (inv_id,),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM relations WHERE relation_type = 'CONFLICTS_WITH' ORDER BY created_at DESC LIMIT 100"
                ).fetchall()
            out = []
            for r in rows:
                sn = conn.execute("SELECT id, title, value, url, family, confidence, created_at_ext FROM findings WHERE id = ?", (r["src_finding_id"],)).fetchone()
                dn = conn.execute("SELECT id, title, value, url, family, confidence, created_at_ext FROM findings WHERE id = ?", (r["dst_finding_id"],)).fetchone()
                if not sn or not dn:
                    continue
                out.append({
                    "id": r["id"],
                    "inv_id": r["inv_id"],
                    "src_id": sn["id"],
                    "dst_id": dn["id"],
                    "src_title": sn["title"] or sn["value"] or sn["id"],
                    "src_url": sn["url"] or "",
                    "src_family": sn["family"] or "",
                    "src_confidence": sn["confidence"] or 0.5,
                    "dst_title": dn["title"] or dn["value"] or dn["id"],
                    "dst_url": dn["url"] or "",
                    "dst_family": dn["family"] or "",
                    "dst_confidence": dn["confidence"] or 0.5,
                    "confidence": r["confidence"] or 0.9,
                    "evidence": r["evidence"] or "",
                    "resolved": "[ARBITRAGE HUMAIN" in str(r["evidence"] or ""),
                })
            return out
        finally:
            conn.close()


def resolve_conflict(inv_id, src_id, dst_id, action="confirm_homonym"):
    """
    V2.6 — Arbitrage humain sur une contradiction `CONFLICTS_WITH` :
      - `confirm_homonym` : confirme que les deux nœuds sont des homonymes distincts
        (marque le conflit validé + classe le nœud le plus faible en `family:homonym` + tag `qual:human_verified_homonym`).
      - `force_merge` : lève la contradiction `CONFLICTS_WITH` et fusionne les deux nœuds via `merge_findings`.
    """
    init_db()
    if not src_id or not dst_id or src_id == dst_id:
        return {"ok": False, "error": "Identifiants de conflit invalides."}

    act = (action or "").strip().lower()
    if act == "force_merge":
        with _DB_LOCK:
            conn = _connect()
            try:
                conn.execute(
                    """
                    DELETE FROM relations
                    WHERE relation_type = 'CONFLICTS_WITH'
                      AND ((src_finding_id = ? AND dst_finding_id = ?) OR (src_finding_id = ? AND dst_finding_id = ?))
                    """,
                    (src_id, dst_id, dst_id, src_id),
                )
                sn = conn.execute("SELECT id, confidence, anchor_score FROM findings WHERE id = ?", (src_id,)).fetchone()
                dn = conn.execute("SELECT id, confidence, anchor_score FROM findings WHERE id = ?", (dst_id,)).fetchone()
                conn.commit()
            finally:
                conn.close()
        if not sn or not dn:
            return {"ok": False, "error": "Un des deux nœuds est introuvable."}
        keep_id, merge_id = (src_id, dst_id) if float(sn["confidence"] or 0) >= float(dn["confidence"] or 0) else (dst_id, src_id)
        res = merge_findings(keep_id, merge_id)
        res["action"] = "force_merge"
        return res

    if act == "confirm_homonym":
        now = _utc_now_iso()
        with _DB_LOCK:
            conn = _connect()
            try:
                sn = conn.execute("SELECT id, inv_id, tags, confidence FROM findings WHERE id = ?", (src_id,)).fetchone()
                dn = conn.execute("SELECT id, inv_id, tags, confidence FROM findings WHERE id = ?", (dst_id,)).fetchone()
                if not sn or not dn:
                    return {"ok": False, "error": "Un des deux nœuds est introuvable."}
                weaker = dn if float(sn["confidence"] or 0) >= float(dn["confidence"] or 0) else sn
                rel_inv = inv_id or sn["inv_id"] or "global"
                # Mettre à jour ou créer l'arête CONFLICTS_WITH marquée arbitrée
                updated_rows = conn.execute(
                    """
                    UPDATE relations
                    SET evidence = CASE
                        WHEN INSTR(evidence, '[ARBITRAGE HUMAIN') > 0 THEN evidence
                        ELSE TRIM(evidence || ' [ARBITRAGE HUMAIN: Homonyme confirmé]')
                    END,
                    confidence = 1.0
                    WHERE relation_type = 'CONFLICTS_WITH'
                      AND ((src_finding_id = ? AND dst_finding_id = ?) OR (src_finding_id = ? AND dst_finding_id = ?))
                    """,
                    (src_id, dst_id, dst_id, src_id),
                ).rowcount
                if updated_rows == 0:
                    conn.execute(
                        """
                        INSERT OR IGNORE INTO relations
                        (inv_id, src_finding_id, relation_type, dst_finding_id, confidence, evidence, created_at)
                        VALUES (?, ?, 'CONFLICTS_WITH', ?, 1.0, '[ARBITRAGE HUMAIN: Homonyme confirmé]', ?)
                        """,
                        (rel_inv, src_id, dst_id, now),
                    )
                w_tags = set(taxonomy.parse_tags_field(weaker["tags"])) | {"qual:human_verified_homonym"}
                conn.execute(
                    "UPDATE findings SET family = 'family:homonym', tags = ? WHERE id = ?",
                    (taxonomy.serialize_tags(w_tags), weaker["id"]),
                )
                conn.commit()
            finally:
                conn.close()
        tree_engine.invalidate_tree_cache()
        return {"ok": True, "action": "confirm_homonym", "homonym_id": weaker["id"], "src_id": src_id, "dst_id": dst_id}

    return {"ok": False, "error": f"Action d'arbitrage inconnue : {action}"}


def merge_findings(keep_id, merge_id):
    """Fusionne deux nœuds du graphe : conserve keep_id, réassigne les relations et supprime merge_id."""
    init_db()
    if not keep_id or not merge_id or keep_id == merge_id:
        return {"ok": False, "error": "Sélectionnez deux nœuds distincts à fusionner."}

    with _DB_LOCK:
        conn = _connect()
        try:
            keep = conn.execute("SELECT * FROM findings WHERE id = ?", (keep_id,)).fetchone()
            drop = conn.execute("SELECT * FROM findings WHERE id = ?", (merge_id,)).fetchone()
            if not keep or not drop:
                return {"ok": False, "error": "Un des deux nœuds est introuvable dans le coffre."}

            # Réassigner les relations entrantes et sortantes vers keep_id (sans doublons ni auto-boucles)
            rel_rows = conn.execute(
                "SELECT * FROM relations WHERE src_finding_id = ? OR dst_finding_id = ?",
                (merge_id, merge_id),
            ).fetchall()
            for r in rel_rows:
                new_src = keep_id if r["src_finding_id"] == merge_id else r["src_finding_id"]
                new_dst = keep_id if r["dst_finding_id"] == merge_id else r["dst_finding_id"]
                if new_src != new_dst:
                    conn.execute(
                        """
                        INSERT OR IGNORE INTO relations
                        (inv_id, src_finding_id, relation_type, dst_finding_id, confidence, evidence, created_at)
                        VALUES (?, ?, ?, ?, ?, ?, ?)
                        """,
                        (r["inv_id"], new_src, r["relation_type"], new_dst, r["confidence"], r["evidence"], r["created_at"]),
                    )
                conn.execute("DELETE FROM relations WHERE id = ?", (r["id"],))

            # Fusionner tags, snippet et confidence
            keep_tags = set(taxonomy.parse_tags_field(keep["tags"]))
            drop_tags = set(taxonomy.parse_tags_field(drop["tags"]))
            merged_tags = taxonomy.serialize_tags(keep_tags | drop_tags | {"fusionné"})
            merged_snippet = (keep["snippet"] or "").strip()
            if drop["value"] and drop["value"] != keep["value"]:
                merged_snippet = f"{merged_snippet} | Fusionné avec : {drop['value']}".strip(" |")
            merged_conf = max(float(keep["confidence"] or 0.85), float(drop["confidence"] or 0.85))

            conn.execute(
                "UPDATE findings SET tags = ?, snippet = ?, confidence = ? WHERE id = ?",
                (merged_tags, merged_snippet[:1000], merged_conf, keep_id),
            )
            conn.execute("DELETE FROM findings WHERE id = ?", (merge_id,))
            conn.execute("DELETE FROM vault_fts WHERE ref_type = 'finding' AND ref_id IN (?, ?)", (merge_id, keep_id))
            fts_content = " ".join([
                str(keep["value"] or ""),
                str(keep["url"] or ""),
                merged_snippet[:1000],
                " ".join(taxonomy.parse_tags_field(merged_tags)),
                str(keep["family"] or ""),
                str(keep["engine"] or ""),
            ])
            conn.execute(
                "INSERT INTO vault_fts (ref_type, ref_id, target, category, title, content) VALUES (?, ?, ?, ?, ?, ?)",
                ("finding", keep_id, keep["target"] or "", keep["category"] or "web", keep["title"] or keep["value"] or "", fts_content),
            )
            conn.commit()
            tree_engine.invalidate_tree_cache()
            return {"ok": True, "kept_id": keep_id, "merged_id": merge_id}
        finally:
            conn.close()


# ==============================================================================
# Détection des Corrélations Critiques (déléguée à vault_correlator.py)
# ==============================================================================
def get_critical_correlations(inv_id=""):
    """Détecte les alertes hautes (valeur exposée dans leak + identity/infra) et pivots cross-domaines."""
    init_db()
    with _DB_LOCK:
        conn = _connect()
        try:
            return vault_correlator.get_critical_correlations_in_conn(conn, inv_id=inv_id)
        finally:
            conn.close()


# ==============================================================================
# Archivage Hors-Ligne, Rendu SPA Headless & Vérification d'Intégrité
# ==============================================================================
def _send_to_archivebox(url, tags="osint"):
    """Envoie optionnellement l'URL vers ArchiveBox local (:8000) s'il est disponible."""
    try:
        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            urllib.request.HTTPCookieProcessor(),
        )
        req_get = urllib.request.Request(f"{ARCHIVEBOX_URL}/add/", headers={"User-Agent": "OSINT-Hub/1.0"})
        with opener.open(req_get, timeout=5) as r:
            page = r.read().decode("utf-8", errors="replace")
        m = re.search(r'name=["\']csrfmiddlewaretoken["\']\s+value=["\']([^"\']+)["\']', page)
        if not m:
            return False
        payload = urllib.parse.urlencode({
            "csrfmiddlewaretoken": m.group(1),
            "url": url,
            "tag": tags,
            "depth": "0",
        }).encode("utf-8")
        req_post = urllib.request.Request(
            f"{ARCHIVEBOX_URL}/add/",
            data=payload,
            headers={
                "User-Agent": "OSINT-Hub/1.0",
                "Content-Type": "application/x-www-form-urlencoded",
                "Referer": f"{ARCHIVEBOX_URL}/add/",
            },
            method="POST",
        )
        with opener.open(req_post, timeout=8) as resp:
            return resp.status in (200, 201, 302)
    except Exception:
        return False


def _render_via_headless(url, screenshot=True):
    """Appelle le micro-conteneur headless-renderer (:8092) si disponible (fallback silencieux sinon)."""
    try:
        payload = json.dumps({"url": url, "screenshot": screenshot}).encode("utf-8")
        req = urllib.request.Request(
            f"{RENDERER_URL}/render",
            data=payload,
            headers={"Content-Type": "application/json", "User-Agent": "OSINT-Hub/1.0"},
            method="POST",
        )
        with _DIRECT_OPENER.open(req, timeout=35) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="replace"))
            if isinstance(data, dict) and data.get("ok"):
                return data
    except Exception:
        pass
    return None


def _run_webcheck_async(url, inv_id, target):
    def _worker():
        try:
            wc = webcheck.run_webcheck(url, timeout=6.0)
            if wc.get("ok"):
                wc_findings = webcheck.webcheck_to_findings(wc, target=target)
                if wc_findings:
                    store_findings(inv_id or "webcheck", target or wc.get("host", ""), wc_findings)
        except Exception:
            pass

    threading.Thread(target=_worker, daemon=True).start()


def archive_url(
    url,
    title="",
    inv_id="",
    target="",
    vpn_ip="Inconnue",
    send_archivebox=True,
    visual_capture=False,
    run_webcheck_audit=True,
):
    """Capture une page web hors-ligne via le tunnel VPN, scelle en HMAC-SHA256 et indexe dans FTS5."""
    init_db()
    url = (url or "").strip()
    if not url.startswith(("http://", "https://")):
        return {"ok": False, "error": "URL invalide (doit commencer par http:// ou https://)."}

    raw_bytes = b""
    content_type = "text/html"
    fetch_err = None

    try:
        req = urllib.request.Request(
            url,
            headers={
                "User-Agent": "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0",
                "Accept": "text/html,application/xhtml+xml,text/plain;q=0.9,*/*;q=0.8",
            },
        )
        with _DIRECT_OPENER.open(req, timeout=18) as resp:
            raw_bytes = resp.read(5 * 1024 * 1024)
            content_type = resp.headers.get("Content-Type", "text/html")
    except Exception as exc:
        fetch_err = str(exc)

    decoded = raw_bytes.decode("utf-8", errors="replace") if raw_bytes else ""
    clean_text = ""
    extracted_title = ""

    if raw_bytes and ("html" in content_type.lower() or "<html" in decoded[:500].lower()):
        extractor = _TextExtractor()
        try:
            extractor.feed(decoded)
        except Exception:
            pass
        clean_text = extractor.get_text()
        extracted_title = extractor.title
    elif raw_bytes:
        clean_text = decoded[:200000]

    # Bascule automatique vers headless-renderer (:8092) si capture visuelle demandée, échec urllib ou SPA JS
    needs_spa = visual_capture or (not raw_bytes) or (
        "html" in content_type.lower()
        and (len(clean_text) < 1500 or any(m in decoded.lower() for m in SPA_MARKERS))
    )
    screenshot_bytes = None
    rendered_by_headless = False

    if needs_spa:
        rendered = _render_via_headless(url, screenshot=True)
        if rendered:
            rendered_by_headless = True
            if rendered.get("html"):
                raw_bytes = rendered["html"].encode("utf-8", errors="replace")
                decoded = rendered["html"]
                extractor = _TextExtractor()
                try:
                    extractor.feed(decoded)
                except Exception:
                    pass
                clean_text = extractor.get_text()
                extracted_title = extractor.title or extracted_title
            if rendered.get("screenshot_png_b64"):
                try:
                    screenshot_bytes = base64.b64decode(rendered["screenshot_png_b64"])
                except Exception:
                    screenshot_bytes = None

    if not raw_bytes:
        return {"ok": False, "error": f"Capture impossible ({fetch_err or 'contenu vide'})"}

    final_title = title.strip() or extracted_title or url
    sha256_hex = hashlib.sha256(raw_bytes).hexdigest()
    captured_at = _utc_now_iso()
    arch_id = uuid.uuid4().hex[:12]
    target_val = target or urllib.parse.urlparse(url).hostname or "general"
    target_slug = slugify(target_val)
    folder = ARCHIVES_DIR / target_slug
    folder.mkdir(parents=True, exist_ok=True)

    hmac_seal = compute_hmac_seal(sha256_hex, captured_at, vpn_ip, target_val)
    integrity_block = format_integrity_block(sha256_hex, captured_at, vpn_ip, hmac_seal)

    html_rel = f"{target_slug}/{arch_id}.html"
    txt_rel = f"{target_slug}/{arch_id}.txt"
    png_rel = ""
    html_file = ARCHIVES_DIR / html_rel
    txt_file = ARCHIVES_DIR / txt_rel

    html_file.write_bytes(raw_bytes)
    if screenshot_bytes:
        png_rel = f"{target_slug}/{arch_id}.png"
        (ARCHIVES_DIR / png_rel).write_bytes(screenshot_bytes)

    txt_file.write_text(
        f"# {final_title}\nURL: {url}\nDate UTC: {captured_at}\n"
        f"IP VPN: {vpn_ip}\nSHA-256: {sha256_hex}\n\n{integrity_block}\n\n{'=' * 72}\n\n{clean_text}\n",
        encoding="utf-8",
    )

    ab_sent = 1 if (send_archivebox and _send_to_archivebox(url, tags=target_slug)) else 0
    excerpt = clean_text[:320].replace("\n", " ")

    with _DB_LOCK:
        conn = _connect()
        try:
            conn.execute(
                """
                INSERT INTO archives
                (id, inv_id, target, url, title, sha256, vpn_ip, captured_at, html_path, text_path, text_excerpt, size_bytes, archivebox_sent, hmac_seal, screenshot_path)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    arch_id, inv_id, target_val, url, final_title, sha256_hex, vpn_ip,
                    captured_at, html_rel, txt_rel, excerpt, len(raw_bytes), ab_sent, hmac_seal, png_rel,
                ),
            )
            conn.execute("UPDATE findings SET archive_id = ? WHERE url = ?", (arch_id, url))
            # Ajouter qual:archived_offline aux findings liés à cette URL
            linked_rows = conn.execute("SELECT id, tags FROM findings WHERE url = ?", (url,)).fetchall()
            for lr in linked_rows:
                tlist = taxonomy.parse_tags_field(lr["tags"])
                if "qual:archived_offline" not in tlist:
                    tlist.append("qual:archived_offline")
                    conn.execute("UPDATE findings SET tags = ? WHERE id = ?", (taxonomy.serialize_tags(tlist), lr["id"]))
            conn.execute(
                "INSERT INTO vault_fts (ref_type, ref_id, target, category, title, content) VALUES (?, ?, ?, ?, ?, ?)",
                ("archive", arch_id, target_val, "archive", final_title, f"{url} {clean_text[:50000]}"),
            )
            conn.commit()
        finally:
            conn.close()
    tree_engine.invalidate_tree_cache()

    if run_webcheck_audit:
        _run_webcheck_async(url, inv_id, target_val)

    return {
        "ok": True,
        "archive": {
            "id": arch_id,
            "url": url,
            "title": final_title,
            "sha256": sha256_hex,
            "hmac_seal": hmac_seal,
            "vpn_ip": vpn_ip,
            "captured_at": captured_at,
            "size_bytes": len(raw_bytes),
            "archivebox_sent": bool(ab_sent),
            "has_screenshot": bool(png_rel),
            "rendered_headless": rendered_by_headless,
        },
    }


def verify_archive(arch_id):
    """Revérifie l'authenticité et la non-altération d'une archive sur disque (SHA-256 + HMAC-SHA256)."""
    init_db()
    with _DB_LOCK:
        conn = _connect()
        try:
            row = conn.execute("SELECT * FROM archives WHERE id = ?", (arch_id,)).fetchone()
            if not row:
                return {"ok": False, "valid": False, "error": "Archive introuvable."}
            info = dict(row)
        finally:
            conn.close()

    html_file = ARCHIVES_DIR / info["html_path"]
    txt_file = ARCHIVES_DIR / info["text_path"]
    if not html_file.exists():
        return {"ok": False, "valid": False, "error": "Fichier HTML manquant sur disque."}

    actual_sha256 = hashlib.sha256(html_file.read_bytes()).hexdigest()
    sha256_match = hmac.compare_digest(actual_sha256, info.get("sha256", ""))

    stored_seal = info.get("hmac_seal") or ""
    expected_seal = compute_hmac_seal(
        actual_sha256,
        info.get("captured_at", ""),
        info.get("vpn_ip", "Inconnue"),
        info.get("target", ""),
    )
    if stored_seal:
        hmac_match = hmac.compare_digest(expected_seal, stored_seal)
    else:
        # Archives créées avant la mise à niveau HMAC
        hmac_match = False

    text_seal_present = False
    if txt_file.exists():
        txt_content = txt_file.read_text(encoding="utf-8", errors="replace")
        text_seal_present = bool(stored_seal and f"HMAC-SEAL      : {stored_seal}" in txt_content)

    valid = sha256_match and (hmac_match if stored_seal else True)
    return {
        "ok": True,
        "valid": valid,
        "archive_id": arch_id,
        "sha256_match": sha256_match,
        "hmac_sealed": bool(stored_seal),
        "hmac_match": hmac_match,
        "text_seal_present": text_seal_present,
        "sha256": actual_sha256,
        "captured_at": info.get("captured_at", ""),
        "vpn_ip": info.get("vpn_ip", ""),
        "message": (
            "Intégrité cryptographique VALIDÉE (SHA-256 + HMAC-SHA256 intacts)."
            if (valid and stored_seal)
            else ("SHA-256 intact (archive antérieure au scellement HMAC)." if valid else "ALERTE : altération détectée sur cette archive !")
        ),
    }


def verify_all_archives(inv_id=""):
    """Revérifie en lot l'intégrité cryptographique (SHA-256 + HMAC-SHA256) de toutes les archives."""
    init_db()
    with _DB_LOCK:
        conn = _connect()
        try:
            if inv_id:
                rows = conn.execute("SELECT id, title, url FROM archives WHERE inv_id = ? ORDER BY captured_at DESC", (inv_id,)).fetchall()
            else:
                rows = conn.execute("SELECT id, title, url FROM archives ORDER BY captured_at DESC LIMIT 200").fetchall()
            ids = [dict(r) for r in rows]
        finally:
            conn.close()

    results = []
    valid_count = 0
    tampered_count = 0
    for item in ids:
        res = verify_archive(item["id"])
        res["title"] = item["title"]
        res["url"] = item["url"]
        results.append(res)
        if res.get("valid"):
            valid_count += 1
        else:
            tampered_count += 1
    return {
        "ok": True,
        "total": len(results),
        "valid": valid_count,
        "tampered": tampered_count,
        "results": results,
    }


def get_investigation_vault_summary(inv_id):
    """Récupère l'ensemble des découvertes classées, l'arbre récursif, corrélations et archives scellées d'un dossier."""
    init_db()
    with _DB_LOCK:
        conn = _connect()
        try:
            findings = [
                dict(r) for r in conn.execute(
                    "SELECT * FROM findings WHERE inv_id = ? AND source != 'target_root' ORDER BY category, created_at DESC LIMIT 400",
                    (inv_id,),
                ).fetchall()
            ]
            archives = [
                dict(r) for r in conn.execute(
                    "SELECT * FROM archives WHERE inv_id = ? ORDER BY captured_at DESC LIMIT 100",
                    (inv_id,),
                ).fetchall()
            ]
            rel_count = conn.execute("SELECT COUNT(*) FROM relations WHERE inv_id = ?", (inv_id,)).fetchone()[0]
        finally:
            conn.close()

    by_category = {}
    for f in findings:
        f["tags_list"] = taxonomy.parse_tags_field(f.get("tags"))
        by_category.setdefault(f.get("category", "web"), []).append(f)

    tree_data = get_vault_tree(inv_id=inv_id) if inv_id else {"tree": [], "stats": {}}

    return {
        "findings_count": len(findings),
        "relations_count": rel_count,
        "by_category": by_category,
        "hierarchical_tree": tree_data.get("tree", []),
        "tree_stats": tree_data.get("stats", {}),
        "archives": archives,
        "correlations": get_critical_correlations(inv_id=inv_id),
    }


def archive_batch_async(urls_items, inv_id="", target="", vpn_ip="Inconnue"):
    """
    Archive en arrière-plan une liste d'URLs (ex: Top 5 d'une recherche ou branche d'arbre).
    Ne déclenche Web-Check automatique que si la cible est un domaine correspondant à l'hôte archivé
    (évite de polluer une enquête personne avec les SAN TLS de sites tiers génériques).
    """
    t_spec = taxonomy.parse_target_spec(target) if target else None
    t_reg = t_spec.get("registrable_domain", "") if (t_spec and t_spec.get("kind") == "domain") else ""

    def _worker():
        for item in urls_items[:10]:
            u = item.get("url", "")
            t = item.get("title", "")
            if u:
                host_reg = taxonomy.extract_registrable_domain(u)
                should_wc = bool(t_reg and host_reg and host_reg == t_reg)
                archive_url(
                    u, title=t, inv_id=inv_id, target=target, vpn_ip=vpn_ip,
                    send_archivebox=True, run_webcheck_audit=should_wc,
                )

    threading.Thread(target=_worker, daemon=True).start()


def get_vault_stats():
    init_db()
    with _DB_LOCK:
        conn = _connect()
        try:
            total_f = conn.execute("SELECT COUNT(*) FROM findings WHERE source != 'target_root'").fetchone()[0]
            total_a = conn.execute("SELECT COUNT(*) FROM archives").fetchone()[0]
            total_r = conn.execute("SELECT COUNT(*) FROM relations").fetchone()[0]
            rows = conn.execute(
                "SELECT category, COUNT(*) AS c FROM findings WHERE source != 'target_root' GROUP BY category"
            ).fetchall()
            by_cat = {r["category"]: r["c"] for r in rows}
            cache_row = conn.execute(
                "SELECT COUNT(*) AS c, COALESCE(SUM(hit_count), 0) AS h FROM external_call_cache"
            ).fetchone()
            terms_row = conn.execute("SELECT COUNT(*) AS c, COALESCE(SUM(evidence), 0) AS e FROM term_index").fetchone()
            return {
                "findings": total_f,
                "archives": total_a,
                "relations": total_r,
                "by_category": by_cat,
                "cached_calls": cache_row["c"] if cache_row else 0,
                "cache_hits": cache_row["h"] if cache_row else 0,
                "terms": terms_row["c"] if terms_row else 0,
                "term_evidence": terms_row["e"] if terms_row else 0,
            }
        finally:
            conn.close()


def _filter_findings_by_tags(findings, tags):
    """Filtre une liste de findings pour ne conserver que ceux portant tous les tags demandés."""
    req = taxonomy.parse_tags_field(tags)
    if not req:
        return findings
    req_set = set(req)
    matched = []
    for f in findings:
        f_tags = set(taxonomy.parse_tags_field(f.get("tags")))
        if f.get("data_type"):
            f_tags.add(f["data_type"])
        if f.get("data_domain"):
            f_tags.add(f["data_domain"])
        if f.get("family"):
            f_tags.add(f["family"])
        if req_set.issubset(f_tags):
            matched.append(f)
    return matched


# ==============================================================================
# Spec 06 — Index des termes auto-enrichi (boucle d'apprentissage : CP <-> ville <-> département,
# alimentée par les termes de recherche saisis ET les termes détectés dans les contenus ingérés)
# ==============================================================================
def learn_term(term, kind="", label="", expansions=None, source="", inv_id=""):
    """Upsert d'un terme appris : chaque co-occurrence détectée ou confirmation utilisateur ajoute +1 preuve."""
    init_db()
    t = taxonomy.normalize_text(term)
    if not t or len(t) > 80:
        return False
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    exps = sorted({taxonomy.normalize_text(e) for e in (expansions or []) if e and taxonomy.normalize_text(e) != t})
    with _DB_LOCK:
        conn = _connect()
        try:
            row = conn.execute(
                "SELECT label, expansions, evidence, sources FROM term_index WHERE term_norm = ?", (t,)
            ).fetchone()
            if row:
                old_exps = set(json.loads(row["expansions"] or "[]"))
                merged = sorted(old_exps | set(exps))
                srcs = sorted({s for s in (row["sources"] or "").split(",") if s} | ({source} if source else set()))
                conn.execute(
                    "UPDATE term_index SET label = ?, expansions = ?, evidence = ?, sources = ?, last_seen = ? WHERE term_norm = ?",
                    (label or row["label"], json.dumps(merged, ensure_ascii=False), int(row["evidence"]) + 1, ",".join(srcs[:12]), now, t),
                )
            else:
                conn.execute(
                    "INSERT INTO term_index (term_norm, kind, label, expansions, evidence, sources, inv_id, first_seen, last_seen) VALUES (?,?,?,?,?,?,?,?,?)",
                    (t, kind, label, json.dumps(exps, ensure_ascii=False), 1, (source or "")[:60], inv_id or "", now, now),
                )
            conn.commit()
            return True
        finally:
            conn.close()


def learn_cooccurrences_from_text(text, source="", inv_id=""):
    """Apprend dans `term_index` les co-occurrences d'un texte (requête saisie ou contenu détecté)."""
    pairs = taxonomy.extract_term_cooccurrences(text)
    n = 0
    for p in pairs:
        if learn_term(p["term"], kind=p.get("kind", ""), label=p.get("label", ""), expansions=[p["expansion"]], source=source or "auto", inv_id=inv_id):
            n += 1
    if n:
        tree_engine.invalidate_tree_cache()
    return n


def learn_name_pairing(target, inv_id=""):
    """Boucle nom+prénom : si la cible parse en personne, chaque token du nom apprend les
    autres tokens comme expansions (ex. « guillaume anguenot » -> guillaume <-> anguenot,
    kind=name, libellé « Nom complet : ... »)."""
    try:
        spec = taxonomy.parse_target_spec(str(target or ""))
    except Exception:
        return 0
    if spec.get("kind") != "person":
        return 0
    core = str(spec.get("core_entity") or "").strip()
    tokens = [t for t in taxonomy.normalize_text(core).split() if len(t) > 1]
    if len(tokens) < 2:
        return 0
    n = 0
    label = f"Nom complet : {core}"
    for tok in tokens:
        others = [o for o in tokens if o != tok]
        if learn_term(tok, kind="name", label=label, expansions=others, source="query", inv_id=inv_id or ""):
            n += 1
    if n:
        tree_engine.invalidate_tree_cache()
    return n


def get_term(term_norm):
    """Retourne la ligne `term_index` d'un terme (avec expansions décodées) ou None."""
    init_db()
    t = taxonomy.normalize_text(term_norm)
    if not t:
        return None
    with _DB_LOCK:
        conn = _connect()
        try:
            row = conn.execute("SELECT * FROM term_index WHERE term_norm = ?", (t,)).fetchone()
            if not row:
                return None
            d = dict(row)
            d["expansions"] = json.loads(d.get("expansions") or "[]")
            return d
        finally:
            conn.close()


def term_lookup(term_norm):
    """Expansions apprises d'un terme — utilisées pour enrichir les libellés des micro-tags (chips)."""
    row = get_term(term_norm)
    return list(row["expansions"]) if row else []


def search_terms(q="", limit=12):
    """Autocomplétion globale : termes appris (preuve d'abord) + indices statiques (CP -> département, villes connues)."""
    init_db()
    qn = taxonomy.normalize_text(taxonomy.collapse_spaced_numbers(q or ""))
    out = []
    if qn:
        with _DB_LOCK:
            conn = _connect()
            try:
                rows = conn.execute(
                    "SELECT term_norm, kind, label, expansions, evidence FROM term_index WHERE term_norm LIKE ? ORDER BY evidence DESC, last_seen DESC LIMIT ?",
                    (qn + "%", limit),
                ).fetchall()
            finally:
                conn.close()
        for r in rows:
            out.append({
                "term": r["term_norm"], "kind": r["kind"], "label": r["label"] or r["term_norm"],
                "expansions": json.loads(r["expansions"] or "[]"), "evidence": r["evidence"],
            })
    if qn.isdigit() and len(qn) == 5:
        dept = taxonomy.postal_to_department(qn)
        if dept:
            out.insert(0, {"term": qn, "kind": "postal_code", "label": f"CP {qn} — {dept}", "expansions": [taxonomy.normalize_text(dept)], "evidence": 0})
    seen = {t["term"] for t in out}
    if qn:
        for loc in sorted(taxonomy.KNOWN_LOCATIONS, key=len, reverse=True):
            if len(out) >= limit:
                break
            if loc.startswith(qn) and loc not in seen:
                out.append({"term": loc, "kind": "location", "label": loc.capitalize(), "expansions": term_lookup(loc), "evidence": 0})
                seen.add(loc)
    return out


def get_terms_for_inv(inv_id="", max_findings=300):
    """
    Termes du dossier regroupés par catégorie (location, postal_code, role, year…), enrichis par
    l'index appris : chaque entrée {term, kind, label, count, evidence, expansions}, triée par
    fréquence dans le dossier puis preuve (ex. Colmar, puis Mulhouse, puis les zones/départements).
    """
    init_db()
    groups = {}
    if inv_id:
        with _DB_LOCK:
            conn = _connect()
            try:
                rows = conn.execute(
                    "SELECT title, value, url, snippet FROM findings WHERE inv_id = ? AND source != 'target_root' LIMIT ?",
                    (inv_id, max_findings),
                ).fetchall()
            finally:
                conn.close()
        dept_norms = {normalize_text_safe(d) for d in taxonomy.DEPARTMENTS.values()}
        for r in rows:
            blob = f"{r['title']} {r['value']} {r['snippet']} {r['url']}"
            norm = taxonomy.normalize_text(taxonomy.collapse_spaced_numbers(blob))
            padded = f" {norm} "
            counts = {}
            for p in taxonomy.extract_term_cooccurrences(blob):
                key = (p["term"], p["kind"])
                counts[key] = counts.get(key, 0) + 1
            for loc in taxonomy.KNOWN_LOCATIONS:
                if f" {loc} " in padded or f" {loc}," in padded:
                    counts[(loc, "location")] = counts.get((loc, "location"), 0) + 1
            for cp in taxonomy.POSTAL_RE.findall(norm)[:5]:
                counts[(cp, "postal_code")] = counts.get((cp, "postal_code"), 0) + 1
            for y in taxonomy.YEAR_RE.findall(blob)[:5]:
                counts[(y, "year")] = counts.get((y, "year"), 0) + 1
            for role in taxonomy.MULTIWORD_ROLES:
                if f" {role} " in padded:
                    counts[(role, "role")] = counts.get((role, "role"), 0) + 1
            for role in taxonomy.SINGLE_ROLES:
                if f" {role} " in padded:
                    counts[(role, "role")] = counts.get((role, "role"), 0) + 1
            for (term, kind), cnt in counts.items():
                g = groups.setdefault(kind, {})
                if term in g:
                    g[term]["count"] += cnt
                    continue
                row = get_term(term)
                dept = taxonomy.postal_to_department(term) if kind == "postal_code" else ""
                if row and row.get("label"):
                    label = row["label"]
                elif dept:
                    label = f"CP {term} — {dept}"
                else:
                    label = term.capitalize()
                g[term] = {
                    "term": term, "kind": kind, "label": label, "count": cnt,
                    "evidence": (row["evidence"] if row else 0),
                    "expansions": (row["expansions"] if row else ([taxonomy.normalize_text(dept)] if dept else [])),
                }
    # Termes appris pour ce dossier (requêtes saisies, co-occurrences, nom+prénom) :
    # on les fusionne dans leur catégorie (ex. kind=name -> groupe « Noms »)
    if inv_id:
        with _DB_LOCK:
            conn = _connect()
            try:
                learned = conn.execute(
                    "SELECT term_norm, kind, label, expansions, evidence, sources FROM term_index WHERE inv_id = ?",
                    (inv_id,),
                ).fetchall()
            finally:
                conn.close()
        for row in learned:
            kind = row["kind"] or "flux"
            g = groups.setdefault(kind, {})
            if row["term_norm"] in g:
                g[row["term_norm"]]["evidence"] = max(g[row["term_norm"]]["evidence"], int(row["evidence"] or 0))
                continue
            g[row["term_norm"]] = {
                "term": row["term_norm"], "kind": kind,
                "label": row["label"] or row["term_norm"].capitalize(),
                "count": 0, "evidence": int(row["evidence"] or 0),
                "expansions": json.loads(row["expansions"] or "[]"),
            }
    result = {
        kind: sorted(g.values(), key=lambda x: (-x["count"], -x["evidence"], x["term"]))[:40]
        for kind, g in groups.items()
    }
    return {"ok": True, "inv_id": inv_id, "groups": result, "total_terms": sum(len(v) for v in result.values())}


def normalize_text_safe(s):
    return taxonomy.normalize_text(s)


def _attach_display_chips(findings):
    """Spec 06 (cahier UX §6.1) — ajoute `display_chips` à chaque finding retourné (léger, déterministe)."""
    for f in findings or []:
        if isinstance(f, dict) and "display_chips" not in f:
            f["display_chips"] = taxonomy.build_display_chips(f, term_lookup=term_lookup)
        if isinstance(f, dict):
            f["tags_count"] = len(f.get("display_chips") or [])
    return findings


def search_vault(query="", category="", inv_id="", tags=None, limit=150):
    init_db()
    q = (query or "").strip()
    cat = (category or "").strip().lower()
    req_tags = taxonomy.parse_tags_field(tags) if tags else []
    fetch_limit = min(800, limit * 4) if req_tags else limit

    with _DB_LOCK:
        conn = _connect()
        try:
            if q:
                tokens = [re.sub(r'["*]+', "", tok).strip() for tok in q.split() if tok.strip()]
                tokens = [t for t in tokens if t]
                fts_rows = None
                if tokens:
                    safe_q = " ".join(f'"{t}"*' for t in tokens)
                    try:
                        fts_rows = conn.execute(
                            "SELECT ref_type, ref_id FROM vault_fts WHERE vault_fts MATCH ? LIMIT ?",
                            (safe_q, fetch_limit),
                        ).fetchall()
                    except sqlite3.OperationalError:
                        fts_rows = None

                if fts_rows is not None:
                    f_ids = [r["ref_id"] for r in fts_rows if r["ref_type"] == "finding"]
                    a_ids = [r["ref_id"] for r in fts_rows if r["ref_type"] == "archive"]

                    findings = []
                    if f_ids:
                        placeholders = ",".join("?" for _ in f_ids)
                        sql = f"SELECT * FROM findings WHERE source != 'target_root' AND id IN ({placeholders})"
                        params = list(f_ids)
                        if cat and cat != "all":
                            sql += " AND category = ?"
                            params.append(cat)
                        if inv_id:
                            sql += " AND inv_id = ?"
                            params.append(inv_id)
                        sql += " ORDER BY created_at DESC LIMIT ?"
                        params.append(fetch_limit)
                        findings = [dict(r) for r in conn.execute(sql, params).fetchall()]

                    archives = []
                    if a_ids:
                        placeholders = ",".join("?" for _ in a_ids)
                        a_sql = f"SELECT * FROM archives WHERE id IN ({placeholders})"
                        a_params = list(a_ids)
                        if inv_id:
                            a_sql += " AND inv_id = ?"
                            a_params.append(inv_id)
                        a_sql += " ORDER BY captured_at DESC LIMIT ?"
                        a_params.append(limit)
                        archives = [dict(r) for r in conn.execute(a_sql, a_params).fetchall()]

                    if req_tags:
                        findings = _filter_findings_by_tags(findings, req_tags)[:limit]
                    return {"findings": _attach_display_chips(findings), "archives": archives}

                # Fallback résilient LIKE si la syntaxe FTS5 échoue sur des caractères spéciaux
                like_q = f"%{q}%"
                sql = "SELECT * FROM findings WHERE source != 'target_root' AND (title LIKE ? OR value LIKE ? OR url LIKE ? OR snippet LIKE ? OR tags LIKE ?)"
                params = [like_q, like_q, like_q, like_q, like_q]
                if cat and cat != "all":
                    sql += " AND category = ?"
                    params.append(cat)
                if inv_id:
                    sql += " AND inv_id = ?"
                    params.append(inv_id)
                sql += " ORDER BY created_at DESC LIMIT ?"
                params.append(fetch_limit)
                findings = [dict(r) for r in conn.execute(sql, params).fetchall()]

                a_sql = "SELECT * FROM archives WHERE (title LIKE ? OR url LIKE ? OR text_excerpt LIKE ?)"
                a_params = [like_q, like_q, like_q]
                if inv_id:
                    a_sql += " AND inv_id = ?"
                    a_params.append(inv_id)
                a_sql += " ORDER BY captured_at DESC LIMIT ?"
                a_params.append(limit)
                archives = [dict(r) for r in conn.execute(a_sql, a_params).fetchall()]
                if req_tags:
                    findings = _filter_findings_by_tags(findings, req_tags)[:limit]
                return {"findings": _attach_display_chips(findings), "archives": archives}

            sql = "SELECT * FROM findings WHERE source != 'target_root'"
            params = []
            if cat and cat != "all":
                sql += " AND category = ?"
                params.append(cat)
            if inv_id:
                sql += " AND inv_id = ?"
                params.append(inv_id)
            sql += " ORDER BY created_at DESC LIMIT ?"
            params.append(fetch_limit)
            findings = [dict(r) for r in conn.execute(sql, params).fetchall()]

            a_sql = "SELECT * FROM archives WHERE 1=1"
            a_params = []
            if inv_id:
                a_sql += " AND inv_id = ?"
                a_params.append(inv_id)
            a_sql += " ORDER BY captured_at DESC LIMIT ?"
            a_params.append(limit)
            archives = [dict(r) for r in conn.execute(a_sql, a_params).fetchall()]

            if req_tags:
                findings = _filter_findings_by_tags(findings, req_tags)[:limit]
            return {"findings": _attach_display_chips(findings), "archives": archives}
        finally:
            conn.close()


# ==============================================================================
# Arbre Récursif Multi-Paliers, Compteurs de Tags & Reclassification
# ==============================================================================
def extend_investigation_root_target(inv_id, new_target):
    """
    Spec 06 (cahier UX §6.1, mode incrémental) — Fait évoluer la cible racine d'un dossier
    existant (`target` + `dedup_key`) pour que la reclassification intègre les nouveaux
    tags ajoutés comme qualificateurs (corroboration C(v)). Idempotent.
    """
    init_db()
    new_target = str(new_target or "").strip()
    if not inv_id or not new_target:
        return False
    with _DB_LOCK:
        conn = _connect()
        try:
            row = conn.execute(
                "SELECT id FROM findings WHERE inv_id = ? AND source = 'target_root' ORDER BY created_at ASC LIMIT 1",
                (inv_id,),
            ).fetchone()
            if not row:
                return False
            root_id = row["id"]
            already = conn.execute(
                "SELECT id FROM findings WHERE inv_id = ? AND source = 'target_root' AND target = ?",
                (inv_id, new_target),
            ).fetchone()
            if already:
                return True
            dedup_key = hashlib.sha256(f"{inv_id}|target_root|{new_target}".lower().encode("utf-8")).hexdigest()[:32]
            conn.execute(
                "UPDATE findings SET target = ?, dedup_key = ? WHERE id = ?",
                (new_target, dedup_key, root_id),
            )
            conn.execute(
                "UPDATE findings SET target = ? WHERE inv_id = ? AND source != 'target_root'",
                (new_target, inv_id),
            )
            conn.execute(
                "UPDATE vault_fts SET target = ? WHERE ref_type = 'finding' AND ref_id IN (SELECT id FROM findings WHERE inv_id = ?)",
                (new_target, inv_id),
            )
            conn.commit()
            return True
        finally:
            conn.close()


def _resolve_investigation_target(conn, inv_id):
    if not inv_id:
        return ""
    row = conn.execute(
        "SELECT target FROM findings WHERE inv_id = ? AND source = 'target_root' ORDER BY created_at ASC LIMIT 1",
        (inv_id,),
    ).fetchone()
    if row and row["target"]:
        return row["target"]
    row2 = conn.execute(
        "SELECT target FROM findings WHERE inv_id = ? AND target != '' ORDER BY created_at ASC LIMIT 1",
        (inv_id,),
    ).fetchone()
    return row2["target"] if row2 else ""


def get_vault_tree(inv_id="", query="", tags=None, family="", min_split=6, max_depth=7, root_axis="identity"):
    """
    Construit (ou renvoie depuis le cache LRU) l'arbre récursif multi-paliers
    selon l'axe racine choisi (`profiles`, `identity`, `art`, `time`, `rarity`, `evidence`).
    """
    init_db()
    q = (query or "").strip()
    fam = (family or "").strip()
    axis = (root_axis or "identity").strip().lower()
    if axis not in ("profiles", "identity", "art", "time", "rarity", "evidence"):
        axis = "identity"
    req_tags = tuple(taxonomy.parse_tags_field(tags)) if tags else ()
    min_split = max(2, min(50, int(min_split or 6)))
    max_depth = max(3, min(10, int(max_depth or 7)))

    cache_key = (inv_id or "", q, req_tags, fam, axis, min_split, max_depth)
    cached = tree_engine.get_cached_tree(cache_key)
    if cached is not None:
        return cached

    with _DB_LOCK:
        conn = _connect()
        try:
            target = _resolve_investigation_target(conn, inv_id)

            # Si filtre plein-texte FTS5 fourni, récupérer d'abord les IDs correspondants
            allowed_ids = None
            if q:
                tokens = [re.sub(r'["*]+', "", tok).strip() for tok in q.split() if tok.strip()]
                tokens = [t for t in tokens if t]
                if tokens:
                    safe_q = " ".join(f'"{t}"*' for t in tokens)
                    try:
                        fts_rows = conn.execute(
                            "SELECT ref_id FROM vault_fts WHERE ref_type = 'finding' AND vault_fts MATCH ? LIMIT 1000",
                            (safe_q,),
                        ).fetchall()
                        allowed_ids = [r["ref_id"] for r in fts_rows]
                    except sqlite3.OperationalError:
                        allowed_ids = None
                if allowed_ids is None:
                    like_q = f"%{q}%"
                    sql_l = "SELECT id FROM findings WHERE source != 'target_root' AND (title LIKE ? OR value LIKE ? OR url LIKE ? OR snippet LIKE ? OR tags LIKE ?)"
                    params_l = [like_q, like_q, like_q, like_q, like_q]
                    if inv_id:
                        sql_l += " AND inv_id = ?"
                        params_l.append(inv_id)
                    allowed_ids = [r["id"] for r in conn.execute(sql_l, params_l).fetchall()]

            if allowed_ids is not None:
                if not allowed_ids:
                    findings = []
                else:
                    placeholders = ",".join("?" for _ in allowed_ids)
                    sql = f"SELECT * FROM findings WHERE source != 'target_root' AND id IN ({placeholders})"
                    params = list(allowed_ids)
                    if inv_id:
                        sql += " AND inv_id = ?"
                        params.append(inv_id)
                    sql += " LIMIT 1000"
                    findings = [dict(r) for r in conn.execute(sql, params).fetchall()]
            elif inv_id:
                findings = [
                    dict(r) for r in conn.execute(
                        "SELECT * FROM findings WHERE inv_id = ? AND source != 'target_root' LIMIT 1000",
                        (inv_id,),
                    ).fetchall()
                ]
            else:
                findings = [
                    dict(r) for r in conn.execute(
                        "SELECT * FROM findings WHERE source != 'target_root' ORDER BY created_at DESC LIMIT 1000"
                    ).fetchall()
                ]

            if inv_id:
                relations = [
                    dict(r) for r in conn.execute(
                        "SELECT * FROM relations WHERE inv_id = ? LIMIT 3000",
                        (inv_id,),
                    ).fetchall()
                ]
            else:
                relations = [
                    dict(r) for r in conn.execute("SELECT * FROM relations LIMIT 3000").fetchall()
                ]
        finally:
            conn.close()

    built = tree_engine.build_recursive_tree(
        findings=findings,
        relations=relations,
        target=target,
        min_split_size=min_split,
        max_depth=max_depth,
        filter_tags=req_tags,
        filter_family=fam,
        root_axis=axis,
    )

    # Enrichissement des libellés de chips via l'index des termes appris (CP -> ville, ville -> département)
    def _enrich_leaves(node_list):
        for nd in node_list or []:
            for lf in nd.get("leaves") or []:
                if isinstance(lf, dict):
                    lf["display_chips"] = taxonomy.build_display_chips(lf, term_lookup=term_lookup)
            _enrich_leaves(nd.get("children"))

    _enrich_leaves(built.get("tree"))
    prof_root = (built.get("profiles") or {}).get("root")
    if prof_root:
        _enrich_leaves([prof_root])

    result = {
        "ok": True,
        "inv_id": inv_id,
        "target": target,
        "root_axis": axis,
        "stats": built["stats"],
        "tree": built["tree"],
        "profiles": built.get("profiles"),
        "labels": {
            "families": taxonomy.FAMILY_LABELS,
            "domains": taxonomy.DOMAIN_LABELS,
            "types": taxonomy.TYPE_LABELS,
            "arts": taxonomy.ART_LABELS,
            "eras": taxonomy.ERA_LABELS,
            "vitality": taxonomy.VITALITY_LABELS,
            "tiers": taxonomy.SPECIFICITY_TIER_LABELS,
            "chars": taxonomy.CHAR_LABELS,
        },
    }
    tree_engine.put_cached_tree(cache_key, result)
    return result


def get_vault_tags(inv_id="", family=""):
    """
    Retourne les compteurs de tags par axe (`by_type`, `by_domain`, `by_family`,
    `by_art`, `by_era`, `by_vitality`, `by_tier`, `by_char`) pour la barre multi-axes.
    """
    tree_res = get_vault_tree(inv_id=inv_id, family=family, root_axis="identity")
    stats = tree_res.get("stats") or {}
    by_type = dict(sorted((stats.get("by_type") or {}).items(), key=lambda kv: (-kv[1], kv[0])))
    by_domain = dict(sorted((stats.get("by_domain") or {}).items(), key=lambda kv: (-kv[1], kv[0])))
    by_art = dict(sorted((stats.get("by_art") or {}).items(), key=lambda kv: (-kv[1], kv[0])))
    by_era = dict(sorted((stats.get("by_era") or {}).items(), key=lambda kv: (-kv[1], kv[0])))
    by_vitality = dict(sorted((stats.get("by_vitality") or {}).items(), key=lambda kv: (-kv[1], kv[0])))
    by_tier = dict(sorted((stats.get("by_tier") or {}).items(), key=lambda kv: (-kv[1], kv[0])))
    by_family = dict(stats.get("by_family") or {})

    if family:
        all_stats = (get_vault_tree(inv_id=inv_id, root_axis="identity").get("stats") or {})
        by_family = dict(all_stats.get("by_family") or {})

    return {
        "ok": True,
        "inv_id": inv_id,
        "total": stats.get("total_findings", 0),
        "by_type": by_type,
        "by_domain": by_domain,
        "by_family": by_family,
        "by_art": by_art,
        "by_era": by_era,
        "by_vitality": by_vitality,
        "by_tier": by_tier,
        "labels": {
            "families": taxonomy.FAMILY_LABELS,
            "domains": taxonomy.DOMAIN_LABELS,
            "types": taxonomy.TYPE_LABELS,
            "arts": taxonomy.ART_LABELS,
            "eras": taxonomy.ERA_LABELS,
            "vitality": taxonomy.VITALITY_LABELS,
            "tiers": taxonomy.SPECIFICITY_TIER_LABELS,
            "chars": taxonomy.CHAR_LABELS,
        },
    }


def get_vault_profiles(inv_id=""):
    """Spec 06 §7.2 — Retourne l'arbre statistique des profils, sous-profils et sous-sous-profils."""
    tree_res = get_vault_tree(inv_id=inv_id, root_axis="profiles")
    prof = tree_res.get("profiles") or {}
    return {
        "ok": True,
        "inv_id": inv_id,
        "target": tree_res.get("target", ""),
        "root": prof.get("root"),
        "dominant_profile": prof.get("dominant_profile"),
        "profiles_count": prof.get("profiles_count", 0),
        "stats": tree_res.get("stats", {}),
    }


def confirm_profile_hypothesis(inv_id, finding_id, profile_path, action="confirm"):
    """
    Spec 06 §7.2 — Valide (`confirm`) ou écarte (`reject`) une hypothèse de sous-profil
    pour un finding ambigu, met à jour SQLite et invalide le cache LRU.
    """
    init_db()
    if not finding_id:
        return {"ok": False, "error": "finding_id requis."}
    act = str(action or "confirm").strip().lower()
    if act not in ("confirm", "reject"):
        return {"ok": False, "error": f"Action invalide : {action}"}

    with _DB_LOCK:
        conn = _connect()
        try:
            row = conn.execute("SELECT id, inv_id, tags, primary_profile_path, profile_hypotheses FROM findings WHERE id = ?", (finding_id,)).fetchone()
            if not row:
                return {"ok": False, "error": "Découverte introuvable."}
            tags_set = set(taxonomy.parse_tags_field(row["tags"]))
            if act == "confirm":
                tags_set.add("qual:profile_confirmed")
                tags_set.discard("qual:profile_rejected")
                conn.execute(
                    "UPDATE findings SET primary_profile_path = ?, profile_hypotheses = '[]', tags = ? WHERE id = ?",
                    (str(profile_path or "")[:180], taxonomy.serialize_tags(tags_set), finding_id),
                )
            else:
                tags_set.add("qual:profile_rejected")
                try:
                    hyps = json.loads(row["profile_hypotheses"] or "[]")
                except Exception:
                    hyps = []
                hyps = [h for h in hyps if h.get("path") != profile_path]
                conn.execute(
                    "UPDATE findings SET profile_hypotheses = ?, tags = ? WHERE id = ?",
                    (json.dumps(hyps, ensure_ascii=False), taxonomy.serialize_tags(tags_set), finding_id),
                )
            conn.commit()
        finally:
            conn.close()
    tree_engine.invalidate_tree_cache()
    return {"ok": True, "action": act, "finding_id": finding_id, "profile_path": profile_path}


def build_investigation_portrait(inv_id=""):
    """
    Spec 06 §7.2 & §8.3 — Fiche Portrait Auto-Assemblée synthétisant le sous-profil dominant,
    les clés uniques validées, la répartition % par `art:*`, les bornes temporelles et les conflits.
    """
    init_db()
    tree_res = get_vault_tree(inv_id=inv_id, root_axis="profiles")
    graph_res = get_graph_data(inv_id=inv_id, limit=400)
    nodes = [n for n in (graph_res.get("nodes") or []) if n.get("source") != "target_root"]
    conflicts = get_conflicts(inv_id=inv_id)
    prof = tree_res.get("profiles") or {}
    stats = tree_res.get("stats") or {}

    unique_keys = {
        "emails": sorted({n["value"] for n in nodes if n.get("data_type") == "type:email" and n.get("value")})[:20],
        "phones": sorted({n["value"] for n in nodes if n.get("data_type") == "type:phone" and n.get("value")})[:10],
        "ssh_keys": sorted({n["value"] for n in nodes if n.get("data_type") == "type:ssh_key" and n.get("value")})[:10],
        "pgp_keys": sorted({n["value"] for n in nodes if n.get("data_type") == "type:pgp_key" and n.get("value")})[:10],
        "external_uids": sorted({n["external_uid"] for n in nodes if n.get("external_uid")})[:15],
        "domains": sorted({n["value"] for n in nodes if n.get("data_type") in ("type:domain", "type:subdomain") and n.get("value")})[:15],
    }

    by_art = stats.get("by_art") or {}
    art_non_gen = {k: v for k, v in by_art.items() if k != "art:general" and v > 0}
    art_total = sum(art_non_gen.values()) or 1
    art_distribution = [
        {
            "art": k,
            "label": taxonomy.ART_LABELS.get(k, k),
            "count": v,
            "pct": int(round((v / art_total) * 100)),
        }
        for k, v in sorted(art_non_gen.items(), key=lambda kv: (-kv[1], kv[0]))
    ]

    dates = sorted(
        d for n in nodes for d in (n.get("created_at_ext"), n.get("updated_at_ext"), n.get("closed_at_ext"))
        if d
    )
    locs_cnt = {}
    for n in nodes:
        txt = taxonomy.normalize_text(f"{n.get('title', '')} {n.get('snippet', '')}")
        for tok in re.split(r"[^a-z0-9]+", txt):
            if tok in taxonomy.KNOWN_LOCATIONS:
                locs_cnt[tok] = locs_cnt.get(tok, 0) + 1
    top_locations = [
        {"location": k.capitalize(), "count": v}
        for k, v in sorted(locs_cnt.items(), key=lambda kv: (-kv[1], kv[0]))[:6]
    ]

    return {
        "ok": True,
        "inv_id": inv_id,
        "target": tree_res.get("target", ""),
        "total_findings": len(nodes),
        "dominant_profile": prof.get("dominant_profile"),
        "profiles_count": prof.get("profiles_count", 0),
        "unique_keys": unique_keys,
        "art_distribution": art_distribution,
        "temporal_bounds": {
            "first_seen": dates[0] if dates else "",
            "last_seen": dates[-1] if dates else "",
            "temporal_profile": graph_res.get("temporal_profile") or {},
        },
        "locations": top_locations,
        "conflicts_count": len(conflicts),
        "unresolved_conflicts": len([c for c in conflicts if not c.get("resolved")]),
        "reliability": stats.get("reliability") or {},
    }


def reclassify_investigation(inv_id=""):
    """
    Recalcule à la volée les tags multi-axes, scores d'ancrage/graphe, familles P0 et clusters P1
    sur un dossier existant (ou tout le coffre si inv_id vide) et met à jour SQLite + FTS5.
    """
    init_db()
    updated = 0
    with _DB_LOCK:
        conn = _connect()
        try:
            if inv_id:
                inv_ids = [inv_id]
            else:
                inv_ids = [
                    r["inv_id"] for r in conn.execute(
                        "SELECT DISTINCT inv_id FROM findings WHERE source != 'target_root' AND inv_id IS NOT NULL"
                    ).fetchall()
                ]

            for iid in inv_ids:
                target = _resolve_investigation_target(conn, iid)
                findings = [
                    dict(r) for r in conn.execute(
                        "SELECT * FROM findings WHERE inv_id = ? AND source != 'target_root'",
                        (iid,),
                    ).fetchall()
                ]
                relations = [
                    dict(r) for r in conn.execute(
                        "SELECT * FROM relations WHERE inv_id = ?",
                        (iid,),
                    ).fetchall()
                ]
                if not findings:
                    continue

                built = tree_engine.build_recursive_tree(
                    findings=findings,
                    relations=relations,
                    target=target,
                )
                # V2.3 — Persister les relations Chrono-OSINT inférées (CO_CREATED_WITH / MIGRATED_TO / CONFLICTS_WITH)
                now_ts = _utc_now_iso()
                for trel in built.get("temporal_relations") or ():
                    conn.execute(
                        """
                        INSERT OR IGNORE INTO relations
                        (inv_id, src_finding_id, relation_type, dst_finding_id, confidence, evidence, created_at)
                        VALUES (?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            iid or "global",
                            trel["src_finding_id"],
                            trel["relation_type"],
                            trel["dst_finding_id"],
                            float(trel.get("confidence") or 0.85),
                            str(trel.get("evidence") or "")[:160],
                            now_ts,
                        ),
                    )
                for item in built["enriched"]:
                    tags_ser = taxonomy.serialize_tags(item["tags_list"])
                    conn.execute(
                        """
                        UPDATE findings
                        SET category = ?, tags = ?, family = ?, cluster_id = ?,
                            data_type = ?, data_domain = ?, anchor_score = ?, confidence = ?,
                            specificity_tier = ?, specificity_score = ?, art_domain = ?,
                            temporal_era = ?, vitality_state = ?, characteristics = ?,
                            primary_profile_path = ?, profile_hypotheses = ?, validated_count = ?
                        WHERE id = ?
                        """,
                        (
                            item["category"],
                            tags_ser,
                            item["family"],
                            item.get("cluster_id", ""),
                            item["data_type"],
                            item["data_domain"],
                            item["anchor_score"],
                            item["confidence"],
                            item.get("specificity_tier", "tier:common"),
                            float(item.get("specificity_score", 0.40)),
                            item.get("art_domain", "art:general"),
                            item.get("temporal_era", "era:date_inconnue"),
                            item.get("vitality_state", "vitality:date_inconnue"),
                            json.dumps(item.get("characteristics") or [], ensure_ascii=False),
                            str(item.get("primary_profile_path", ""))[:180],
                            json.dumps(item.get("profile_hypotheses") or [], ensure_ascii=False),
                            int(item.get("validated_count") or 0),
                            item["id"],
                        ),
                    )
                    conn.execute("DELETE FROM vault_fts WHERE ref_type = 'finding' AND ref_id = ?", (item["id"],))
                    fts_tokens = " ".join(item["tags_list"] + [item["family"]])
                    fts_content = " ".join([
                        str(item.get("value") or ""),
                        str(item.get("url") or ""),
                        str(item.get("snippet") or ""),
                        fts_tokens,
                        str(item.get("engine") or ""),
                    ])
                    conn.execute(
                        "INSERT INTO vault_fts (ref_type, ref_id, target, category, title, content) VALUES (?, ?, ?, ?, ?, ?)",
                        ("finding", item["id"], item.get("target") or target, item["category"], item.get("title") or item.get("value") or "", fts_content),
                    )
                    updated += 1
            conn.commit()
        finally:
            conn.close()

    tree_engine.invalidate_tree_cache()
    return {"ok": True, "inv_id": inv_id, "reclassified": updated}


def get_pivoted_entities(inv_id):
    """Retourne l'ensemble des entités (normalisées) déjà pivotées pour ce dossier (anti-redondance)."""
    init_db()
    if not inv_id:
        return set()
    with _DB_LOCK:
        conn = _connect()
        try:
            rows = conn.execute(
                "SELECT entity_norm FROM autopivot_history WHERE inv_id = ?",
                (inv_id,),
            ).fetchall()
            return {r["entity_norm"] for r in rows}
        finally:
            conn.close()


def record_autopivot_entity(inv_id, entity_raw, entity_type, depth=1, score=0.0, findings_added=0):
    """Enregistre une entité pivotée dans autopivot_history pour éviter toute recherche redondante."""
    init_db()
    if not inv_id or not entity_raw:
        return
    entity_norm = taxonomy.normalize_text(entity_raw)
    now = _utc_now_iso()
    with _DB_LOCK:
        conn = _connect()
        try:
            conn.execute(
                """
                INSERT INTO autopivot_history
                (inv_id, entity_norm, entity_raw, entity_type, depth, score, findings_added, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(inv_id, entity_norm) DO UPDATE SET
                    findings_added = excluded.findings_added,
                    depth = MIN(depth, excluded.depth)
                """,
                (inv_id, entity_norm, str(entity_raw)[:200], str(entity_type)[:40], int(depth), float(score), int(findings_added), now),
            )
            conn.commit()
        finally:
            conn.close()


# ==============================================================================
# Cache Persistant des Appels Externes (SearXNG, SOCMINT, Web-Check, Forensics)
# ==============================================================================
def _make_call_cache_key(engine, *parts):
    norm_parts = [taxonomy.normalize_text(p) for p in parts]
    raw = f"{engine.strip().lower()}|" + "|".join(norm_parts)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:40], raw[:300]


def get_cached_call(engine, *parts):
    """Retourne le résultat JSON mis en cache d'un appel externe déjà effectué (ou None)."""
    init_db()
    ckey, _ = _make_call_cache_key(engine, *parts)
    now = _utc_now_iso()
    with _DB_LOCK:
        conn = _connect()
        try:
            row = conn.execute(
                "SELECT response_json FROM external_call_cache WHERE call_key = ?",
                (ckey,),
            ).fetchone()
            if not row:
                return None
            conn.execute(
                "UPDATE external_call_cache SET hit_count = hit_count + 1, last_hit_at = ? WHERE call_key = ?",
                (now, ckey),
            )
            conn.commit()
            try:
                data = json.loads(row["response_json"])
                if isinstance(data, dict):
                    data["cached"] = True
                return data
            except Exception:
                return None
        finally:
            conn.close()


def put_cached_call(engine, response_dict, result_count, *parts):
    """Persiste la réponse réussie d'un appel externe pour ne jamais le refaire inutilement."""
    init_db()
    if not isinstance(response_dict, dict):
        return
    ckey, qnorm = _make_call_cache_key(engine, *parts)
    now = _utc_now_iso()
    payload = json.dumps(response_dict, ensure_ascii=False)
    # Limiter la taille stockée par entrée à 400 Ko pour préserver la base SQLite
    if len(payload) > 400_000:
        return
    with _DB_LOCK:
        conn = _connect()
        try:
            conn.execute(
                """
                INSERT INTO external_call_cache
                (call_key, engine, query_norm, response_json, result_count, created_at, hit_count, last_hit_at)
                VALUES (?, ?, ?, ?, ?, ?, 0, ?)
                ON CONFLICT(call_key) DO UPDATE SET
                    response_json = excluded.response_json,
                    result_count = excluded.result_count,
                    created_at = excluded.created_at,
                    last_hit_at = excluded.last_hit_at
                """,
                (ckey, str(engine)[:40], qnorm, payload, int(result_count or 0), now, now),
            )
            conn.commit()
        finally:
            conn.close()


def get_call_cache_stats():
    """Retourne les statistiques détaillées du cache d'appels externes par moteur."""
    init_db()
    with _DB_LOCK:
        conn = _connect()
        try:
            rows = conn.execute(
                "SELECT engine, COUNT(*) AS calls, COALESCE(SUM(hit_count), 0) AS hits FROM external_call_cache GROUP BY engine"
            ).fetchall()
            by_engine = {r["engine"]: {"calls": r["calls"], "hits": r["hits"]} for r in rows}
            total_calls = sum(v["calls"] for v in by_engine.values())
            total_hits = sum(v["hits"] for v in by_engine.values())
            return {"ok": True, "total_calls": total_calls, "total_hits": total_hits, "by_engine": by_engine}
        finally:
            conn.close()


def clear_call_cache(engine=""):
    """Vide le cache d'appels externes (globalement ou pour un moteur spécifique)."""
    init_db()
    with _DB_LOCK:
        conn = _connect()
        try:
            if engine:
                cur = conn.execute("DELETE FROM external_call_cache WHERE engine = ?", (engine,))
            else:
                cur = conn.execute("DELETE FROM external_call_cache")
            conn.commit()
            return {"ok": True, "deleted": cur.rowcount}
        finally:
            conn.close()


def get_archive_content(arch_id, mode="text"):
    init_db()
    with _DB_LOCK:
        conn = _connect()
        try:
            row = conn.execute("SELECT * FROM archives WHERE id = ?", (arch_id,)).fetchone()
            if not row:
                return None
            info = dict(row)
        finally:
            conn.close()

    if mode == "png":
        rel = info.get("screenshot_path") or ""
        if not rel:
            return None
        fp = ARCHIVES_DIR / rel
        if not fp.exists():
            return None
        return {"meta": info, "content": fp.read_bytes(), "content_type": "image/png"}

    rel = info["html_path"] if mode == "html" else info["text_path"]
    fp = ARCHIVES_DIR / rel
    if not fp.exists():
        return None
    return {
        "meta": info,
        "content": fp.read_bytes(),
        "content_type": "text/html; charset=utf-8" if mode == "html" else "text/plain; charset=utf-8",
    }


# ==============================================================================
# Lot 2, 3 & 4 : Entités extraites, File de Pivots (pivot_queue) & Triage serveur
# ==============================================================================
def save_extracted_entities(inv_id, finding_id, entities, promote_to_queue=True):
    """Persiste les entités extraites (Niveau 1), alimente term_index et promeut en pivot_queue (Niveau 2)."""
    init_db()
    if not inv_id or not finding_id or not entities:
        return {"saved": 0, "promoted": 0}
    now = _utc_now_iso()
    saved = 0
    promoted = 0
    with _DB_LOCK:
        conn = _connect()
        try:
            for ent in entities:
                etype = str(ent.get("entity_type") or "type:keyword").strip()
                raw = str(ent.get("value_raw") or "").strip()
                norm = str(ent.get("value_norm") or raw.lower()).strip().lower()
                if not raw or not norm:
                    continue
                tier = str(ent.get("tier") or "tier:characteristic")
                ctx_score = float(ent.get("context_score", 0.50) or 0.50)
                snippet = str(ent.get("snippet_ctx") or "")[:240]
                is_prom = 1 if ent.get("promoted_to_pivot") else 0
                conn.execute(
                    """
                    INSERT INTO extracted_entities
                    (inv_id, finding_id, entity_type, value_raw, value_norm, tier, context_score, snippet_ctx, promoted_to_pivot, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(inv_id, finding_id, entity_type, value_norm) DO UPDATE SET
                        context_score = MAX(extracted_entities.context_score, excluded.context_score),
                        promoted_to_pivot = MAX(extracted_entities.promoted_to_pivot, excluded.promoted_to_pivot),
                        snippet_ctx = CASE WHEN length(excluded.snippet_ctx) > length(extracted_entities.snippet_ctx)
                                           THEN excluded.snippet_ctx ELSE extracted_entities.snippet_ctx END
                    """,
                    (inv_id, finding_id, etype, raw, norm, tier, ctx_score, snippet, is_prom, now),
                )
                saved += 1
                if promote_to_queue and is_prom:
                    prio = min(1.0, (0.95 if tier == "tier:unique" else 0.65) * 0.6 + ctx_score * 0.4)
                    cur = conn.execute(
                        """
                        INSERT OR IGNORE INTO pivot_queue
                        (inv_id, entity_type, entity_raw, entity_norm, source_finding_id, priority_score, depth, status, created_at, updated_at)
                        VALUES (?, ?, ?, ?, ?, ?, 1, 'pending', ?, ?)
                        """,
                        (inv_id, etype, raw, norm, finding_id, round(prio, 3), now, now),
                    )
                    if cur.rowcount > 0:
                        promoted += 1
            conn.commit()
        finally:
            conn.close()

    # Alimenter term_index en Niveau 1 (hors lock principal pour éviter toute contention)
    for ent in entities[:20]:
        raw = str(ent.get("value_raw") or "").strip()
        if raw and len(raw) >= 3:
            kind = str(ent.get("entity_type") or "").replace("type:", "")
            try:
                learn_term(raw, kind=kind, label=raw[:48], source="raw_extractor", inv_id=inv_id)
            except Exception:
                pass
    return {"saved": saved, "promoted": promoted}


def get_extracted_entities(inv_id, finding_id=None, limit=200):
    init_db()
    with _DB_LOCK:
        conn = _connect()
        try:
            if finding_id:
                rows = conn.execute(
                    "SELECT * FROM extracted_entities WHERE inv_id = ? AND finding_id = ? ORDER BY promoted_to_pivot DESC, context_score DESC LIMIT ?",
                    (inv_id, finding_id, int(limit)),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM extracted_entities WHERE inv_id = ? ORDER BY promoted_to_pivot DESC, context_score DESC LIMIT ?",
                    (inv_id, int(limit)),
                ).fetchall()
            return [dict(r) for r in rows]
        finally:
            conn.close()


def enqueue_pivot(inv_id, entity_type, entity_raw, entity_norm="", source_finding_id="", priority_score=0.50, depth=1):
    init_db()
    norm = (entity_norm or str(entity_raw or "")).strip().lower()
    if not inv_id or not entity_type or not norm:
        return {"ok": False, "enqueued": False}
    # Ne jamais remettre en file un terme ou domaine déjà refusé par l'utilisateur
    if is_rejected_value(inv_id, entity_raw):
        return {"ok": True, "enqueued": False, "rejected": True}
    now = _utc_now_iso()
    with _DB_LOCK:
        conn = _connect()
        try:
            cur = conn.execute(
                """
                INSERT OR IGNORE INTO pivot_queue
                (inv_id, entity_type, entity_raw, entity_norm, source_finding_id, priority_score, depth, status, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?)
                """,
                (inv_id, str(entity_type), str(entity_raw), norm, str(source_finding_id or ""), float(priority_score), int(depth), now, now),
            )
            conn.commit()
            row = conn.execute(
                "SELECT * FROM pivot_queue WHERE inv_id = ? AND entity_type = ? AND entity_norm = ?",
                (inv_id, str(entity_type), norm),
            ).fetchone()
            return {"ok": True, "enqueued": cur.rowcount > 0, "item": dict(row) if row else None}
        finally:
            conn.close()


def list_pivot_queue(inv_id, status=None, limit=100):
    init_db()
    with _DB_LOCK:
        conn = _connect()
        try:
            if status:
                rows = conn.execute(
                    "SELECT * FROM pivot_queue WHERE inv_id = ? AND status = ? ORDER BY priority_score DESC, id ASC LIMIT ?",
                    (inv_id, str(status), int(limit)),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM pivot_queue WHERE inv_id = ? ORDER BY priority_score DESC, id ASC LIMIT ?",
                    (inv_id, int(limit)),
                ).fetchall()
            return [dict(r) for r in rows]
        finally:
            conn.close()


def update_pivot_status(pivot_id, status, connectors_run=None, findings_produced=0, error_msg=""):
    init_db()
    now = _utc_now_iso()
    with _DB_LOCK:
        conn = _connect()
        try:
            conn.execute(
                """
                UPDATE pivot_queue
                SET status = ?, connectors_run = ?, findings_produced = ?, error_msg = ?, updated_at = ?
                WHERE id = ?
                """,
                (
                    str(status),
                    json.dumps(connectors_run or [], ensure_ascii=False),
                    int(findings_produced or 0),
                    str(error_msg or "")[:300],
                    now,
                    int(pivot_id),
                ),
            )
            conn.commit()
        finally:
            conn.close()


def skip_pivots_for_finding(inv_id, finding_id):
    """Passe en status='skipped' les entrées pending de pivot_queue issues exclusivement de finding_id."""
    init_db()
    if not inv_id or not finding_id:
        return 0
    now = _utc_now_iso()
    with _DB_LOCK:
        conn = _connect()
        try:
            cur = conn.execute(
                """
                UPDATE pivot_queue
                SET status = 'skipped', updated_at = ?
                WHERE inv_id = ? AND source_finding_id = ? AND status = 'pending'
                """,
                (now, inv_id, finding_id),
            )
            conn.commit()
            return cur.rowcount
        finally:
            conn.close()


def add_extracted_from_relation(inv_id, src_finding_id, dst_finding_id, evidence="", confidence=0.85):
    """Crée une relation EXTRACTED_FROM lorsqu'une entité extraite génère un nouveau finding via pivot."""
    init_db()
    if not inv_id or not src_finding_id or not dst_finding_id or src_finding_id == dst_finding_id:
        return False
    now = _utc_now_iso()
    with _DB_LOCK:
        conn = _connect()
        try:
            cur = conn.execute(
                """
                INSERT OR IGNORE INTO relations
                (inv_id, src_finding_id, relation_type, dst_finding_id, confidence, evidence, created_at)
                VALUES (?, ?, 'EXTRACTED_FROM', ?, ?, ?, ?)
                """,
                (inv_id, src_finding_id, dst_finding_id, float(confidence), str(evidence or "")[:240], now),
            )
            conn.commit()
            return cur.rowcount > 0
        finally:
            conn.close()


def _merge_tag(tags_str, add_tag="", remove_tag=""):
    parts = [t for t in str(tags_str or "").split() if t]
    if remove_tag:
        parts = [t for t in parts if t != remove_tag]
    if add_tag and add_tag not in parts:
        parts.append(add_tag)
    return " ".join(parts)


def set_finding_triage(inv_id, finding_id, triage_state, promote_pivots=True):
    """
    Lot 4 §4.4 : Synchronisation serveur du Triage Bloc 2 (validated / rejected / untriaged).
    """
    init_db()
    state = str(triage_state or "untriaged").strip().lower()
    if state not in ("validated", "rejected", "untriaged"):
        return {"ok": False, "error": f"triage_state invalide: {state}"}

    promoted_pivots = 0
    skipped_pivots = 0
    now = _utc_now_iso()
    with _DB_LOCK:
        conn = _connect()
        try:
            row = conn.execute(
                "SELECT * FROM findings WHERE id = ? AND (? = '' OR inv_id = ?)",
                (finding_id, inv_id or "", inv_id or ""),
            ).fetchone()
            if not row:
                return {"ok": False, "error": "finding introuvable"}
            f = dict(row)
            actual_inv = f.get("inv_id") or inv_id or ""
            tags = f.get("tags") or ""
            conf = float(f.get("confidence") or 0.5)
            fam = f.get("family") or "family:ecosystem"
            val_cnt = int(f.get("validated_count") or 0)

            if state == "validated":
                conf = 1.00
                tags = _merge_tag(tags, add_tag="qual:human_validated", remove_tag="qual:human_rejected")
                val_cnt += 1
                if fam == "family:noise":
                    fam = "family:ecosystem"
                conn.execute(
                    "UPDATE findings SET triage_state = ?, confidence = ?, tags = ?, family = ?, validated_count = ? WHERE id = ?",
                    (state, conf, tags, fam, val_cnt, finding_id),
                )
                if promote_pivots:
                    ents = conn.execute(
                        "SELECT entity_type, value_raw, value_norm, tier, context_score FROM extracted_entities WHERE inv_id = ? AND finding_id = ?",
                        (actual_inv, finding_id),
                    ).fetchall()
                    for e in ents:
                        prio = 0.95 if e["tier"] == "tier:unique" else max(0.75, float(e["context_score"] or 0.75))
                        cur = conn.execute(
                            """
                            INSERT OR IGNORE INTO pivot_queue
                            (inv_id, entity_type, entity_raw, entity_norm, source_finding_id, priority_score, depth, status, created_at, updated_at)
                            VALUES (?, ?, ?, ?, ?, ?, 1, 'pending', ?, ?)
                            """,
                            (actual_inv, e["entity_type"], e["value_raw"], e["value_norm"], finding_id, round(prio, 3), now, now),
                        )
                        if cur.rowcount > 0:
                            promoted_pivots += 1
            elif state == "rejected":
                conf = 0.0
                fam = "family:noise"
                tags = _merge_tag(tags, add_tag="qual:human_rejected", remove_tag="qual:human_validated")
                conn.execute(
                    "UPDATE findings SET triage_state = ?, confidence = ?, tags = ?, family = ? WHERE id = ?",
                    (state, conf, tags, fam, finding_id),
                )
                cur = conn.execute(
                    "UPDATE pivot_queue SET status = 'skipped', updated_at = ? WHERE inv_id = ? AND source_finding_id = ? AND status = 'pending'",
                    (now, actual_inv, finding_id),
                )
                skipped_pivots = cur.rowcount
            else:
                tags = _merge_tag(tags, remove_tag="qual:human_rejected")
                tags = _merge_tag(tags, remove_tag="qual:human_validated")
                conn.execute(
                    "UPDATE findings SET triage_state = 'untriaged', tags = ? WHERE id = ?",
                    (tags, finding_id),
                )
            conn.commit()
        finally:
            conn.close()

    tree_engine.invalidate_tree_cache()
    return {
        "ok": True,
        "inv_id": actual_inv,
        "finding_id": finding_id,
        "triage_state": state,
        "confidence": conf,
        "family": fam,
        "promoted_pivots": promoted_pivots,
        "skipped_pivots": skipped_pivots,
    }


def reject_findings_by_source_domain(inv_id, domain):
    """Marque triage_state='rejected' en lot tous les findings untriaged partageant le même domaine racine (eTLD+1)."""
    init_db()
    dom = extract_root_domain(domain)
    if not inv_id or not dom:
        return {"ok": False, "error": "inv_id et domain requis", "cascade_ids": []}

    cascade_ids = []
    skipped_pivots = 0
    now = _utc_now_iso()
    with _DB_LOCK:
        conn = _connect()
        try:
            conn.execute(
                """
                INSERT OR IGNORE INTO rejected_items (inv_id, item_type, value_norm, value_raw, created_at)
                VALUES (?, 'domain', ?, ?, ?)
                """,
                (inv_id, dom, dom, now),
            )
            rows = conn.execute(
                "SELECT id, url, tags FROM findings WHERE inv_id = ? AND COALESCE(triage_state, 'untriaged') = 'untriaged'",
                (inv_id,),
            ).fetchall()
            for r in rows:
                host = extract_root_domain(r["url"] or "")
                if host and host == dom:
                    fid = r["id"]
                    new_tags = _merge_tag(r["tags"] or "", add_tag="qual:human_rejected", remove_tag="qual:human_validated")
                    conn.execute(
                        "UPDATE findings SET triage_state = 'rejected', family = 'family:noise', confidence = 0.0, tags = ? WHERE id = ?",
                        (new_tags, fid),
                    )
                    cur = conn.execute(
                        "UPDATE pivot_queue SET status = 'skipped', updated_at = ? WHERE inv_id = ? AND source_finding_id = ? AND status = 'pending'",
                        (now, inv_id, fid),
                    )
                    skipped_pivots += cur.rowcount
                    cascade_ids.append(fid)
            conn.commit()
        finally:
            conn.close()

    if cascade_ids:
        tree_engine.invalidate_tree_cache()
    return {
        "ok": True,
        "inv_id": inv_id,
        "domain": dom,
        "cascade_ids": cascade_ids,
        "rejected_count": len(cascade_ids),
        "skipped_pivots": skipped_pivots,
    }


# ==============================================================================
# Déduplication des requêtes déjà exécutées & persistance stricte des refus
# ==============================================================================
def has_executed_query(inv_id, engine, query):
    init_db()
    qnorm = canonical_query_norm(query)
    if not inv_id or not qnorm:
        return False
    with _DB_LOCK:
        conn = _connect()
        try:
            row = conn.execute(
                "SELECT 1 FROM executed_queries WHERE inv_id = ? AND engine = ? AND query_norm = ?",
                (str(inv_id), str(engine or "searxng"), qnorm),
            ).fetchone()
            return row is not None
        finally:
            conn.close()


def record_executed_query(inv_id, engine, query, result_count=0):
    init_db()
    qnorm = canonical_query_norm(query)
    if not inv_id or not qnorm:
        return False
    now = _utc_now_iso()
    with _DB_LOCK:
        conn = _connect()
        try:
            cur = conn.execute(
                """
                INSERT INTO executed_queries (inv_id, engine, query_norm, query_raw, result_count, executed_at)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(inv_id, engine, query_norm) DO UPDATE SET
                    result_count = MAX(executed_queries.result_count, excluded.result_count),
                    executed_at = excluded.executed_at
                """,
                (str(inv_id), str(engine or "searxng"), qnorm, str(query)[:500], int(result_count or 0), now),
            )
            conn.commit()
            return cur.rowcount > 0
        finally:
            conn.close()


def filter_unexecuted_queries(inv_id, engine, queries):
    """Filtre une liste de requêtes pour ne conserver que celles jamais émises pour (inv_id, engine)."""
    init_db()
    fresh = []
    skipped = []
    seen_batch = set()
    for q in queries or []:
        qnorm = canonical_query_norm(q)
        if not qnorm:
            continue
        if qnorm in seen_batch or (inv_id and has_executed_query(inv_id, engine, qnorm)):
            skipped.append(q)
            continue
        seen_batch.add(qnorm)
        fresh.append(q)
    return fresh, skipped


def list_executed_queries(inv_id, engine="", limit=200):
    init_db()
    with _DB_LOCK:
        conn = _connect()
        try:
            if engine:
                rows = conn.execute(
                    "SELECT * FROM executed_queries WHERE inv_id = ? AND engine = ? ORDER BY executed_at DESC LIMIT ?",
                    (str(inv_id), str(engine), int(limit)),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM executed_queries WHERE inv_id = ? ORDER BY executed_at DESC LIMIT ?",
                    (str(inv_id), int(limit)),
                ).fetchall()
            return [dict(r) for r in rows]
        finally:
            conn.close()


def add_rejected_item(inv_id, item_type, value_raw):
    init_db()
    itype = str(item_type or "term").strip().lower()
    if itype == "domain":
        norm = extract_root_domain(value_raw)
    else:
        norm = normalize_rejection_key(value_raw)
    if not inv_id or not norm:
        return {"ok": False, "error": "inv_id et valeur requis"}
    now = _utc_now_iso()
    with _DB_LOCK:
        conn = _connect()
        try:
            conn.execute(
                """
                INSERT OR IGNORE INTO rejected_items (inv_id, item_type, value_norm, value_raw, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (str(inv_id), itype, norm, str(value_raw)[:300], now),
            )
            # Annuler les pivots pending correspondant à cette valeur refusée
            conn.execute(
                """
                UPDATE pivot_queue SET status = 'skipped', updated_at = ?
                WHERE inv_id = ? AND status = 'pending' AND LOWER(entity_norm) = ?
                """,
                (now, str(inv_id), norm),
            )
            conn.commit()
        finally:
            conn.close()
    return {"ok": True, "inv_id": inv_id, "item_type": itype, "value_norm": norm, "value_raw": str(value_raw)}


def remove_rejected_item(inv_id, item_type, value_raw):
    init_db()
    itype = str(item_type or "term").strip().lower()
    norm = extract_root_domain(value_raw) if itype == "domain" else normalize_rejection_key(value_raw)
    if not inv_id or not norm:
        return {"ok": False}
    with _DB_LOCK:
        conn = _connect()
        try:
            cur = conn.execute(
                "DELETE FROM rejected_items WHERE inv_id = ? AND item_type = ? AND value_norm = ?",
                (str(inv_id), itype, norm),
            )
            conn.commit()
            return {"ok": True, "deleted": cur.rowcount}
        finally:
            conn.close()


def get_rejected_items(inv_id):
    init_db()
    if not inv_id:
        return {"terms": [], "domains": [], "findings": []}
    with _DB_LOCK:
        conn = _connect()
        try:
            rows = conn.execute(
                "SELECT item_type, value_norm, value_raw, created_at FROM rejected_items WHERE inv_id = ? ORDER BY id DESC",
                (str(inv_id),),
            ).fetchall()
            out = {"terms": [], "domains": [], "findings": []}
            for r in rows:
                d = dict(r)
                if d["item_type"] == "domain":
                    out["domains"].append(d)
                elif d["item_type"] == "finding":
                    out["findings"].append(d)
                else:
                    out["terms"].append(d)
            return out
        finally:
            conn.close()


def is_rejected_value(inv_id, value_raw):
    init_db()
    if not inv_id or not value_raw:
        return False
    norm = normalize_rejection_key(value_raw)
    dom = extract_root_domain(value_raw) if "." in str(value_raw) else ""
    with _DB_LOCK:
        conn = _connect()
        try:
            row = conn.execute(
                """
                SELECT 1 FROM rejected_items
                WHERE inv_id = ? AND (
                    (item_type = 'term' AND value_norm = ?)
                    OR (? != '' AND item_type = 'domain' AND value_norm = ?)
                ) LIMIT 1
                """,
                (str(inv_id), norm, dom, dom),
            ).fetchone()
            return row is not None
        finally:
            conn.close()
