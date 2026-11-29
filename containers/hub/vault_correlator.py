#!/usr/bin/env python3
"""
Corrélateur graphe, pivots cryptographiques (SSH/PGP/UID/dHash) et alertes critiques (Lot 5).
100 % bibliothèque standard Python 3.11.
"""

import re
import unicodedata
import urllib.parse


# Suffixes publics à 2 niveaux courants pour extraire le domaine racine (eTLD+1)
_MULTI_PART_TLDS = frozenset({
    "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "net.uk",
    "gouv.fr", "asso.fr", "com.fr", "nom.fr", "tm.fr",
    "com.au", "net.au", "org.au", "edu.au", "gov.au",
    "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp",
    "com.br", "org.br", "net.br", "gov.br",
    "co.nz", "org.nz", "net.nz", "govt.nz",
    "co.in", "org.in", "net.in", "gov.in",
    "com.mx", "org.mx", "gob.mx",
    "com.cn", "org.cn", "net.cn", "gov.cn",
    "co.za", "org.za", "gov.za",
    "com.es", "org.es", "gob.es",
    "co.kr", "or.kr", "go.kr",
    "com.tr", "org.tr", "gov.tr",
    "com.tw", "org.tw", "gov.tw",
    "com.ar", "org.ar", "gob.ar",
    "com.sg", "org.sg", "gov.sg",
    "com.hk", "org.hk", "gov.hk",
    "co.il", "org.il", "gov.il",
})


def extract_root_domain(url_or_host: str) -> str:
    """
    Extrait le domaine racine (eTLD+1) sans sous-domaines ni sous-sous-domaines.
    Ex: 'https://fr.m.linkedin.com/in/alice' -> 'linkedin.com'
        'blog.sub.example.co.uk' -> 'example.co.uk'
        '192.168.1.1' -> '192.168.1.1'
    """
    raw = str(url_or_host or "").strip().lower()
    if not raw:
        return ""
    host = raw
    if "://" in raw:
        try:
            host = urllib.parse.urlparse(raw).hostname or ""
        except Exception:
            host = raw
    else:
        host = raw.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
        if "@" in host:
            host = host.rsplit("@", 1)[-1]
        if ":" in host and not host.startswith("["):
            host = host.split(":", 1)[0]
    host = host.strip(".")
    if not host:
        return ""
    # IPv4 ou IPv6 -> retourner tel quel
    if re.match(r"^(?:\d{1,3}\.){3}\d{1,3}$", host) or ":" in host:
        return host
    labels = [p for p in host.split(".") if p]
    if len(labels) <= 2:
        return ".".join(labels)
    last2 = f"{labels[-2]}.{labels[-1]}"
    if last2 in _MULTI_PART_TLDS and len(labels) >= 3:
        return ".".join(labels[-3:])
    return last2


def normalize_rejection_key(val: str) -> str:
    """Normalisation canonique anti-retour (sans accents, minuscules, sans -/+/@ ni espaces multiples)."""
    s = unicodedata.normalize("NFKD", str(val or ""))
    s = "".join(ch for ch in s if unicodedata.category(ch) != "Mn")
    s = s.lower().strip().lstrip("-+~@ \t")
    s = re.sub(r"[\s_\-]+", " ", s)
    return s.strip(" ,.;:\"'()[]{}")


def canonical_query_norm(query: str) -> str:
    """Normalise une requête de recherche pour empêcher toute ré-émission de doublon."""
    s = unicodedata.normalize("NFKC", str(query or "")).strip().lower()
    s = re.sub(r"\s+", " ", s)
    return s


def detect_value_kind(val: str) -> str:
    v = (val or "").strip()
    if re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", v):
        return "email"
    if re.match(r"^(?:\d{1,3}\.){3}\d{1,3}$", v):
        return "ip"
    if re.match(r"^[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$", v) and " " not in v:
        return "domain"
    return "entity"


def infer_relation_type(target: str, category: str, value: str, custom_rel: str = "") -> str:
    if custom_rel:
        return custom_rel
    t_kind = detect_value_kind(target)
    v_kind = detect_value_kind(value)
    if category == "infra":
        if v_kind == "ip" and t_kind in ("domain", "ip"):
            return "RESOLVES_TO"
        if t_kind == "domain":
            return "HAS_SUBDOMAIN"
        return "LINKED_INFRA"
    if category == "identity":
        return "HAS_PROFILE"
    if category == "leak":
        return "EXPOSED_IN_LEAK"
    if category == "document":
        return "MENTIONED_IN_DOC"
    if category == "contact":
        return "HAS_CONTACT"
    return "RELATED_SOURCE"


def hamming_distance_hex(h1, h2) -> int:
    """Distance de Hamming entre deux empreintes dHash hexadécimales 64-bit."""
    try:
        v1 = int(str(h1).strip(), 16)
        v2 = int(str(h2).strip(), 16)
    except (ValueError, TypeError):
        return 64
    return (v1 ^ v2).bit_count()


def correlate_avatar_dhash_in_conn(conn, inv_id: str, fid: str, dhash_hex: str, now: str) -> int:
    """Crée automatiquement des arêtes SHARES_AVATAR lorsque d_H(h1, h2) <= 6 (similarité > 90%)."""
    dh = str(dhash_hex or "").strip().lower()
    if len(dh) != 16:
        return 0
    rows = conn.execute(
        "SELECT id, inv_id, avatar_dhash FROM findings WHERE id != ? AND avatar_dhash != '' AND avatar_dhash IS NOT NULL",
        (fid,),
    ).fetchall()
    linked = 0
    rel_inv = inv_id or "global"
    for r in rows:
        dist = hamming_distance_hex(dh, r["avatar_dhash"])
        if dist <= 6:
            conf = round(1.0 - dist / 64.0, 3)
            ev = f"dHash Hamming={dist} ({dh} ~ {r['avatar_dhash']})"
            conn.execute(
                """
                INSERT OR IGNORE INTO relations
                (inv_id, src_finding_id, relation_type, dst_finding_id, confidence, evidence, created_at)
                VALUES (?, ?, 'SHARES_AVATAR', ?, ?, ?, ?)
                """,
                (rel_inv, fid, r["id"], conf, ev, now),
            )
            linked += 1
    return linked


def correlate_crypto_and_uid_in_conn(conn, inv_id: str, fid: str, data_type: str, value: str, external_uid: str, now: str) -> int:
    """Corrèle automatiquement SHARES_SSH_KEY, SHARES_PGP_KEY et SAME_PLATFORM_UID."""
    linked = 0
    rel_inv = inv_id or "global"
    val_clean = str(value or "").strip().lower()
    uid_clean = str(external_uid or "").strip().lower()

    if data_type == "type:ssh_key" and len(val_clean) >= 16:
        rows = conn.execute(
            "SELECT id FROM findings WHERE id != ? AND data_type = 'type:ssh_key' AND LOWER(value) = ?",
            (fid, val_clean),
        ).fetchall()
        for r in rows:
            conn.execute(
                """
                INSERT OR IGNORE INTO relations
                (inv_id, src_finding_id, relation_type, dst_finding_id, confidence, evidence, created_at)
                VALUES (?, ?, 'SHARES_SSH_KEY', ?, 0.99, ?, ?)
                """,
                (rel_inv, fid, r["id"], f"Clé SSH identique : {val_clean[:48]}", now),
            )
            linked += 1

    if data_type == "type:pgp_key" and len(val_clean) >= 16:
        rows = conn.execute(
            "SELECT id FROM findings WHERE id != ? AND data_type = 'type:pgp_key' AND LOWER(value) = ?",
            (fid, val_clean),
        ).fetchall()
        for r in rows:
            conn.execute(
                """
                INSERT OR IGNORE INTO relations
                (inv_id, src_finding_id, relation_type, dst_finding_id, confidence, evidence, created_at)
                VALUES (?, ?, 'SHARES_PGP_KEY', ?, 0.98, ?, ?)
                """,
                (rel_inv, fid, r["id"], f"Empreinte PGP identique : {val_clean[:48]}", now),
            )
            linked += 1

    if uid_clean:
        rows = conn.execute(
            "SELECT id FROM findings WHERE id != ? AND LOWER(external_uid) = ?",
            (fid, uid_clean),
        ).fetchall()
        for r in rows:
            conn.execute(
                """
                INSERT OR IGNORE INTO relations
                (inv_id, src_finding_id, relation_type, dst_finding_id, confidence, evidence, created_at)
                VALUES (?, ?, 'SAME_PLATFORM_UID', ?, 0.98, ?, ?)
                """,
                (rel_inv, fid, r["id"], f"Identifiant immuable : {uid_clean[:64]}", now),
            )
            linked += 1

    return linked


def get_critical_correlations_in_conn(conn, inv_id: str = "") -> list:
    """Détecte les alertes hautes (leak + identity/infra) et pivots cross-cibles."""
    alerts = []
    if inv_id:
        rows = conn.execute(
            "SELECT id, inv_id, target, source, category, tags, title, value, url, engine, confidence FROM findings WHERE inv_id = ? OR category = 'leak'",
            (inv_id,),
        ).fetchall()
    else:
        rows = conn.execute(
            "SELECT id, inv_id, target, source, category, tags, title, value, url, engine, confidence FROM findings"
        ).fetchall()

    by_indicator = {}
    email_re = re.compile(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}")
    analytics_re = re.compile(r"\b(?:UA-\d{4,10}-\d{1,4}|G-[A-Z0-9]{6,12}|GTM-[A-Z0-9]{5,10})\b")
    ip_re = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")

    for r in rows:
        d = dict(r)
        if d.get("source") == "target_root":
            continue
        blob = f"{d.get('value', '')} {d.get('title', '')}"
        indicators = set()

        for em in email_re.findall(blob):
            indicators.add(("email", em.lower()))
        for aid in analytics_re.findall(blob):
            indicators.add(("analytics", aid))
        for ip in ip_re.findall(blob):
            indicators.add(("ip", ip))

        val_clean = (d.get("value") or "").strip().lower()
        if val_clean and not val_clean.startswith(("http://", "https://")) and len(val_clean) <= 120:
            if detect_value_kind(val_clean) == "domain":
                indicators.add(("domain", val_clean))
            elif d.get("category") in ("identity", "leak") and " " not in val_clean and len(val_clean) >= 3:
                indicators.add(("username", val_clean))

        for kind, ind in indicators:
            slot = by_indicator.setdefault((kind, ind), {"cats": set(), "targets": set(), "fids": [], "invs": set(), "confs": []})
            slot["cats"].add(d["category"])
            if d.get("target"):
                slot["targets"].add(d["target"].lower())
            if d.get("inv_id"):
                slot["invs"].add(d["inv_id"])
            try:
                slot["confs"].append(max(0.0, min(1.0, float(d.get("confidence") or 0.85))))
            except (TypeError, ValueError):
                slot["confs"].append(0.85)
            if len(slot["fids"]) < 10:
                slot["fids"].append(d["id"])

    for (kind, ind), info in by_indicator.items():
        if inv_id and inv_id not in info["invs"]:
            continue
        cats = info["cats"]
        targets = sorted(info["targets"])
        # LOT 7 : score de confiance agrégé C = 1 - prod(1 - c_i) sur k sources indépendantes
        agg = aggregate_confidence(info.get("confs") or [])

        if "leak" in cats and (cats & {"identity", "infra", "contact"}):
            alerts.append({
                "severity": "high",
                "type": "leak_exposure",
                "kind": kind,
                "indicator": ind,
                "title": f"Exposition critique : {ind}",
                "description": f"L'entité ({kind}) apparaît à la fois dans des fuites/sécurité (leak) et dans {', '.join(sorted(cats - {'leak'}))}.",
                "categories": sorted(cats),
                "targets": targets,
                "finding_ids": info["fids"],
                "sources_count": len(info["fids"]),
                "confidence_aggregated": agg,
            })

        if len(targets) >= 2 and kind in ("analytics", "email", "domain", "ip"):
            alerts.append({
                "severity": "pivot",
                "type": "cross_target_pivot",
                "kind": kind,
                "indicator": ind,
                "title": f"Pivot multi-cibles ({kind}) : {ind}",
                "description": f"Relie {len(targets)} cibles distinctes : {', '.join(targets[:5])}.",
                "categories": sorted(cats),
                "targets": targets,
                "finding_ids": info["fids"],
                "sources_count": len(info["fids"]),
                "confidence_aggregated": agg,
            })

    alerts.sort(key=lambda a: (0 if a["severity"] == "high" else 1, a["indicator"]))
    return alerts[:40]


def aggregate_confidence(confidences) -> float:
    """
    LOT 7 — Score de confiance agrégé C ∈ [0, 1] quand un même artefact est
    confirmé par k sources indépendantes sans clé : C = 1 - prod(1 - c_i).
    """
    c = 1.0
    for x in confidences or []:
        try:
            ci = max(0.0, min(1.0, float(x)))
        except (TypeError, ValueError):
            ci = 0.0
        c *= (1.0 - ci)
    return round(1.0 - c, 6)


# --- Plan d'amélioration §4.3 : corrélation multi-axes & typage des arêtes ---
EDGE_CONFIRMED_THRESHOLD = 0.85
EDGE_PROBABLE_THRESHOLD = 0.60


def aggregate_confidence_axes(axes) -> float:
    """
    Score de corrélation multi-axes C(u, v) = 1 - prod(1 - w_i * s_i),
    où chaque axe i apporte une similarité s_i ∈ [0, 1] pondérée par sa
    fiabilité w_i ∈ [0, 1] (identifiant exact, hash d'avatar, clé PGP,
    infrastructure ASN/certificat TLS, fenêtre temporelle).
    `axes` : itérable de (s_i, w_i) ou de dicts {"similarity": s, "weight": w}.
    """
    c = 1.0
    for item in axes or []:
        try:
            if isinstance(item, dict):
                s = float(item.get("similarity", item.get("s", 0.0)))
                w = float(item.get("weight", item.get("w", 1.0)))
            else:
                s, w = float(item[0]), float(item[1])
        except (TypeError, ValueError, IndexError):
            continue
        s = max(0.0, min(1.0, s))
        w = max(0.0, min(1.0, w))
        c *= (1.0 - w * s)
    return round(1.0 - c, 6)


def classify_edge_label(confidence) -> str:
    """
    Typage des arêtes du graphe (§4.3) :
    `confirmed` (C >= 0.85), `probable` (0.60 <= C < 0.85), `hypothesis` (C < 0.60).
    """
    try:
        c = max(0.0, min(1.0, float(confidence)))
    except (TypeError, ValueError):
        c = 0.0
    if c >= EDGE_CONFIRMED_THRESHOLD:
        return "confirmed"
    if c >= EDGE_PROBABLE_THRESHOLD:
        return "probable"
    return "hypothesis"


# ==============================================================================
# Spec V2 §10.1 — Corrélation déterministe par artefact (CORRELATED_BY_ARTIFACT)
# ==============================================================================
CORRELATED_BY_ARTIFACT = "CORRELATED_BY_ARTIFACT"

PGP_FP_RE = re.compile(r"\b([0-9A-Fa-f]{40})\b")
BTC_ADDR_RE = re.compile(r"\b(?:bc1[a-z0-9]{39,59}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b")
XMR_ADDR_RE = re.compile(r"\b[48][0-9AB][a-zA-Z0-9]{92,104}\b")
ETH_ADDR_RE = re.compile(r"\b0x[a-fA-F0-9]{40}\b")
CRYPTO_RE = re.compile(r"(?:bc1[a-z0-9]{39,59}|[13][a-km-zA-HJ-NP-Z1-9]{25,34}|[48][0-9AB][a-zA-Z0-9]{92,104}|0x[a-fA-F0-9]{40})")
REL_ME_RE = re.compile(r'<link[^>]+rel=["\']me["\'][^>]+href=["\']([^"\']+)', re.IGNORECASE)


def extract_artifact_keys(finding: dict) -> dict:
    """Extrait les clés d'artefact comparables d'un finding (empreintes, adresses, avatar…)."""
    value = str((finding or {}).get("value") or "")
    blob = " ".join(str((finding or {}).get(k) or "") for k in ("value", "url", "title", "snippet"))
    keys = {"pgp_fps": set(), "crypto": set(), "dhash": "", "favicon_mmh3": "", "rel_me": set()}
    for m in PGP_FP_RE.finditer(value + " " + blob):
        keys["pgp_fps"].add(m.group(1).upper())
    for m in CRYPTO_RE.finditer(value + " " + blob):
        keys["crypto"].add(m.group(0))
    keys["dhash"] = str((finding or {}).get("avatar_dhash") or "").strip().lower()
    keys["favicon_mmh3"] = str((finding or {}).get("favicon_mmh3") or (finding or {}).get("external_uid") or "")
    for m in REL_ME_RE.finditer(blob):
        keys["rel_me"].add(m.group(1).strip().rstrip("/").lower())
    return keys


def _artifact_match(new_keys: dict, other_keys: dict, other_url: str = "", new_url: str = "") -> tuple:
    """Retourne (rule, evidence, confidence) si un artefact correspond, sinon (None, '', 0)."""
    for fp in new_keys["pgp_fps"] & other_keys["pgp_fps"]:
        return "pgp_fingerprint", f"Même empreinte PGP {fp[:8]}…{fp[-4:]}", 0.99
    for ca in new_keys["crypto"] & other_keys["crypto"]:
        return "crypto_address", f"Même adresse crypto {ca[:10]}…", 0.99
    if new_keys["dhash"] and other_keys["dhash"] and new_keys["dhash"] != other_keys["dhash"]:
        if hamming_distance_hex(new_keys["dhash"], other_keys["dhash"]) <= 4:
            return "avatar_dhash", f"dHash proche (dH<=4) : {new_keys['dhash'][:8]} vs {other_keys['dhash'][:8]}", 0.95
    if new_keys["favicon_mmh3"] and new_keys["favicon_mmh3"] == other_keys["favicon_mmh3"]:
        import warning_matcher
        if not warning_matcher.get_matcher().match_favicon_mmh3(new_keys["favicon_mmh3"]):
            return "favicon_mmh3", f"Même favicon mmh3 {new_keys['favicon_mmh3']} (non générique)", 0.90
    if new_url and other_url:
        n, o = new_url.strip().rstrip("/").lower(), other_url.strip().rstrip("/").lower()
        if n and o and n != o and n in other_keys["rel_me"] and o in new_keys["rel_me"]:
            return "rel_me_bidirectional", f"rel=me bidirectionnel {n} <-> {o}", 0.92
    return None, "", 0.0


def find_artifact_correlations(inv_id: str, new_finding: dict) -> list:
    """
    Évalue un nouvel artefact contre les nœuds existants du coffre et crée des
    arêtes typées CORRELATED_BY_ARTIFACT (règles §10.1). Retourne les corrélations.
    """
    import vault  # import tardif (évite le cycle)
    inv_id = str(inv_id or "")
    if not inv_id or not isinstance(new_finding, dict):
        return []
    new_keys = extract_artifact_keys(new_finding)
    if not (new_keys["pgp_fps"] or new_keys["crypto"] or new_keys["dhash"] or new_keys["favicon_mmh3"] or new_keys["rel_me"]):
        return []
    out = []
    try:
        res = vault.search_vault(query="", inv_id=inv_id, limit=500)
        candidates = res.get("findings", [])
    except Exception:
        return []
    new_id = str(new_finding.get("id") or "")
    new_url = str(new_finding.get("url") or "")
    vault.init_db()
    with vault._DB_LOCK:
        conn = vault._connect()
        try:
            now = vault._utc_now_iso()
            for f in candidates:
                fid = str(f.get("id") or "")
                if not fid or fid == new_id:
                    continue
                other_keys = extract_artifact_keys(f)
                rule, evidence, conf = _artifact_match(new_keys, other_keys, other_url=str(f.get("url") or ""), new_url=new_url)
                if not rule:
                    continue
                conn.execute(
                    """INSERT OR IGNORE INTO relations
                       (inv_id, src_finding_id, relation_type, dst_finding_id, confidence, evidence, created_at)
                       VALUES (?, ?, ?, ?, ?, ?, ?)""",
                    (inv_id, new_id or fid, CORRELATED_BY_ARTIFACT, fid, conf, evidence, now),
                )
                conn.execute(
                    """INSERT OR IGNORE INTO relations
                       (inv_id, src_finding_id, relation_type, dst_finding_id, confidence, evidence, created_at)
                       VALUES (?, ?, ?, ?, ?, ?, ?)""",
                    (inv_id, fid, CORRELATED_BY_ARTIFACT, new_id or fid, conf, evidence, now),
                )
                out.append({"finding_id": fid, "rule": rule, "evidence": evidence, "confidence": conf,
                            "edge": CORRELATED_BY_ARTIFACT})
            conn.commit()
        finally:
            conn.close()
    return out
