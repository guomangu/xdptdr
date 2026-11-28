#!/usr/bin/env python3
"""Plan d'amélioration §2.2.4 — tree_scoring.py : calcul des scores, entropie et propagation de confiance (extrait de tree_engine.py). 100 % stdlib."""
import email.utils
import math
import re
import threading
import urllib.parse
from collections import Counter, OrderedDict, deque
from datetime import datetime, timezone
import taxonomy
import tree_engine as A

def invalidate_tree_cache():
    """Invalide l'intégralité du cache LRU lors de toute écriture SQLite."""
    with A._CACHE_LOCK:
        A._TREE_CACHE.clear()


def get_cached_tree(cache_key):
    with A._CACHE_LOCK:
        if cache_key in A._TREE_CACHE:
            A._TREE_CACHE.move_to_end(cache_key)
            return A._TREE_CACHE[cache_key]
    return None


def put_cached_tree(cache_key, value):
    with A._CACHE_LOCK:
        A._TREE_CACHE[cache_key] = value
        A._TREE_CACHE.move_to_end(cache_key)
        while len(A._TREE_CACHE) > A._TREE_CACHE_MAX:
            A._TREE_CACHE.popitem(last=False)


class _DisjointSet:
    __slots__ = ("parent", "rank")

    def __init__(self, items):
        self.parent = {x: x for x in items}
        self.rank = {x: 0 for x in items}

    def find(self, x):
        root = x
        while self.parent[root] != root:
            root = self.parent[root]
        curr = x
        while self.parent[curr] != root:
            nxt = self.parent[curr]
            self.parent[curr] = root
            curr = nxt
        return root

    def union(self, a, b):
        ra, rb = self.find(a), self.find(b)
        if ra == rb:
            return
        if self.rank[ra] < self.rank[rb]:
            ra, rb = rb, ra
        self.parent[rb] = ra
        if self.rank[ra] == self.rank[rb]:
            self.rank[ra] += 1


def _extract_technical_pivots(item, target_spec=None):
    """
    Extrait les clés de pivots techniques forts d'un finding pour relier
    les preuves partageant un même identifiant technique (sans passer par target_root).
    """
    pivots = set()
    url = str(item.get("url") or "")
    val = str(item.get("value") or "").strip()
    title = str(item.get("title") or "")
    snippet = str(item.get("snippet") or "")
    data_type = str(item.get("data_type") or "")
    blob = f"{title} {val}"

    for em in taxonomy.EMAIL_RE.findall(blob):
        pivots.add(("same_email", em.lower()))

    for aid in taxonomy.ANALYTICS_RE.findall(f"{blob} {snippet}"):
        pivots.add(("analytics_id", aid))

    host = taxonomy.extract_host(url)
    reg = taxonomy.extract_registrable_domain(host)
    if reg:
        # Ne pas fusionner deux sites tiers génériques (github.com, linkedin.com...) par domaine
        is_generic_platform = (
            any(h in host for h in taxonomy.SOCIAL_HOSTS)
            or any(h in host for h in taxonomy.CODE_DEVOPS_HOSTS)
            or any(h in host for h in taxonomy.PASTE_HOSTS)
            or any(h in host for h in taxonomy.LEGAL_CORPORATE_HOSTS)
            or any(h in host for h in taxonomy.DIRECTORY_NOISE_HOSTS)
        )
        if not is_generic_platform:
            pivots.add(("same_domain", reg))
        else:
            # Sur plateforme sociale / code : extraire le username du chemin
            segs = [s for s in urllib.parse.urlparse(url).path.strip("/").split("/") if s]
            if segs:
                u_slug = segs[1] if (segs[0].lower() in ("in", "u", "user", "users", "profile") and len(segs) > 1) else segs[0]
                u_norm = taxonomy.normalize_text(u_slug)
                if len(u_norm) >= 3 and u_norm not in ("search", "explore", "topics", "watch", "posts", "status", "questions"):
                    pivots.add(("same_username", u_norm))

    if data_type in ("type:domain", "type:subdomain", "type:tls_cert") and val and "." in val and " " not in val:
        val_reg = taxonomy.extract_registrable_domain(val)
        if val_reg:
            pivots.add(("san_match", val_reg))
            pivots.add(("same_domain", val_reg))

    if data_type == "type:ip_v4" and taxonomy.IPV4_RE.fullmatch(val):
        pivots.add(("same_ip", val))

    if "qual:has_author_meta" in (item.get("tags_list") or []):
        author_norm = taxonomy.normalize_text(val)
        if len(author_norm) >= 3:
            pivots.add(("exif_author", author_norm))

    # V2 : Identifiants immuables (`external_uid`) & empreintes SSH/PGP
    ext_uid = str(item.get("external_uid") or "").strip().lower()
    if ext_uid:
        pivots.add(("same_platform_uid", f"{host}:{ext_uid}" if host else ext_uid))
    if data_type == "type:ssh_key" and len(val) >= 16:
        pivots.add(("shares_ssh_key", val.lower()))
    if data_type == "type:pgp_key" and len(val) >= 16:
        pivots.add(("shares_pgp_key", val.lower()))

    return pivots


def _build_adjacency(enriched, relations, target_spec=None):
    """
    Construit le graphe non-orienté de connectivité entre findings (hors target_root)
    à partir de la table `relations` ET des pivots techniques forts partagés.
    """
    by_id = {x["id"]: x for x in enriched}
    adj = {x["id"]: set() for x in enriched}

    # 1. Arêtes explicites issues de la table `relations` (uniquement entre findings réels)
    for rel in relations or ():
        s = rel.get("src_finding_id")
        d = rel.get("dst_finding_id")
        rtype = str(rel.get("relation_type") or "")
        if s in by_id and d in by_id and s != d:
            if not rtype or rtype in A.STRONG_RELATION_TYPES or rtype.lower() in A.STRONG_RELATION_TYPES:
                adj[s].add(d)
                adj[d].add(s)

    # 2. Arêtes implicites par pivot technique fort partagé (bornées pour éviter O(N^2) sur gros clusters)
    pivot_map = {}
    for x in enriched:
        for pkey in _extract_technical_pivots(x, target_spec=target_spec):
            pivot_map.setdefault(pkey, []).append(x["id"])

    for _pkey, fids in pivot_map.items():
        if len(fids) < 2:
            continue
        # Connecter en étoile autour du nœud au plus haut anchor_score (O(k) arêtes au lieu de O(k^2))
        hub = max(fids, key=lambda fid: by_id[fid]["anchor_score"])
        for fid in fids:
            if fid != hub:
                adj[hub].add(fid)
                adj[fid].add(hub)

    return adj


def enrich_and_score_findings(findings, relations, target_spec, gamma=0.85):
    """
    Étape 1 à 3 du pipeline :
    - Calcule les tags multi-axes et S_anchor pour chaque finding (hors target_root)
    - Propage S_graph par BFS depuis les semences (S_anchor >= 0.90)
    - Calcule S_corr (corroboration multi-sources) et C(v)
    - Affecte la famille P0 (`family:direct`, `family:ecosystem`, `family:homonym`, `family:noise`)
    """
    enriched = []
    spec_cache = {}
    for raw in findings or ():
        if raw.get("source") == "target_root":
            continue
        item = dict(raw)
        # Si vue globale sans target_spec unique, résoudre la cible propre au finding (avec cache)
        eff_spec = target_spec
        if eff_spec is None:
            t_str = str(item.get("target") or "").strip()
            if t_str:
                eff_spec = spec_cache.get(t_str)
                if eff_spec is None:
                    eff_spec = taxonomy.parse_target_spec(t_str)
                    spec_cache[t_str] = eff_spec
        existing_tags = taxonomy.parse_tags_field(item.get("tags"))
        cl = taxonomy.classify_and_tag(
            title=item.get("title", ""),
            value=item.get("value", ""),
            url=item.get("url", ""),
            snippet=item.get("snippet", ""),
            sf_type="",
            source=item.get("source", "searxng"),
            target_spec=eff_spec,
            custom_category=item.get("category", ""),
            custom_tags=existing_tags,
            has_archive=bool(item.get("archive_id")),
            created_at_ext=item.get("created_at_ext", ""),
            updated_at_ext=item.get("updated_at_ext", ""),
            closed_at_ext=item.get("closed_at_ext", ""),
            external_uid=item.get("external_uid", ""),
        )
        item["category"] = cl["category"]
        item["data_type"] = cl["data_type"]
        item["data_domain"] = cl["data_domain"]
        item["art_domain"] = cl["art_domain"]
        item["temporal_era"] = cl["temporal_era"]
        item["vitality_state"] = cl["vitality_state"]
        item["ref_year"] = cl.get("ref_year", "")
        item["specificity_tier"] = cl["specificity_tier"]
        item["specificity_score"] = cl["specificity_score"]
        item["characteristics"] = cl["characteristics"]
        item["primary_domain_tag"] = cl["data_domain"]
        item["primary_type_tag"] = cl["data_type"]
        item["src_tag"] = cl["src_tag"]
        item["anchor_score"] = cl["anchor_score"]
        item["matched_qualifiers"] = cl.get("matched_qualifiers") or []
        item["graph_score"] = 0.0
        item["tags_list"] = cl["tags"]
        item["tags"] = taxonomy.serialize_tags(cl["tags"])
        enriched.append(item)

    if not enriched:
        return []

    by_id = {x["id"]: x for x in enriched}
    adj = _build_adjacency(enriched, relations, target_spec=target_spec)

    # BFS multi-sources pondéré depuis les ancres (S_anchor >= 0.90)
    # On calcule max_{u in Ancres}(S_anchor(u) * gamma^d(u, v))
    best_graph = {x["id"]: 0.0 for x in enriched}
    seeds = [x for x in enriched if x["anchor_score"] >= 0.90]
    queue = deque()
    for s in seeds:
        best_graph[s["id"]] = s["anchor_score"]
        queue.append((s["id"], s["anchor_score"]))

    while queue:
        u_id, u_score = queue.popleft()
        next_score = round(u_score * gamma, 4)
        if next_score < 0.20:
            continue
        for v_id in adj.get(u_id, ()):
            if next_score > best_graph[v_id] + 1e-6:
                best_graph[v_id] = next_score
                queue.append((v_id, next_score))

    # Calcul de la corroboration multi-sources S_corr = min(0.15, 0.05 * (k - 1))
    entity_sources = {}
    for x in enriched:
        norm_key = _corroboration_key(x)
        slot = entity_sources.setdefault(norm_key, set())
        slot.add(x["src_tag"])
        # Certains résultats SearXNG listent plusieurs moteurs (ex: "google, brave, duckduckgo")
        eng_raw = str(x.get("engine") or "")
        if "," in eng_raw:
            for e in eng_raw.split(","):
                e_clean = e.strip().lower()
                if e_clean:
                    slot.add(f"eng:{e_clean}")

    for x in enriched:
        g_score = best_graph.get(x["id"], 0.0)
        # Pour un nœud semence, S_graph reflète sa connectivité mais n'écrase pas S_anchor
        x["graph_score"] = round(g_score if x["anchor_score"] < 0.90 else g_score, 4)

        norm_key = _corroboration_key(x)
        k_sources = max(1, len(entity_sources.get(norm_key, {x["src_tag"]})))
        # Compter le nombre de moteurs distincts (src:* prioritaires)
        src_only = {s for s in entity_sources.get(norm_key, set()) if s.startswith("src:")}
        k_eff = max(len(src_only), min(k_sources, 3))
        # Ordre des résultats = QUANTITÉ D'INFORMATIONS VALIDÉES COMBINÉES, corroborée par les sources :
        # chaque tag du profil retrouvé (lieu, année, métier, CP, e-mail…) compte, et chaque source
        # distincte supplémentaire valide le tout (la quantité validée fait la probabilité du bon résultat)
        n_matched = len(x.get("matched_qualifiers") or [])
        validated = n_matched + (k_eff - 1)
        x["validated_count"] = int(validated)
        s_corr = min(0.30, 0.04 * (k_eff - 1) + 0.05 * min(6, n_matched))
        x["corroboration_score"] = round(s_corr, 4)

        composite = min(1.00, max(x["anchor_score"], x["graph_score"]) + s_corr)
        x["confidence"] = round(composite, 4)

        if k_eff >= 2 and "qual:corroborated" not in x["tags_list"]:
            x["tags_list"] = sorted(set(x["tags_list"] + ["qual:corroborated"]))
            x["tags"] = taxonomy.serialize_tags(x["tags_list"])

        x["family"] = taxonomy.assign_family(x["anchor_score"], x["graph_score"])

    # V2.3 — Pénalité circadienne (-0.15) pour les comptes homonymes décalés de > 7h
    t_profile = compute_temporal_profile(enriched)
    peak_utc = t_profile.get("peak_hour_utc")
    if peak_utc is not None and t_profile.get("samples", 0) >= 3:
        for x in enriched:
            if x["family"] == "family:direct":
                continue
            item_hours = []
            for col in ("created_at_ext", "updated_at_ext"):
                raw_ts = x.get(col) or ""
                if raw_ts and len(str(raw_ts).strip()) > 10:
                    dt = parse_utc_datetime(raw_ts)
                    if dt is not None:
                        item_hours.append(dt.hour)
            if item_hours:
                avg_h = sum(item_hours) / len(item_hours)
                circ_diff = min(abs(avg_h - peak_utc), 24.0 - abs(avg_h - peak_utc))
                if circ_diff > 7.0:
                    x["confidence"] = round(max(0.05, x["confidence"] - 0.15), 4)
                    if "qual:timezone_mismatch" not in x["tags_list"]:
                        x["tags_list"] = sorted(set(x["tags_list"] + ["qual:timezone_mismatch"]))
                        x["tags"] = taxonomy.serialize_tags(x["tags_list"])

    return enriched


def _corroboration_key(item):
    url = str(item.get("url") or "").strip().lower().rstrip("/")
    if url:
        return f"url:{url}"
    val = taxonomy.normalize_text(item.get("value") or item.get("title") or "")
    return f"val:{val[:120]}"


def jaro_similarity(s1, s2):
    """Calcule la similarité de Jaro ∈ [0.0, 1.0] en Python pur."""
    a = str(s1 or "")
    b = str(s2 or "")
    if a == b:
        return 1.0 if a else 0.0
    la, lb = len(a), len(b)
    if la == 0 or lb == 0:
        return 0.0

    match_dist = max(0, max(la, lb) // 2 - 1)
    a_matched = [False] * la
    b_matched = [False] * lb

    matches = 0
    for i in range(la):
        lo = max(0, i - match_dist)
        hi = min(lb, i + match_dist + 1)
        for j in range(lo, hi):
            if not b_matched[j] and a[i] == b[j]:
                a_matched[i] = True
                b_matched[j] = True
                matches += 1
                break
    if matches == 0:
        return 0.0

    transpositions = 0
    k = 0
    for i in range(la):
        if a_matched[i]:
            while not b_matched[k]:
                k += 1
            if a[i] != b[k]:
                transpositions += 1
            k += 1

    t = transpositions / 2.0
    return (matches / la + matches / lb + (matches - t) / matches) / 3.0


def jaro_winkler_similarity(s1, s2, p=0.1):
    """Calcule la similarité de Jaro-Winkler J_w ∈ [0.0, 1.0] (l ∈ [0, 4], p = 0.1)."""
    a = taxonomy.normalize_text(s1)
    b = taxonomy.normalize_text(s2)
    j = jaro_similarity(a, b)
    if j <= 0.0:
        return 0.0
    prefix = 0
    for ca, cb in zip(a[:4], b[:4]):
        if ca == cb:
            prefix += 1
        else:
            break
    return round(min(1.0, j + prefix * p * (1.0 - j)), 6)


def names_compatible_jaro_winkler(name_a, name_b, threshold=0.88):
    """
    Compare deux identités nominatives avec Jaro-Winkler + First-Token Lock :
    - Autorise les abréviations d'initiale (`J. Dupont` <-> `Jean Dupont`).
    - Rejette strictement deux prénoms distincts (`Pierre Martin` vs `Paul Martin`) si J_w(p_A, p_B) < 0.85.
    """
    na = taxonomy.normalize_text(name_a)
    nb = taxonomy.normalize_text(name_b)
    if not na or not nb:
        return False
    ta = [t for t in re.split(r"[^a-z0-9]+", na) if t]
    tb = [t for t in re.split(r"[^a-z0-9]+", nb) if t]
    if len(ta) < 2 or len(tb) < 2:
        return jaro_winkler_similarity(na, nb) >= threshold

    pa, la_str = ta[0], " ".join(ta[1:])
    pb, lb_str = tb[0], " ".join(tb[1:])

    # First-Token Lock
    is_abbrev = (len(pa) == 1 and pb.startswith(pa)) or (len(pb) == 1 and pa.startswith(pb))
    if not is_abbrev:
        if len(pa) > 1 and len(pb) > 1 and jaro_winkler_similarity(pa, pb) < 0.85:
            return False
        return jaro_winkler_similarity(na, nb) >= threshold

    # Si initiale compatible, exiger un nom de famille très proche
    return jaro_winkler_similarity(la_str, lb_str) >= 0.90


def _extract_factual_attrs(item):
    """Extrait les attributs factuels (année de naissance explicite, lieux) pour détecter les contradictions."""
    text = f"{item.get('title', '')} {item.get('snippet', '')}"
    norm = taxonomy.normalize_text(text)
    years = {int(y) for y in A._BIRTH_YEAR_CTX_RE.findall(text)}
    locs = {tok for tok in re.split(r"[^a-z0-9]+", norm) if tok in taxonomy.KNOWN_LOCATIONS}
    return years, locs


def _has_factual_conflict(attrs_a, attrs_b):
    """Détecte une contradiction temporelle (|y1 - y2| > 1) ou géographique forte sans intersection."""
    years_a, locs_a = attrs_a
    years_b, locs_b = attrs_b
    if years_a and years_b:
        if min(abs(ya - yb) for ya in years_a for yb in years_b) > 1:
            return True
    if locs_a and locs_b and not (locs_a & locs_b):
        # Contradiction géographique forte si chaque profil est ancré sur une ville distincte
        return True
    return False


def parse_utc_datetime(raw):
    """
    Parseur stdlib multi-formats convertissant toute date hétérogène en `datetime` UTC :
    - ISO-8601 (`2024-03-15T14:22:10Z`, `2024-03-15T14:22:10+02:00`, `2024-03-15`)
    - Wayback CDX 14 chiffres (`20220315142210`)
    - Timestamps Unix (`1710512530`)
    - RFC 2822 / TLS X.509 (`Mar 15 14:22:10 2024 GMT`, `Fri, 15 Mar 2024 14:22:10 GMT`)
    - Année seule (`2018`)
    """
    if raw is None:
        return None
    if isinstance(raw, datetime):
        return raw.astimezone(timezone.utc) if raw.tzinfo else raw.replace(tzinfo=timezone.utc)
    s = str(raw).strip()
    if not s:
        return None

    # 1. Timestamp Unix numérique (secondes ou millisecondes)
    if re.fullmatch(r"\d{9,13}", s):
        try:
            val = int(s)
            if len(s) == 13:
                val = val / 1000.0
            if 0 < val < 4102444800:  # avant 2100
                return datetime.fromtimestamp(val, tz=timezone.utc)
        except (ValueError, OSError, OverflowError):
            pass

    # 2. Wayback Machine CDX `YYYYMMDDHHMMSS` (14 chiffres)
    if re.fullmatch(r"\d{14}", s):
        try:
            return datetime.strptime(s, "%Y%m%d%H%M%S").replace(tzinfo=timezone.utc)
        except ValueError:
            pass

    # 3. Année seule `YYYY`
    if re.fullmatch(r"(?:19|20)\d{2}", s):
        return datetime(int(s), 1, 1, tzinfo=timezone.utc)

    # 4. ISO-8601 (avec ou sans 'Z', avec ou sans microsecondes)
    iso_cand = s[:-1] + "+00:00" if s.endswith("Z") else s
    try:
        dt = datetime.fromisoformat(iso_cand)
        return dt.astimezone(timezone.utc) if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        pass

    # 5. Format OpenSSL / TLS X.509 (`Mar 15 14:22:10 2024 GMT`)
    for fmt in ("%b %d %H:%M:%S %Y %Z", "%b %d %H:%M:%S %Y", "%Y-%m-%d %H:%M:%S", "%Y/%m/%d"):
        try:
            return datetime.strptime(re.sub(r"\s+", " ", s), fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue

    # 6. RFC 2822 (`Fri, 15 Mar 2024 14:22:10 GMT`)
    try:
        dt = email.utils.parsedate_to_datetime(s)
        if dt is not None:
            return dt.astimezone(timezone.utc) if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except Exception:
        pass

    return None


def normalize_timestamp_utc(raw):
    """Convertit une date hétérogène en chaîne ISO-8601 UTC canonique (`YYYY-MM-DDTHH:MM:SSZ`) ou `""`."""
    dt = parse_utc_datetime(raw)
    if dt is None:
        return ""
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _has_exact_day_precision(raw):
    """Retourne True si la date brute a au moins une précision au jour (pas une année seule)."""
    s = str(raw or "").strip()
    if not s or re.fullmatch(r"(?:19|20)\d{2}", s):
        return False
    return parse_utc_datetime(s) is not None


def _share_lexical_or_context_clue(a, b, target_spec=None):
    """Vérifie que deux artefacts partagent au moins un indice lexical ou contextuel avant liaison temporelle."""
    # Même cluster déjà résolu ou même domaine/slug
    if a.get("cluster_id") and a.get("cluster_id") == b.get("cluster_id"):
        return True
    toks_a = {
        t for t in re.split(r"[^a-z0-9]+", taxonomy.normalize_text(f"{a.get('title', '')} {a.get('value', '')}"))
        if len(t) >= 3
    }
    toks_b = {
        t for t in re.split(r"[^a-z0-9]+", taxonomy.normalize_text(f"{b.get('title', '')} {b.get('value', '')}"))
        if len(t) >= 3
    }
    common = toks_a & toks_b
    # Exclure les tokens purement techniques génériques
    generic = {"http", "https", "www", "com", "org", "net", "github", "profile", "profil", "page", "web", "user"}
    if common - generic:
        return True
    if target_spec and target_spec.get("core_tokens"):
        ct = set(target_spec["core_tokens"])
        if (toks_a & ct) and (toks_b & ct):
            return True
    return False


def _extract_target_birth_year(findings, target_spec=None):
    """Déduit l'année de naissance probable de la cible (depuis target_spec.years ou les ancres directes)."""
    cand_years = []
    if target_spec and target_spec.get("years"):
        for y in target_spec["years"]:
            try:
                yi = int(y)
                if 1930 <= yi <= 2015:
                    cand_years.append(yi)
            except (TypeError, ValueError):
                pass
    for item in findings or ():
        if item.get("family") == "family:direct" or float(item.get("anchor_score") or 0) >= 0.85:
            ys, _ = _extract_factual_attrs(item)
            for yi in ys:
                if 1930 <= yi <= 2015:
                    cand_years.append(yi)
    if not cand_years:
        return None
    return Counter(cand_years).most_common(1)[0][0]


def correlate_temporal_lifecycle(findings, target_spec=None):
    """
    V2.3 — Croise les dates de cycle de vie (`created_at_ext`, `updated_at_ext`, `closed_at_ext`)
    pour générer des relations déterministes :
      - `CO_CREATED_WITH` (w = 0.88) : |t_created(u) - t_created(v)| <= 7 jours
      - `MIGRATED_TO`     (w = 0.82) : -30 jours <= t_created(v) - t_end(u) <= 90 jours
      - `CONFLICTS_WITH`  (w = 0.92) : Y_created - Y_birth < 14 (anachronisme biographique)
    """
    if not findings:
        return []

    out_rels = []
    seen = set()

    def _emit(src_id, rel_type, dst_id, conf, evidence):
        if not src_id or not dst_id or src_id == dst_id:
            return
        if rel_type in ("CO_CREATED_WITH", "CONFLICTS_WITH"):
            key = (min(src_id, dst_id), rel_type, max(src_id, dst_id))
        else:
            key = (src_id, rel_type, dst_id)
        if key in seen:
            return
        seen.add(key)
        out_rels.append({
            "src_finding_id": src_id,
            "relation_type": rel_type,
            "dst_finding_id": dst_id,
            "confidence": conf,
            "evidence": evidence[:160],
        })

    # Pré-parsing des horodatages externes
    parsed = []
    for f in findings:
        if f.get("source") == "target_root":
            continue
        c_raw = f.get("created_at_ext") or ""
        u_raw = f.get("updated_at_ext") or ""
        cl_raw = f.get("closed_at_ext") or ""
        c_dt = parse_utc_datetime(c_raw)
        u_dt = parse_utc_datetime(u_raw)
        cl_dt = parse_utc_datetime(cl_raw)
        if c_dt or u_dt or cl_dt:
            parsed.append({
                "item": f,
                "id": f.get("id", ""),
                "host": taxonomy.extract_host(f.get("url") or ""),
                "created": c_dt,
                "created_exact": _has_exact_day_precision(c_raw),
                "updated": u_dt,
                "closed": cl_dt,
                "end": cl_dt or u_dt,
                "end_exact": _has_exact_day_precision(cl_raw or u_raw),
            })

    # 1. Anachronisme biographique (`CONFLICTS_WITH`) : Y_created - Y_birth < 14
    birth_year = _extract_target_birth_year(findings, target_spec=target_spec)
    if birth_year is not None:
        direct_anchors = [
            f for f in findings
            if f.get("source") != "target_root"
            and (f.get("family") == "family:direct" or float(f.get("anchor_score") or 0) >= 0.85)
        ]
        anchor_id = direct_anchors[0]["id"] if direct_anchors else None
        for p in parsed:
            if not p["created"]:
                continue
            age_at_creation = p["created"].year - birth_year
            if age_at_creation < 14:
                # Lier le conflit à l'ancre directe (ou à un autre finding compatible)
                ref_id = anchor_id
                if ref_id and ref_id != p["id"]:
                    _emit(
                        ref_id,
                        "CONFLICTS_WITH",
                        p["id"],
                        0.92,
                        f"Anachronisme Chrono-OSINT : créé en {p['created'].year} vs naissance estimée {birth_year} (âge {age_at_creation} ans)",
                    )

    # 2. Paires temporelles (`CO_CREATED_WITH` & `MIGRATED_TO`) — plafonné à 120 artefacts datés pour O(n^2) maîtrisé
    dated = parsed[:120]
    for i in range(len(dated)):
        a = dated[i]
        for j in range(i + 1, len(dated)):
            b = dated[j]
            if a["id"] == b["id"]:
                continue
            # Éviter de relier deux pages identiques sur le même URL
            url_a = (a["item"].get("url") or "").strip().lower()
            url_b = (b["item"].get("url") or "").strip().lower()
            if url_a and url_a == url_b:
                continue

            if not _share_lexical_or_context_clue(a["item"], b["item"], target_spec=target_spec):
                continue

            # 2a. Co-création (`CO_CREATED_WITH`) : |Δt_created| <= 7 jours
            if a["created"] and b["created"] and a["created_exact"] and b["created_exact"]:
                delta_days = abs((a["created"] - b["created"]).total_seconds()) / 86400.0
                if delta_days <= 7.0:
                    _emit(
                        a["id"],
                        "CO_CREATED_WITH",
                        b["id"],
                        0.88,
                        f"Co-création détectée : Δt={delta_days:.1f}j ({a['created'].strftime('%Y-%m-%d')} ↔ {b['created'].strftime('%Y-%m-%d')})",
                    )

            # 2b. Migration / Relais (`MIGRATED_TO`) : -30j <= t_created(v) - t_end(u) <= 90j
            if a["host"] != b["host"] or not a["host"]:
                for u_rec, v_rec in ((a, b), (b, a)):
                    if u_rec["end"] and u_rec["end_exact"] and v_rec["created"] and v_rec["created_exact"]:
                        # S'assurer que u existait avant v (ou avait une fin explicite closed_at_ext)
                        if u_rec["closed"] or (u_rec["created"] and u_rec["created"] < v_rec["created"]):
                            diff_days = (v_rec["created"] - u_rec["end"]).total_seconds() / 86400.0
                            if -30.0 <= diff_days <= 90.0:
                                _emit(
                                    u_rec["id"],
                                    "MIGRATED_TO",
                                    v_rec["id"],
                                    0.82,
                                    f"Relais d'identité : fin {u_rec['end'].strftime('%Y-%m-%d')} → création {v_rec['created'].strftime('%Y-%m-%d')} (Δt={diff_days:+.0f}j)",
                                )

    return out_rels


def compute_temporal_profile(findings):
    """
    V2.3 — Profilage circadien : agrège les heures UTC (00h–23h) des événements liés
    aux ancres `family:direct` pour estimer la fenêtre de sommeil de 6 heures et le
    fuseau horaire probable (`estimated_utc_offset`).
    """
    hourly = [0] * 24
    total_samples = 0
    for f in findings or ():
        if f.get("source") == "target_root":
            continue
        is_direct = f.get("family") == "family:direct" or float(f.get("anchor_score") or 0) >= 0.85
        if not is_direct:
            continue
        for col in ("created_at_ext", "updated_at_ext"):
            raw = f.get(col) or ""
            # Ignorer les dates sans heure précise (ex: YYYY-MM-DD ou YYYY)
            if not raw or len(str(raw).strip()) <= 10:
                continue
            dt = parse_utc_datetime(raw)
            if dt is not None:
                hourly[dt.hour] += 1
                total_samples += 1

    if total_samples < 3:
        return {
            "samples": total_samples,
            "hourly_utc": hourly,
            "sleep_window_utc": None,
            "estimated_utc_offset": None,
            "peak_hour_utc": None,
        }

    # Fenêtre glissante circulaire de 6 heures avec le moins d'activité = fenêtre de sommeil estimée
    best_start = 0
    best_sum = None
    for start in range(24):
        w_sum = sum(hourly[(start + k) % 24] for k in range(6))
        if best_sum is None or w_sum < best_sum:
            best_sum = w_sum
            best_start = start

    # En moyenne, le milieu du sommeil est ~03h30 heure locale -> décalage UTC ≈ 3 - (best_start + 3) mod 24
    mid_sleep_utc = (best_start + 3) % 24
    raw_offset = (3 - mid_sleep_utc) % 24
    if raw_offset > 12:
        raw_offset -= 24

    peak_hour = max(range(24), key=lambda h: hourly[h])
    return {
        "samples": total_samples,
        "hourly_utc": hourly,
        "sleep_window_utc": [best_start, (best_start + 6) % 24],
        "estimated_utc_offset": int(raw_offset),
        "peak_hour_utc": int(peak_hour),
    }


def resolve_identity_clusters(fam_items, relations, family_key="family:ecosystem", target_spec=None):
    """
    Regroupe les findings d'une même famille en identités / sujets résolus (P1)
    via Union-Find (DSU) enrichi par Jaro-Winkler (First-Token Lock) et blocage `CONFLICTS_WITH`.
    """
    if not fam_items:
        return []

    ids = [x["id"] for x in fam_items]
    by_id = {x["id"]: x for x in fam_items}
    dsu = _DisjointSet(ids)

    # Pré-calcul des attributs factuels et des conflits explicites (relations CONFLICTS_WITH)
    comp_attrs = {x["id"]: _extract_factual_attrs(x) for x in fam_items}
    explicit_conflicts = {x["id"]: set() for x in fam_items}
    for rel in relations or ():
        s = rel.get("src_finding_id")
        d = rel.get("dst_finding_id")
        if str(rel.get("relation_type") or "").upper() == "CONFLICTS_WITH" and s in by_id and d in by_id:
            explicit_conflicts[s].add(d)
            explicit_conflicts[d].add(s)

    def _safe_union(a, b, check_factual=True):
        ra, rb = dsu.find(a), dsu.find(b)
        if ra == rb:
            return False
        # Vérifier conflit explicite CONFLICTS_WITH entre les deux composantes
        if rb in explicit_conflicts[ra] or ra in explicit_conflicts[rb]:
            return False
        # Vérifier contradiction factuelle (année de naissance ou lieu incompatible)
        if check_factual and _has_factual_conflict(comp_attrs[ra], comp_attrs[rb]):
            explicit_conflicts[ra].add(rb)
            explicit_conflicts[rb].add(ra)
            return False
        dsu.union(ra, rb)
        new_r = dsu.find(ra)
        other_r = rb if new_r == ra else ra
        ya, la = comp_attrs[new_r]
        yb, lb = comp_attrs[other_r]
        comp_attrs[new_r] = (ya | yb, la | lb)
        explicit_conflicts[new_r] |= explicit_conflicts[other_r]
        return True

    # 1. Fusionner via les relations explicites fortes (hors CONFLICTS_WITH)
    for rel in relations or ():
        s = rel.get("src_finding_id")
        d = rel.get("dst_finding_id")
        rtype = str(rel.get("relation_type") or "").upper()
        if s in by_id and d in by_id and s != d and rtype != "CONFLICTS_WITH":
            _safe_union(s, d, check_factual=(family_key == "family:homonym"))

    # 2. Fusionner via les pivots techniques forts partagés
    pivot_groups = {}
    for x in fam_items:
        for pkey in _extract_technical_pivots(x, target_spec=target_spec):
            pivot_groups.setdefault(pkey, []).append(x["id"])

    for _pkey, fids in pivot_groups.items():
        if len(fids) >= 2:
            first = fids[0]
            for other in fids[1:]:
                _safe_union(first, other, check_factual=(family_key == "family:homonym"))

    # 3. Dans family:direct, fusionner tous les éléments ancrés directement sur la cible principale
    if family_key == "family:direct" and target_spec and target_spec.get("clean"):
        first_id = ids[0]
        for other_id in ids[1:]:
            _safe_union(first_id, other_id, check_factual=False)

    # 4. Dans family:homonym, regrouper par marqueurs contextuels + similarité Jaro-Winkler (First-Token Lock)
    if family_key == "family:homonym":
        ctx_groups = {}
        for x in fam_items:
            for mk in taxonomy.extract_context_markers(x):
                ctx_groups.setdefault(mk, []).append(x["id"])
        for _mk, fids in ctx_groups.items():
            if 2 <= len(fids) <= 40:
                first = fids[0]
                for other in fids[1:]:
                    _safe_union(first, other, check_factual=True)

        # Fusion de variantes nominatives compatibles (ex: "Jean Dupont" <-> "J. Dupont") si non conflictuelles
        if len(fam_items) <= 60:
            for i in range(len(fam_items)):
                ti = fam_items[i].get("title") or fam_items[i].get("value") or ""
                for j in range(i + 1, len(fam_items)):
                    tj = fam_items[j].get("title") or fam_items[j].get("value") or ""
                    if names_compatible_jaro_winkler(ti, tj, threshold=0.90):
                        _safe_union(fam_items[i]["id"], fam_items[j]["id"], check_factual=True)

    # 5. Collecter les composantes connexes
    comp_map = {}
    for x in fam_items:
        root = dsu.find(x["id"])
        comp_map.setdefault(root, []).append(x)

    # Trier les composantes par score max puis taille décroissante
    ordered_comps = sorted(
        comp_map.values(),
        key=lambda grp: (
            -max(i["confidence"] for i in grp),
            -len(grp),
            min(i["id"] for i in grp),
        ),
    )

    fam_short = family_key.split(":", 1)[-1]
    clusters = []
    for idx, grp in enumerate(ordered_comps, 1):
        cluster_id = f"cluster_{fam_short}_{idx}"
        # Libellé canonique dérivé du nœud de plus haut score C et des tags dominants
        best = max(grp, key=lambda i: (i["confidence"], i["anchor_score"], len(i.get("title") or "")))
        label = A._build_cluster_label(grp, best, family_key, idx, target_spec)
        for item in grp:
            item["cluster_id"] = cluster_id
        clusters.append({
            "cluster_id": cluster_id,
            "label": label,
            "primary_finding_id": best["id"],
            "primary_target": A._best_pivot_target(best, target_spec),
            "items": grp,
            "reliability": _cluster_reliability(grp),
        })

    return clusters


def _cluster_reliability(items):
    """
    Fiabilité quantifiée d'un groupe (cluster DSU ou profil) — chaîne tags -> sources -> profil :
    moyenne des C(v) (0.55) + somme des tags validés /8 (0.30) + diversité des sources /4 (0.15).
    """
    items = list(items or [])
    if not items:
        return {"reliability_pct": 0, "sources_count": 0, "validated_sum": 0, "tags_sum": 0, "max_confidence": 0.0}
    confs = [float(i.get("confidence") or 0.0) for i in items]
    validated_sum = sum(int(i.get("validated_count") or 0) for i in items)
    tags_sum = sum(len(i.get("tags_list") or i.get("tags") or []) for i in items)
    sources = {str(i.get("src_tag") or i.get("source") or "").strip() for i in items}
    sources.discard("")
    avg_conf = sum(confs) / len(confs)
    rel = min(1.0, avg_conf * 0.55 + min(1.0, validated_sum / 8.0) * 0.30 + min(1.0, len(sources) / 4.0) * 0.15)
    return {
        "reliability_pct": round(rel * 100),
        "sources_count": len(sources),
        "validated_sum": int(validated_sum),
        "tags_sum": int(tags_sum),
        "max_confidence": round(max(confs), 4),
    }


def build_probabilistic_profiles(enriched, relations, target_spec=None, min_support=2, lift_threshold=1.35):
    """
    Spec 06 §5 — Construit dynamiquement la hiérarchie flexible probabiliste :
      `Profil Racine` -> `Sous-Profil` (Art/Métier) -> `Sous-Sous-Profil` (Lieu · Année)
    Gère le *Soft Clustering* (`profile_hypotheses`) et l'*Hypothesis Collapse*
    (effondrement automatique lorsqu'un lien graphe/clé unique relie un élément ambigu à un sous-sous-profil).
    Met à jour `primary_profile_path` et `profile_hypotheses` sur chaque item de `enriched`.
    """
    if not enriched:
        return {"root": None, "dominant_profile": None, "profiles_count": 0}

    root_name = ""
    if target_spec and target_spec.get("core_entity"):
        root_name = " ".join(w.capitalize() for w in target_spec["core_entity"].split()[:3])
    if not root_name:
        root_name = "Profil Principal"

    adj = _build_adjacency(enriched, relations, target_spec=target_spec)
    attrs_by_id = {x["id"]: _extract_profile_attrs(x) for x in enriched}

    # Détection des conflits explicites
    conflict_ids = set()
    for rel in relations or ():
        if str(rel.get("relation_type") or "").upper() == "CONFLICTS_WITH":
            conflict_ids.add(rel.get("src_finding_id"))
            conflict_ids.add(rel.get("dst_finding_id"))

    # --- Niveau 1 : Sous-Profils par Sphère d'Art (`art:*`) ---
    art_groups = {}
    root_direct_items = []
    for item in enriched:
        # Respect d'une confirmation humaine explicite
        tags_l = item.get("tags_list") or []
        art = attrs_by_id[item["id"]]["art"]
        if art != "art:general":
            art_groups.setdefault(art, []).append(item)
        else:
            root_direct_items.append(item)

    # Garde-fou support minimal N_min pour créer un Sous-Profil (ou 1 si seule branche pertinente)
    eff_min_l1 = min_support if len(enriched) >= 4 else 1
    sub_profiles_raw = []
    for art_tag, grp in art_groups.items():
        if len(grp) >= eff_min_l1:
            sub_profiles_raw.append((art_tag, grp))
        else:
            root_direct_items.extend(grp)

    # --- Niveau 2 : Sous-Sous-Profils (Lieu / Année) au sein de chaque Sous-Profil ---
    total_n = max(1, len(enriched))
    corpus_loc_counts = Counter()
    for a in attrs_by_id.values():
        for loc in a["locations"]:
            corpus_loc_counts[loc] += 1

    sub_nodes = []
    all_profile_candidates = []  # pour trouver le sous-profil dominant

    for art_tag, grp in sub_profiles_raw:
        art_label = A._ART_SHORT_LABEL.get(art_tag, taxonomy.ART_LABELS.get(art_tag, art_tag))
        sub_path = f"{root_name} · {art_label}"

        # Compter les localisations au sein du sous-profil
        loc_buckets = {}
        unlocated = []
        for it in grp:
            locs = attrs_by_id[it["id"]]["locations"]
            if locs:
                # Si la requête cible une ville présente dans locs, la privilégier
                req_locs = set((target_spec or {}).get("locations") or [])
                chosen_loc = next((l for l in locs if l in req_locs), locs[0])
                loc_buckets.setdefault(chosen_loc, []).append(it)
            else:
                unlocated.append(it)

        # Critère de ramification L2 : support >= min_support (ou >= 1 si >= 2 lieux distincts concurrents)
        valid_subsub = {}
        eff_min_l2 = 1 if len(loc_buckets) >= 2 else min_support
        for loc, l_items in loc_buckets.items():
            # Calcul du Lift statistique (autorisé si >= lift_threshold OU si plusieurs lieux distincts séparent des homonymes)
            p_loc_given_h = len(l_items) / max(1, len(grp))
            p_loc_corpus = corpus_loc_counts[loc] / total_n
            lift = (p_loc_given_h / p_loc_corpus) if p_loc_corpus > 0 else 1.0
            if len(l_items) >= eff_min_l2 and (lift >= lift_threshold or len(loc_buckets) >= 2 or len(l_items) >= min_support):
                valid_subsub[loc] = list(l_items)
            else:
                unlocated.extend(l_items)

        # Affectation souple (*Soft Clustering*) & Effondrement Probabiliste (*Hypothesis Collapse*)
        still_unlocated = []
        subsub_ids = {loc: {x["id"] for x in l_items} for loc, l_items in valid_subsub.items()}

        for it in unlocated:
            it_id = it["id"]
            # Vérifier confirmation humaine antérieure
            confirmed_path = str(it.get("primary_profile_path") or "")
            tags_l = it.get("tags_list") or []
            if "qual:profile_confirmed" in tags_l and confirmed_path:
                matched_loc = next((loc for loc in valid_subsub if loc.capitalize() in confirmed_path), None)
                if matched_loc:
                    valid_subsub[matched_loc].append(it)
                    subsub_ids[matched_loc].add(it_id)
                    continue

            if not valid_subsub:
                it["primary_profile_path"] = sub_path
                it["profile_hypotheses"] = []
                still_unlocated.append(it)
                continue

            # Calcul de la probabilité bayésienne P(H_{2,loc} | e) pour chaque sous-sous-profil candidat
            raw_probs = {}
            collapsed_to = None
            for loc, l_items in valid_subsub.items():
                # Proximité graphe directe (clé unique, e-mail, avatar, relation)
                neighbors = adj.get(it_id, set())
                direct_links = len(neighbors & subsub_ids[loc])
                s_graph = min(1.0, 0.90 if direct_links > 0 else 0.0)
                conflict = 1.0 if (it_id in conflict_ids and any(x["id"] in conflict_ids for x in l_items)) else 0.0

                prior_weight = math.log(max(1, len(l_items)) + 0.5)
                req_bonus = 0.6 if (target_spec and loc in (target_spec.get("locations") or [])) else 0.0
                z_val = -0.2 + 0.45 * prior_weight + req_bonus + 3.2 * s_graph - 2.5 * conflict
                prob = _sigmoid(z_val)
                raw_probs[loc] = prob
                # Hypothesis Collapse : si lien graphe/clé unique fort -> P >= 0.85 -> migration automatique
                if s_graph >= 0.85 and prob >= 0.85:
                    collapsed_to = loc

            if collapsed_to is not None:
                valid_subsub[collapsed_to].append(it)
                subsub_ids[collapsed_to].add(it_id)
            else:
                # Normalisation de la distribution des possibilités
                s_p = sum(raw_probs.values()) or 1.0
                hyps = []
                for loc, pr in sorted(raw_probs.items(), key=lambda kv: kv[1], reverse=True):
                    hyps.append({
                        "path": f"{sub_path} · {loc.capitalize()}",
                        "label": loc.capitalize(),
                        "chance_pct": int(round((pr / s_p) * 100)),
                    })
                it["primary_profile_path"] = sub_path
                it["profile_hypotheses"] = hyps
                still_unlocated.append(it)

        # Construire les nœuds Sous-Sous-Profils (Niveau 2)
        subsub_nodes = []
        for loc, l_items in valid_subsub.items():
            # Détecter l'année dominante du sous-sous-profil
            y_cnt = Counter(y for x in l_items for y in attrs_by_id[x["id"]]["years"])
            top_year = y_cnt.most_common(1)[0][0] if y_cnt else ""
            ss_label = f"{sub_path} · {loc.capitalize()}" + (f" · ~{top_year}" if top_year else "")
            for x in l_items:
                x["primary_profile_path"] = ss_label
                x["profile_hypotheses"] = []

            has_conf = any(x["id"] in conflict_ids for x in l_items)
            chance = _compute_profile_target_chance(
                l_items, {"art": art_tag, "location": loc, "year": top_year}, target_spec, has_conflict=has_conf
            )
            soft_cands = [
                {
                    "id": u["id"],
                    "title": u.get("title") or u.get("value") or "",
                    "url": u.get("url") or "",
                    "chance_pct": next((h["chance_pct"] for h in (u.get("profile_hypotheses") or []) if h["label"].lower() == loc), 0),
                }
                for u in still_unlocated
                if any(h["label"].lower() == loc for h in (u.get("profile_hypotheses") or []))
            ]
            ss_node = A._make_node(
                node_type="sub_sub_profile",
                key=f"profile:{art_tag}:{loc}",
                label=ss_label,
                depth=2,
                children=[],
                leaves=[A._format_leaf(x) for x in A._sort_leaves(l_items)],
                default_expanded=(chance >= 70),
                extra={
                    "profile_path": ss_label,
                    "chance_pct": chance,
                    "direct_count": len(l_items),
                    "inherited_count": 0,
                    "soft_candidates": soft_cands[:10],
                    "attributes": {"art": art_tag, "location": loc, "year": top_year},
                },
            )
            subsub_nodes.append(ss_node)
            all_profile_candidates.append(ss_node)

        subsub_nodes.sort(key=lambda n: (-int(n.get("chance_pct") or 0), -int(n.get("total_leaves") or 0)))

        sub_chance = _compute_profile_target_chance(
            grp, {"art": art_tag, "location": "", "year": ""}, target_spec, has_conflict=False
        )
        # Si un sous-sous-profil a une chance élevée, le sous-profil parent reflète au moins la moyenne pondérée
        if subsub_nodes:
            best_child_chance = subsub_nodes[0]["chance_pct"]
            sub_chance = max(sub_chance, int(round(0.6 * best_child_chance + 0.4 * sub_chance)))

        sub_node = A._make_node(
            node_type="sub_profile",
            key=f"profile:{art_tag}",
            label=sub_path,
            depth=1,
            children=subsub_nodes,
            leaves=[A._format_leaf(x) for x in A._sort_leaves(still_unlocated)],
            default_expanded=(sub_chance >= 60),
            extra={
                "profile_path": sub_path,
                "chance_pct": sub_chance,
                "direct_count": len(still_unlocated),
                "inherited_count": sum(c["total_leaves"] for c in subsub_nodes),
                "soft_candidates": [],
                "attributes": {"art": art_tag},
            },
        )
        sub_nodes.append(sub_node)
        all_profile_candidates.append(sub_node)

    sub_nodes.sort(key=lambda n: (-int(n.get("chance_pct") or 0), -int(n.get("total_leaves") or 0)))

    for x in root_direct_items:
        x["primary_profile_path"] = root_name
        x["profile_hypotheses"] = []

    root_chance = _compute_profile_target_chance(enriched, {"art": "art:general"}, target_spec)
    root_node = A._make_node(
        node_type="profile_root",
        key=f"profile:root:{taxonomy.normalize_text(root_name) or 'main'}",
        label=root_name,
        depth=0,
        children=sub_nodes,
        leaves=[A._format_leaf(x) for x in A._sort_leaves(root_direct_items)],
        default_expanded=True,
        extra={
            "profile_path": root_name,
            "chance_pct": root_chance,
            "direct_count": len(root_direct_items),
            "inherited_count": sum(c["total_leaves"] for c in sub_nodes),
            "soft_candidates": [],
        },
    )

    dominant = None
    if all_profile_candidates:
        all_profile_candidates.sort(key=lambda n: (-int(n.get("chance_pct") or 0), -int(n.get("depth") or 0), -int(n.get("total_leaves") or 0)))
        dom = all_profile_candidates[0]
        dominant = {
            "label": dom["label"],
            "profile_path": dom["profile_path"],
            "chance_pct": dom["chance_pct"],
            "total_leaves": dom["total_leaves"],
            "attributes": dom.get("attributes") or {},
        }
    else:
        dominant = {
            "label": root_node["label"],
            "profile_path": root_node["profile_path"],
            "chance_pct": root_node["chance_pct"],
            "total_leaves": root_node["total_leaves"],
            "attributes": {},
        }

    return {
        "root": root_node,
        "dominant_profile": dominant,
        "profiles_count": 1 + len(all_profile_candidates),
    }


def _extract_profile_attrs(item):
    """Extrait les attributs discriminants d'un finding (art, lieux, années) pour le profilage probabiliste."""
    text = f"{item.get('title', '')} {item.get('value', '')} {item.get('snippet', '')} {item.get('url', '')}"
    norm = taxonomy.normalize_text(text)
    toks = re.split(r"[^a-z0-9]+", norm)
    locs = sorted({t for t in toks if t in taxonomy.KNOWN_LOCATIONS})
    years = sorted(set(taxonomy.YEAR_RE.findall(norm)))
    if item.get("ref_year") and item["ref_year"] not in years:
        years.append(str(item["ref_year"]))
    art = str(item.get("art_domain") or "art:general")
    return {"art": art, "locations": locs, "years": years}


def _compute_profile_target_chance(items, profile_attrs, target_spec, has_conflict=False):
    """
    Calcule l'indicateur de synthèse `C_profile(H_k) ∈ [5, 99] %` combinant :
      1. Alignement avec les indices saisis dans l'Omni-Input (`target_spec`)
      2. Densité de corroboration interne (sources distinctes + clés uniques `tier:unique`)
      3. Pénalisation en cas de contradiction (lieu/année opposé à la requête ou CONFLICTS_WITH)
    """
    if not items:
        return 10
    avg_conf = sum(float(x.get("confidence") or 0.5) for x in items) / len(items)
    max_conf = max(float(x.get("confidence") or 0.5) for x in items)
    unique_srcs = len({x.get("src_tag") or x.get("source") or "" for x in items})
    has_unique_key = any(x.get("specificity_tier") == "tier:unique" for x in items)

    z = -0.35 + 2.2 * (0.55 * avg_conf + 0.45 * max_conf)
    if unique_srcs >= 2:
        z += 0.45
    if has_unique_key:
        z += 0.50

    if target_spec:
        req_locs = set(target_spec.get("locations") or [])
        req_years = set(target_spec.get("years") or [])
        req_roles = set(target_spec.get("roles") or [])
        p_loc = profile_attrs.get("location", "")
        p_year = profile_attrs.get("year", "")
        p_art = profile_attrs.get("art", "")

        if req_locs and p_loc:
            if p_loc in req_locs:
                z += 1.35
            else:
                z -= 1.85  # Contradiction géographique explicite avec la requête (ex: Colmar vs Paris)
        if req_years and p_year:
            if p_year in req_years:
                z += 0.90
            elif min(abs(int(p_year) - int(ry)) for ry in req_years) > 3:
                z -= 1.20
        if req_roles and p_art and p_art != "art:general":
            # Vérifier cohérence entre métier demandé et art du sous-profil
            role_blob = " ".join(req_roles)
            req_art = taxonomy.detect_art_domain(title=role_blob, snippet=role_blob)
            if req_art == p_art:
                z += 0.85
            elif req_art != "art:general":
                z -= 0.70

    if has_conflict:
        z -= 1.40

    pct = int(round(_sigmoid(z) * 100))
    return max(5, min(99, pct))


def _sigmoid(z):
    if z >= 20.0:
        return 1.0
    if z <= -20.0:
        return 0.0
    return 1.0 / (1.0 + math.exp(-z))


def normalized_shannon_entropy(partition_sizes, total):
    """
    Calcule l'entropie de Shannon normalisée H_norm ∈ [0, 1] :
      H_norm = - (1 / ln(k)) * sum((n_i / m) * ln(n_i / m))
    """
    k = len(partition_sizes)
    if k <= 1 or total <= 1:
        return 0.0
    h = 0.0
    for sz in partition_sizes:
        if sz > 0:
            p = sz / total
            h -= p * math.log(p)
    return h / math.log(k)


