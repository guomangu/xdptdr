#!/usr/bin/env python3
"""
Moteur d'Arbre Récursif Multi-Paliers, Scoring Graphe & Résolution d'Entités (DSU).
100 % bibliothèque standard Python 3.11 (zéro dépendance pip).

Pipeline déterministe :
  1. Enrichissement bi-axial (`taxonomy.classify_and_tag`) + S_anchor
  2. Propagation graphe BFS (gamma = 0.85) -> S_graph + Corroboration multi-sources -> S_corr
  3. Score composite C(v) et affectation Famille P0
  4. Résolution des identités / sujets P1 par Union-Find (Disjoint Set Union)
  5. Partitionnement P2 (domain:*) puis récursion dynamique P3..P_max par entropie de Shannon normalisée
  6. Compression ascendante des chemins unitaires (Radix-like path compression)
  7. Cache LRU borné (16 entrées max) invalidé automatiquement à chaque écriture SQLite
"""

import math
import re
import threading
import urllib.parse
from collections import Counter, OrderedDict, deque

import taxonomy

# Types de relations techniques forts utilisés pour la propagation BFS et le clustering P1
STRONG_RELATION_TYPES = {
    "same_domain",
    "same_email",
    "same_username",
    "san_match",
    "analytics_id",
    "exif_author",
    # Relations historiques du Hub (compatibilité ascendante)
    "HAS_SUBDOMAIN",
    "SHARES_TLS_SAN",
    "USES_ANALYTICS",
    "RESOLVES_TO",
    "HAS_PROFILE",
    "HAS_CONTACT",
    "CONTAINS_CONTACT",
    "AUTHORED_BY",
    "LOCATED_AT",
    "USES_TECH",
    "PIVOTED_FROM",
    "CORROBORATES",
    "SHARES_AVATAR",
    "AFFILIATED_WITH",
}

_CACHE_LOCK = threading.Lock()
_TREE_CACHE = OrderedDict()
_TREE_CACHE_MAX = 16


# ==============================================================================
# Cache LRU borné (16 entrées)
# ==============================================================================
def invalidate_tree_cache():
    """Invalide l'intégralité du cache LRU lors de toute écriture SQLite."""
    with _CACHE_LOCK:
        _TREE_CACHE.clear()


def get_cached_tree(cache_key):
    with _CACHE_LOCK:
        if cache_key in _TREE_CACHE:
            _TREE_CACHE.move_to_end(cache_key)
            return _TREE_CACHE[cache_key]
    return None


def put_cached_tree(cache_key, value):
    with _CACHE_LOCK:
        _TREE_CACHE[cache_key] = value
        _TREE_CACHE.move_to_end(cache_key)
        while len(_TREE_CACHE) > _TREE_CACHE_MAX:
            _TREE_CACHE.popitem(last=False)


# ==============================================================================
# Union-Find (Disjoint Set Union) pur Python
# ==============================================================================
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


# ==============================================================================
# Extraction de pivots techniques implicites & Propagation BFS
# ==============================================================================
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
            if not rtype or rtype in STRONG_RELATION_TYPES or rtype.lower() in STRONG_RELATION_TYPES:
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
        )
        item["category"] = cl["category"]
        item["data_type"] = cl["data_type"]
        item["data_domain"] = cl["data_domain"]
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
        s_corr = min(0.15, 0.05 * (k_eff - 1))
        x["corroboration_score"] = round(s_corr, 4)

        composite = min(1.00, max(x["anchor_score"], x["graph_score"]) + s_corr)
        x["confidence"] = round(composite, 4)

        if k_eff >= 2 and "qual:corroborated" not in x["tags_list"]:
            x["tags_list"] = sorted(set(x["tags_list"] + ["qual:corroborated"]))
            x["tags"] = taxonomy.serialize_tags(x["tags_list"])

        x["family"] = taxonomy.assign_family(x["anchor_score"], x["graph_score"])

    return enriched


def _corroboration_key(item):
    url = str(item.get("url") or "").strip().lower().rstrip("/")
    if url:
        return f"url:{url}"
    val = taxonomy.normalize_text(item.get("value") or item.get("title") or "")
    return f"val:{val[:120]}"


# ==============================================================================
# P2 — Similarité Jaro-Winkler, First-Token Lock & Détection de Contradictions
# ==============================================================================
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


_BIRTH_YEAR_CTX_RE = re.compile(r"(?:n[eé]e?\s+(?:en\s+)?|born\s+(?:in\s+)?|\()\b((?:19[3-9]\d|20[01]\d))\b", re.IGNORECASE)


def _extract_factual_attrs(item):
    """Extrait les attributs factuels (année de naissance explicite, lieux) pour détecter les contradictions."""
    text = f"{item.get('title', '')} {item.get('snippet', '')}"
    norm = taxonomy.normalize_text(text)
    years = {int(y) for y in _BIRTH_YEAR_CTX_RE.findall(text)}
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


# ==============================================================================
# Résolution des Identités / Sujets (P1) par Union-Find avec gestion CONFLICTS_WITH
# ==============================================================================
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
        label = _build_cluster_label(grp, best, family_key, idx, target_spec)
        for item in grp:
            item["cluster_id"] = cluster_id
        clusters.append({
            "cluster_id": cluster_id,
            "label": label,
            "primary_finding_id": best["id"],
            "primary_target": _best_pivot_target(best, target_spec),
            "items": grp,
        })

    return clusters


def _best_pivot_target(best_item, target_spec=None):
    val = str(best_item.get("value") or "").strip()
    if val and not val.startswith(("http://", "https://")) and len(val) <= 100:
        return val
    url = str(best_item.get("url") or "").strip()
    if url:
        host = taxonomy.extract_host(url)
        if host:
            return host
    return (target_spec or {}).get("clean", "") or str(best_item.get("target") or "")


def _build_cluster_label(grp, best, family_key, idx, target_spec=None):
    if family_key == "family:direct" and target_spec and target_spec.get("clean"):
        return f"{target_spec['clean']} (Identité principale)"

    # Chercher un domaine ou marqueur dominant dans le cluster
    hosts = Counter(
        taxonomy.extract_registrable_domain(i.get("url") or "")
        for i in grp
        if i.get("url")
    )
    hosts.pop("", None)
    top_host = hosts.most_common(1)[0][0] if hosts else ""

    if family_key == "family:homonym":
        ctx_counts = Counter()
        for i in grp:
            for mk in taxonomy.extract_context_markers(i):
                if mk.startswith("ctx:"):
                    ctx_counts[mk[4:]] += 1
        if ctx_counts:
            ctx_lbl = ctx_counts.most_common(1)[0][0].title()
            return f"Homonyme #{idx} — {ctx_lbl}"
        if top_host:
            return f"Homonyme #{idx} ({top_host})"
        title_short = (best.get("title") or best.get("value") or f"Homonyme #{idx}").strip()[:48]
        return f"Homonyme #{idx} — {title_short}"

    if family_key == "family:noise":
        if top_host:
            return f"Sources périphériques ({top_host})"
        return f"Mentions périphériques #{idx}"

    # Écosystème lié
    if top_host:
        return f"Entité liée : {top_host}"
    raw_lbl = (best.get("title") or best.get("value") or f"Entité #{idx}").strip()
    return raw_lbl[:56] + ("…" if len(raw_lbl) > 56 else "")


# ==============================================================================
# Extracteurs de Facettes & Entropie de Shannon Normalisée (Section 4.2 & 4.3)
# ==============================================================================
def _ext_by_data_type(item):
    t = item.get("primary_type_tag") or item.get("data_type") or "type:web_page"
    return t, taxonomy.TYPE_LABELS.get(t, t.replace("type:", ""))


def _ext_by_platform_or_host(item):
    url = str(item.get("url") or "")
    host = taxonomy.extract_host(url)
    if not host:
        val = str(item.get("value") or "")
        if "." in val and " " not in val and "@" not in val:
            host = taxonomy.extract_host(val)
        elif "@" in val:
            host = val.split("@", 1)[1].lower()
    if not host:
        return "host:local", "Sans hôte"
    if host.startswith("www."):
        host = host[4:]
    return f"host:{host}", host


def _ext_by_url_prefix(item):
    url = str(item.get("url") or "")
    if not url:
        return "path:/", "Racine / Sans URL"
    path = urllib.parse.urlparse(url).path or "/"
    segs = [s for s in path.split("/") if s]
    if not segs:
        return "path:/", "Racine (/)"
    first = segs[0].lower()[:32]
    return f"path:/{first}/", f"/{first}/"


def _ext_by_temporal_bucket(item):
    ts = str(item.get("observed_at") or item.get("created_at") or "").strip()
    m = re.match(r"^(\d{4})-(\d{2})", ts)
    if not m:
        m_y = re.match(r"^(\d{4})", ts)
        if m_y:
            y = m_y.group(1)
            return f"time:{y}", y
        return "time:unknown", "Date inconnue"
    year, month = int(m.group(1)), int(m.group(2))
    quarter = (max(1, min(12, month)) - 1) // 3 + 1
    lbl = f"{year}-Q{quarter}"
    return f"time:{lbl}", lbl


def _ext_by_source_engine(item):
    s = item.get("src_tag") or taxonomy.normalize_source_tag(item.get("source"))
    pretty = {
        "src:searxng": "SearXNG",
        "src:spiderfoot": "SpiderFoot",
        "src:socmint": "SOCMINT (Maigret/Holehe)",
        "src:webcheck": "Web-Check",
        "src:forensics": "Doc-Forensics",
        "src:autopivot": "Auto-Pivot",
        "src:github": "GitHub API",
    }.get(s, s.replace("src:", "").title())
    return s, pretty


def _ext_by_confidence_band(item):
    c = float(item.get("confidence") or 0.0)
    if c >= 0.85:
        return "conf:high", "Confiance Haute (>= 85%)"
    if c >= 0.60:
        return "conf:medium", "Confiance Moyenne (60-84%)"
    return "conf:low", "Confiance Faible (< 60%)"


# Pile ordonnée d'extracteurs candidats (priorité 1 -> 6)
FACET_EXTRACTORS = (
    ("by_data_type", _ext_by_data_type),
    ("by_platform_or_host", _ext_by_platform_or_host),
    ("by_url_prefix", _ext_by_url_prefix),
    ("by_temporal_bucket", _ext_by_temporal_bucket),
    ("by_source_engine", _ext_by_source_engine),
    ("by_confidence_band", _ext_by_confidence_band),
)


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


def _sort_leaves(items):
    return sorted(
        items,
        key=lambda x: (
            -float(x.get("confidence") or 0.0),
            -len(x.get("matched_qualifiers") or ()),
            -float(x.get("anchor_score") or 0.0),
            str(x.get("observed_at") or x.get("created_at") or ""),
        ),
        reverse=False,
    )


def _format_leaf(item):
    """Sérialisation légère d'une feuille pour le JSON de l'arbre."""
    return {
        "id": item.get("id", ""),
        "inv_id": item.get("inv_id", ""),
        "target": item.get("target", ""),
        "source": item.get("source", ""),
        "category": item.get("category", "web"),
        "family": item.get("family", "family:ecosystem"),
        "cluster_id": item.get("cluster_id", ""),
        "data_type": item.get("data_type", "type:web_page"),
        "data_domain": item.get("data_domain", "domain:web_presence"),
        "tags": item.get("tags_list") or taxonomy.parse_tags_field(item.get("tags")),
        "matched_qualifiers": item.get("matched_qualifiers") or [],
        "title": item.get("title", ""),
        "value": item.get("value", ""),
        "url": item.get("url", ""),
        "snippet": item.get("snippet", ""),
        "engine": item.get("engine", ""),
        "created_at": item.get("created_at", ""),
        "observed_at": item.get("observed_at") or item.get("created_at", ""),
        "archive_id": item.get("archive_id"),
        "confidence": round(float(item.get("confidence") or 0.0), 4),
        "anchor_score": round(float(item.get("anchor_score") or 0.0), 4),
        "graph_score": round(float(item.get("graph_score") or 0.0), 4),
    }


def _make_node(
    node_type,
    key,
    label,
    depth,
    children=None,
    leaves=None,
    default_expanded=False,
    extra=None,
):
    children = list(children or [])
    leaves = list(leaves or [])
    node = {
        "node_type": node_type,
        "key": key,
        "label": label,
        "depth": depth,
        "level_label": f"P{depth}",
        "default_expanded": bool(default_expanded),
        "children": children,
        "leaves": leaves,
    }
    if extra:
        node.update(extra)
    _recompute_node_metrics(node)
    return node


def _recompute_node_metrics(node):
    """Calcule les métriques agrégées d'un nœud (total_leaves, max_confidence, tags_summary, urls)."""
    total_leaves = len(node["leaves"])
    max_conf = 0.0
    tag_counts = Counter()
    urls = []
    seen_urls = set()

    for lf in node["leaves"]:
        c = float(lf.get("confidence") or 0.0)
        if c > max_conf:
            max_conf = c
        for t in lf.get("tags") or ():
            if t.startswith(("type:", "domain:", "qual:")):
                tag_counts[t] += 1
        u = lf.get("url") or ""
        if u and u.startswith(("http://", "https://")) and u not in seen_urls and len(urls) < 10:
            seen_urls.add(u)
            urls.append({"url": u, "title": lf.get("title") or u})

    for ch in node["children"]:
        total_leaves += ch.get("total_leaves", 0)
        if ch.get("max_confidence", 0.0) > max_conf:
            max_conf = ch["max_confidence"]
        for t, cnt in (ch.get("tags_summary") or {}).items():
            tag_counts[t] += cnt
        for u_obj in ch.get("urls") or ():
            u = u_obj.get("url") or ""
            if u and u not in seen_urls and len(urls) < 10:
                seen_urls.add(u)
                urls.append(u_obj)

    node["total_leaves"] = total_leaves
    node["max_confidence"] = round(max_conf, 4)
    node["tags_summary"] = dict(tag_counts.most_common(6))
    node["urls"] = urls


def _node_sort_key(node):
    return (-float(node.get("max_confidence") or 0.0), -int(node.get("total_leaves") or 0), node.get("label", ""))


def partition_recursive(items, depth, used_extractors, min_split_size=6, max_depth=7):
    """
    Partitionne récursivement `items` à partir de P3 jusqu'à `max_depth`
    en choisissant à chaque étape l'extracteur non utilisé maximisant H_norm.
    Retourne `(children, leaves)`.
    """
    m = len(items)
    if m <= min_split_size or depth >= max_depth:
        return [], [_format_leaf(x) for x in _sort_leaves(items)]

    best_choice = None  # (entropy, -priority_idx, ext_name, groups_dict, labels_dict)
    for prio_idx, (ext_name, ext_fn) in enumerate(FACET_EXTRACTORS):
        if ext_name in used_extractors:
            continue
        groups = {}
        labels = {}
        for x in items:
            k, lbl = ext_fn(x)
            groups.setdefault(k, []).append(x)
            labels[k] = lbl

        k_parts = len(groups)
        # Rejeter les axes triviaux (k <= 1 ou k == m -> uniquement des singletons)
        if k_parts <= 1 or k_parts >= m:
            continue

        h_norm = normalized_shannon_entropy([len(v) for v in groups.values()], m)
        cand = (round(h_norm, 6), -prio_idx, ext_name, groups, labels)
        if best_choice is None or cand[:2] > best_choice[:2]:
            best_choice = cand

    if best_choice is None:
        return [], [_format_leaf(x) for x in _sort_leaves(items)]

    _h, _neg_prio, ext_name, groups, labels = best_choice
    next_used = set(used_extractors) | {ext_name}
    children = []
    for grp_key, grp_items in groups.items():
        sub_children, sub_leaves = partition_recursive(
            grp_items,
            depth=depth + 1,
            used_extractors=next_used,
            min_split_size=min_split_size,
            max_depth=max_depth,
        )
        children.append(_make_node(
            node_type=ext_name,
            key=grp_key,
            label=labels[grp_key],
            depth=depth,
            children=sub_children,
            leaves=sub_leaves,
            default_expanded=False,
        ))

    children.sort(key=_node_sort_key)
    return children, []


def compress_single_child_chains(node, is_root_family=False):
    """
    Compression ascendante de chemin (type arbre Radix) :
    Si un nœud interne u (en dessous de P0) possède exactement 1 enfant v et aucune feuille directe,
    u et v sont fusionnés en un nœud composite `u.label → v.label` tout en conservant
    les métadonnées d'identité (cluster_id, primary_finding_id, primary_target) pour l'UI.
    """
    node["children"] = [compress_single_child_chains(ch, is_root_family=False) for ch in node["children"]]

    if not is_root_family and len(node["children"]) == 1 and not node["leaves"]:
        child = node["children"][0]
        merged = dict(child)
        merged["label"] = f"{node['label']} → {child['label']}"
        merged["depth"] = node["depth"]
        merged["level_label"] = node["level_label"]
        merged["default_expanded"] = node.get("default_expanded") or child.get("default_expanded")
        # Préserver l'identité si le parent était un nœud P1 (identity)
        if node.get("node_type") == "identity":
            merged["node_type"] = "identity"
            merged["cluster_id"] = node.get("cluster_id") or node.get("key")
            merged["primary_finding_id"] = node.get("primary_finding_id", "")
            merged["primary_target"] = node.get("primary_target", "")
        elif node.get("cluster_id") and not merged.get("cluster_id"):
            merged["cluster_id"] = node["cluster_id"]
            merged["primary_finding_id"] = node.get("primary_finding_id", "")
            merged["primary_target"] = node.get("primary_target", "")
        merged["compressed"] = True
        _recompute_node_metrics(merged)
        return merged

    _recompute_node_metrics(node)
    return node


def build_recursive_tree(
    findings,
    relations,
    target="",
    min_split_size=6,
    max_depth=7,
    filter_tags=None,
    filter_family="",
):
    """
    Point d'entrée principal : construit l'arbre récursif multi-paliers complet
    et retourne `{tree, stats, enriched}`.
    """
    min_split_size = max(2, min(50, int(min_split_size or 6)))
    max_depth = max(3, min(10, int(max_depth or 7)))
    target_spec = taxonomy.parse_target_spec(target) if target else None

    enriched = enrich_and_score_findings(findings, relations, target_spec=target_spec, gamma=0.85)

    # Filtrage optionnel par tags (ex: ["type:email", "domain:code_devops"]) et/ou famille
    req_tags = set(taxonomy.parse_tags_field(filter_tags)) if filter_tags else set()
    filtered = enriched
    if filter_family:
        filtered = [x for x in filtered if x["family"] == filter_family]
    if req_tags:
        filtered = [x for x in filtered if req_tags.issubset(set(x["tags_list"]))]

    # Compteurs statistiques globaux (sur l'ensemble enrichi filtré)
    by_family = Counter(x["family"] for x in filtered)
    by_domain = Counter(x["primary_domain_tag"] for x in filtered)
    by_type = Counter(x["primary_type_tag"] for x in filtered)

    tree_roots = []
    for fam_key in taxonomy.FAMILY_ORDER:
        fam_items = [x for x in filtered if x["family"] == fam_key]
        if not fam_items:
            continue

        identity_clusters = resolve_identity_clusters(
            fam_items, relations, family_key=fam_key, target_spec=target_spec
        )
        id_nodes = []
        for idx_c, cluster in enumerate(identity_clusters):
            domain_groups = {}
            for item in cluster["items"]:
                domain_groups.setdefault(item["primary_domain_tag"], []).append(item)

            dom_nodes = []
            for dom_tag, dom_items in domain_groups.items():
                children, leaves = partition_recursive(
                    dom_items,
                    depth=3,
                    used_extractors=set(),
                    min_split_size=min_split_size,
                    max_depth=max_depth,
                )
                dom_nodes.append(_make_node(
                    node_type="domain",
                    key=dom_tag,
                    label=taxonomy.DOMAIN_LABELS.get(dom_tag, dom_tag),
                    depth=2,
                    children=children,
                    leaves=leaves,
                    default_expanded=False,
                ))

            dom_nodes.sort(key=_node_sort_key)
            # Ouvrir automatiquement la facette la plus riche de la 1re identité directe/écosystème
            if idx_c == 0 and fam_key in ("family:direct", "family:ecosystem") and dom_nodes:
                dom_nodes[0]["default_expanded"] = True

            id_nodes.append(_make_node(
                node_type="identity",
                key=cluster["cluster_id"],
                label=cluster["label"],
                depth=1,
                children=dom_nodes,
                leaves=[],
                default_expanded=(idx_c == 0 and fam_key in ("family:direct", "family:ecosystem")),
                extra={
                    "cluster_id": cluster["cluster_id"],
                    "primary_finding_id": cluster["primary_finding_id"],
                    "primary_target": cluster["primary_target"],
                },
            ))

        id_nodes.sort(key=_node_sort_key)
        root_node = _make_node(
            node_type="family",
            key=fam_key,
            label=taxonomy.FAMILY_LABELS.get(fam_key, fam_key),
            depth=0,
            children=id_nodes,
            leaves=[],
            default_expanded=(fam_key in ("family:direct", "family:ecosystem")),
            extra={"identity_count": len(id_nodes)},
        )
        tree_roots.append(compress_single_child_chains(root_node, is_root_family=True))

    total = len(filtered)
    stats = {
        "total_findings": total,
        "by_family": dict(by_family),
        "by_domain": dict(by_domain),
        "by_type": dict(by_type),
        "signal_ratio": round(
            (by_family.get("family:direct", 0) + by_family.get("family:ecosystem", 0)) / total, 4
        ) if total else 0.0,
    }
    return {"tree": tree_roots, "stats": stats, "enriched": enriched}


# ==============================================================================
# Rendu Markdown hiérarchique pour les exports scellés HMAC-SHA256
# ==============================================================================
def render_tree_markdown(tree_roots):
    """
    Génère une table des matières hiérarchique + sections structurées en Markdown.
    Cible directe & Écosystème en priorité ; Homonymes & Bruit en annexe synthétique.
    """
    if not tree_roots:
        return []

    lines = ["## 🌲 Sommaire hiérarchique (Arbre récursif multi-paliers)", ""]
    for root in tree_roots:
        lines.append(
            f"- **{root['label']}** — {root['total_leaves']} élément(s) "
            f"(conf. max {int(round(root['max_confidence'] * 100))}%)"
        )
        for ch in root.get("children") or ():
            lines.append(f"  - {ch['label']} ({ch['total_leaves']})")
    lines.append("")

    def _emit_node(node, heading_level, compact=False):
        prefix = "#" * min(6, heading_level)
        lines.append(
            f"{prefix} [{node['level_label']}] {node['label']} "
            f"({node['total_leaves']} · conf. max {int(round(node['max_confidence'] * 100))}%)"
        )
        lines.append("")
        leaves = node.get("leaves") or []
        if leaves:
            limit = 15 if compact else 50
            for lf in leaves[:limit]:
                t = lf.get("title") or lf.get("value") or ""
                v = lf.get("value") or ""
                u = lf.get("url") or ""
                src = lf.get("source") or ""
                conf = int(round(float(lf.get("confidence") or 0.0) * 100))
                tag_str = " ".join(f"`{tg}`" for tg in (lf.get("tags") or [])[:4])
                val_suffix = f" — `{v}`" if (v and v != u and v not in t) else ""
                if u:
                    lines.append(f"- **[{t}]({u})**{val_suffix} *(source: {src}, conf: {conf}%)* {tag_str}")
                else:
                    lines.append(f"- `{v or t}` *(source: {src}, conf: {conf}%)* {tag_str}")
            if len(leaves) > limit:
                lines.append(f"- *… et {len(leaves) - limit} autre(s) élément(s) dans cette branche.*")
            lines.append("")
        for ch in node.get("children") or ():
            _emit_node(ch, heading_level + 1, compact=compact)

    priority_roots = [r for r in tree_roots if r["key"] in ("family:direct", "family:ecosystem")]
    annex_roots = [r for r in tree_roots if r["key"] in ("family:homonym", "family:noise")]

    for root in priority_roots:
        _emit_node(root, heading_level=2, compact=False)

    if annex_roots:
        lines.append("## 📎 Annexe synthétique : Homonymes & Bruit lexical")
        lines.append("")
        for root in annex_roots:
            _emit_node(root, heading_level=3, compact=True)

    return lines
