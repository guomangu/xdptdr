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


def _ext_by_probabilistic_profile(item):
    p = str(item.get("primary_profile_path") or "").strip()
    if p:
        return f"prof:{p}", p
    return "prof:racine", "Profil général"


def _ext_by_art(item):
    a = str(item.get("art_domain") or "art:general")
    return a, taxonomy.ART_LABELS.get(a, a)


def _ext_by_temporal_era(item):
    ry = str(item.get("ref_year") or "").strip()
    if ry:
        return f"year:{ry}", f"📅 {ry}"
    era = str(item.get("temporal_era") or "era:date_inconnue")
    return era, taxonomy.ERA_LABELS.get(era, era)


def _ext_by_specificity_tier(item):
    t = str(item.get("specificity_tier") or "tier:common")
    return t, taxonomy.SPECIFICITY_TIER_LABELS.get(t, t)


def _ext_by_epistemic_origin(item):
    chars = item.get("characteristics") or []
    for k in ("char:tiers_officiel", "char:exposition_fuite", "char:inference_technique", "char:auto_declare"):
        if k in chars:
            return k, taxonomy.CHAR_LABELS.get(k, k)
    return "char:auto_declare", taxonomy.CHAR_LABELS["char:auto_declare"]


def _sort_leaves(items):
    return sorted(
        items,
        key=lambda x: (
            -float(x.get("confidence") or 0.0),
            -int(x.get("validated_count") or 0),
            -len(x.get("matched_qualifiers") or ()),
            -float(x.get("anchor_score") or 0.0),
            str(x.get("observed_at") or x.get("created_at") or ""),
        ),
        reverse=False,
    )


def _format_leaf(item):
    """Sérialisation légère d'une feuille pour le JSON de l'arbre."""
    chips = taxonomy.build_display_chips(item)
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
        "art_domain": item.get("art_domain", "art:general"),
        "temporal_era": item.get("temporal_era", "era:date_inconnue"),
        "vitality_state": item.get("vitality_state", "vitality:date_inconnue"),
        "specificity_tier": item.get("specificity_tier", "tier:common"),
        "specificity_score": round(float(item.get("specificity_score") or 0.4), 3),
        "characteristics": item.get("characteristics") or [],
        "primary_profile_path": item.get("primary_profile_path", ""),
        "profile_hypotheses": item.get("profile_hypotheses") or [],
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
        "validated_count": int(item.get("validated_count") or 0),
        "triage_state": item.get("triage_state", ""),
        "triage_status": item.get("triage_status", ""),
        "created_at_ext": item.get("created_at_ext", ""),
        "updated_at_ext": item.get("updated_at_ext", ""),
        "closed_at_ext": item.get("closed_at_ext", ""),
        "external_uid": item.get("external_uid", ""),
        "ref_year": item.get("ref_year", ""),
        "display_chips": chips,
        "tags_count": len(chips),
    }


def _walk_tree_leaves(nodes):
    for nd in nodes or []:
        for lf in nd.get("leaves") or []:
            yield lf
        yield from _walk_tree_leaves(nd.get("children"))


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

        h_norm = A.normalized_shannon_entropy([len(v) for v in groups.values()], m)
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
            merged["reliability"] = node.get("reliability") or child.get("reliability")
        elif node.get("cluster_id") and not merged.get("cluster_id"):
            merged["cluster_id"] = node["cluster_id"]
            merged["primary_finding_id"] = node.get("primary_finding_id", "")
            merged["primary_target"] = node.get("primary_target", "")
            merged["reliability"] = node.get("reliability") or child.get("reliability")
        merged["compressed"] = True
        _recompute_node_metrics(merged)
        return merged

    _recompute_node_metrics(node)
    return node


def _build_generic_axis_roots(filtered, primary_fn, secondary_fn, min_split_size, max_depth, used_base):
    """Construit les racines d'arbre pour les axes dynamiques (`art`, `time`, `rarity`, `evidence`)."""
    p0_groups = {}
    p0_labels = {}
    for item in filtered:
        k0, l0 = primary_fn(item)
        p0_groups.setdefault(k0, []).append(item)
        p0_labels[k0] = l0

    roots = []
    for k0, items0 in p0_groups.items():
        p1_groups = {}
        p1_labels = {}
        for it in items0:
            k1, l1 = secondary_fn(it)
            p1_groups.setdefault(k1, []).append(it)
            p1_labels[k1] = l1

        p1_nodes = []
        for k1, items1 in p1_groups.items():
            children, leaves = partition_recursive(
                items1,
                depth=2,
                used_extractors=set(used_base),
                min_split_size=min_split_size,
                max_depth=max_depth,
            )
            p1_nodes.append(_make_node(
                node_type="facet",
                key=k1,
                label=p1_labels[k1],
                depth=1,
                children=children,
                leaves=leaves,
                default_expanded=(len(p1_groups) <= 2),
            ))
        p1_nodes.sort(key=_node_sort_key)
        root_node = _make_node(
            node_type="axis_root",
            key=k0,
            label=p0_labels[k0],
            depth=0,
            children=p1_nodes,
            leaves=[],
            default_expanded=True,
        )
        roots.append(compress_single_child_chains(root_node, is_root_family=True))

    roots.sort(key=_node_sort_key)
    return roots


def build_recursive_tree(
    findings,
    relations,
    target="",
    min_split_size=6,
    max_depth=7,
    filter_tags=None,
    filter_family="",
    root_axis="identity",
):
    """
    Point d'entrée principal : construit l'arbre récursif multi-paliers complet
    selon l'axe racine choisi (`profiles`, `identity`, `art`, `time`, `rarity`, `evidence`)
    et retourne `{tree, stats, enriched, temporal_relations, temporal_profile, profiles, root_axis}`.
    """
    min_split_size = max(2, min(50, int(min_split_size or 6)))
    max_depth = max(3, min(10, int(max_depth or 7)))
    axis = str(root_axis or "identity").strip().lower()
    if axis not in ("profiles", "identity", "art", "time", "rarity", "evidence"):
        axis = "identity"
    target_spec = taxonomy.parse_target_spec(target) if target else None

    enriched = A.enrich_and_score_findings(findings, relations, target_spec=target_spec, gamma=0.85)
    # V2.3 — Corrélation Chrono-OSINT (CO_CREATED_WITH / MIGRATED_TO / CONFLICTS_WITH) + profil circadien
    temporal_relations = A.correlate_temporal_lifecycle(enriched, target_spec=target_spec)
    temporal_profile = A.compute_temporal_profile(enriched)
    all_relations = list(relations or []) + temporal_relations

    # Spec 06 §5 — Profilage Probabiliste Hiérarchique (toujours calculé pour alimenter primary_profile_path & portrait)
    profiles_res = A.build_probabilistic_profiles(enriched, all_relations, target_spec=target_spec)
    # Fiabilité quantifiée des profils (chaîne tags -> sources -> profil) sur le nœud racine et chaque sous-profil
    _prof_root = (profiles_res or {}).get("root")
    if _prof_root:
        for _pn in [_prof_root] + list(_prof_root.get("children") or []):
            _pn["reliability"] = A._cluster_reliability(list(_walk_tree_leaves([_pn])))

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
    by_art = Counter(x.get("art_domain", "art:general") for x in filtered)
    by_era = Counter(x.get("temporal_era", "era:date_inconnue") for x in filtered)
    by_vitality = Counter(x.get("vitality_state", "vitality:date_inconnue") for x in filtered)
    by_tier = Counter(x.get("specificity_tier", "tier:common") for x in filtered)

    if axis == "profiles":
        # Si un filtre est actif, reconstruire les profils sur `filtered`
        if filter_family or req_tags:
            p_filt = A.build_probabilistic_profiles(filtered, all_relations, target_spec=target_spec)
            tree_roots = [p_filt["root"]] if p_filt["root"] else []
        else:
            tree_roots = [profiles_res["root"]] if profiles_res["root"] else []
    elif axis == "art":
        tree_roots = _build_generic_axis_roots(
            filtered, _ext_by_art, _ext_by_temporal_era, min_split_size, max_depth, ("by_art", "by_temporal_era")
        )
    elif axis == "time":
        tree_roots = _build_generic_axis_roots(
            filtered,
            _ext_by_temporal_era,
            lambda it: (it.get("vitality_state", "vitality:date_inconnue"), taxonomy.VITALITY_LABELS.get(it.get("vitality_state", ""), "Vitalité")),
            min_split_size,
            max_depth,
            ("by_temporal_era", "by_temporal_bucket"),
        )
    elif axis == "rarity":
        tree_roots = _build_generic_axis_roots(
            filtered, _ext_by_specificity_tier, _ext_by_data_type, min_split_size, max_depth, ("by_specificity_tier", "by_data_type")
        )
        tier_order = {"tier:unique": 0, "tier:rare": 1, "tier:common": 2, "tier:characteristic": 3}
        tree_roots.sort(key=lambda n: tier_order.get(n.get("key", ""), 9))
    elif axis == "evidence":
        def _ext_persist(it):
            chs = it.get("characteristics") or []
            for ck in ("char:immuable", "char:archive_scellee", "char:volatil"):
                if ck in chs:
                    return ck, taxonomy.CHAR_LABELS.get(ck, ck)
            return "char:volatil", taxonomy.CHAR_LABELS["char:volatil"]

        tree_roots = _build_generic_axis_roots(
            filtered, _ext_by_epistemic_origin, _ext_persist, min_split_size, max_depth, ("by_epistemic_origin",)
        )
    else:
        # Mode classique `identity` (P0 Familles -> P1 Clusters DSU -> P2 Domaines -> P3..PN Entropie)
        tree_roots = []
        for fam_key in taxonomy.FAMILY_ORDER:
            fam_items = [x for x in filtered if x["family"] == fam_key]
            if not fam_items:
                continue

            identity_clusters = A.resolve_identity_clusters(
                fam_items, all_relations, family_key=fam_key, target_spec=target_spec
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
                        "reliability": cluster.get("reliability"),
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
        "by_art": dict(by_art),
        "by_era": dict(by_era),
        "by_vitality": dict(by_vitality),
        "by_tier": dict(by_tier),
        "signal_ratio": round(
            (by_family.get("family:direct", 0) + by_family.get("family:ecosystem", 0)) / total, 4
        ) if total else 0.0,
        "temporal_profile": temporal_profile,
        "temporal_relations_count": len(temporal_relations),
        "dominant_profile": profiles_res.get("dominant_profile"),
        "root_axis": axis,
        # Chaîne de fiabilité globale quantifiée : tags validés -> sources corroborées -> profils
        "reliability": {
            **A._cluster_reliability(enriched),
            "sources_total": len(enriched),
            "sources_corroborated": sum(1 for x in enriched if float(x.get("corroboration_score") or 0) > 0),
        },
    }
    return {
        "tree": tree_roots,
        "stats": stats,
        "enriched": enriched,
        "temporal_relations": temporal_relations,
        "temporal_profile": temporal_profile,
        "profiles": profiles_res,
        "root_axis": axis,
    }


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


FACET_EXTRACTORS = (
    ("by_data_type", _ext_by_data_type),
    ("by_platform_or_host", _ext_by_platform_or_host),
    ("by_url_prefix", _ext_by_url_prefix),
    ("by_temporal_bucket", _ext_by_temporal_bucket),
    ("by_source_engine", _ext_by_source_engine),
    ("by_confidence_band", _ext_by_confidence_band),
    ("by_probabilistic_profile", _ext_by_probabilistic_profile),
    ("by_art", _ext_by_art),
    ("by_temporal_era", _ext_by_temporal_era),
    ("by_specificity_tier", _ext_by_specificity_tier),
    ("by_epistemic_origin", _ext_by_epistemic_origin),
)


