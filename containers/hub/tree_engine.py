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

import email.utils
import math
import re
import threading
import urllib.parse
from collections import Counter, OrderedDict, deque
from datetime import datetime, timezone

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
    # Relations V2 (pivots cryptographiques, immuables, vérifiés & Chrono-OSINT)
    "SHARES_SSH_KEY",
    "SHARES_PGP_KEY",
    "SAME_PLATFORM_UID",
    "VERIFIED_LINK",
    "CO_CREATED_WITH",
    "MIGRATED_TO",
    "HAS_EMAIL",
    "HAS_PHONE",
}

_CACHE_LOCK = threading.Lock()
_TREE_CACHE = OrderedDict()
_TREE_CACHE_MAX = 16


# ==============================================================================
# Cache LRU borné (16 entrées)
# ==============================================================================






# ==============================================================================
# Union-Find (Disjoint Set Union) pur Python
# ==============================================================================


# ==============================================================================
# Extraction de pivots techniques implicites & Propagation BFS
# ==============================================================================








# ==============================================================================
# P2 — Similarité Jaro-Winkler, First-Token Lock & Détection de Contradictions
# ==============================================================================






_BIRTH_YEAR_CTX_RE = re.compile(r"(?:n[eé]e?\s+(?:en\s+)?|born\s+(?:in\s+)?|\()\b((?:19[3-9]\d|20[01]\d))\b", re.IGNORECASE)






# ==============================================================================
# V2.3 — Moteur Chrono-OSINT (created / updated / closed + Profilage Circadien)
# ==============================================================================














# ==============================================================================
# Résolution des Identités / Sujets (P1) par Union-Find avec gestion CONFLICTS_WITH
# ==============================================================================






# ==============================================================================
# Extracteurs de Facettes & Entropie de Shannon Normalisée (Section 4.2 & 4.3)
# ==============================================================================












# Pile ordonnée d'extracteurs candidats (priorité 1 -> 6)
































# ==============================================================================
# Spec 06 §5 — Moteur de Profils Flexibles Probabilistes
# (Profil -> Sous-Profil -> Sous-Sous-Profil + Soft Clustering + Hypothesis Collapse)
# ==============================================================================
_ART_SHORT_LABEL = {
    "art:ingenierie_code": "Développeur / Code",
    "art:creation_son_image": "Création / Musique",
    "art:business_juridique": "Business / Juridique",
    "art:science_academique": "Sciences / Recherche",
    "art:citoyen_associatif": "Civique / Associatif",
    "art:gaming_communaute": "Gaming / Communautés",
}














# ==============================================================================
# Rendu Markdown hiérarchique pour les exports scellés HMAC-SHA256
# ==============================================================================


# --- Façade de ré-exportation (plan d'amélioration §2.2) : les points d'entrée
# --- historiques restent importables sans modification (tests inchangés). ---
import tree_scoring as _tree_scoring
import tree_builder as _tree_builder
_MOVED = {
    'invalidate_tree_cache': _tree_scoring,
    'get_cached_tree': _tree_scoring,
    'put_cached_tree': _tree_scoring,
    '_DisjointSet': _tree_scoring,
    '_extract_technical_pivots': _tree_scoring,
    '_build_adjacency': _tree_scoring,
    'enrich_and_score_findings': _tree_scoring,
    '_corroboration_key': _tree_scoring,
    'jaro_similarity': _tree_scoring,
    'jaro_winkler_similarity': _tree_scoring,
    'names_compatible_jaro_winkler': _tree_scoring,
    '_extract_factual_attrs': _tree_scoring,
    '_has_factual_conflict': _tree_scoring,
    'parse_utc_datetime': _tree_scoring,
    'normalize_timestamp_utc': _tree_scoring,
    '_has_exact_day_precision': _tree_scoring,
    '_share_lexical_or_context_clue': _tree_scoring,
    '_extract_target_birth_year': _tree_scoring,
    'correlate_temporal_lifecycle': _tree_scoring,
    'compute_temporal_profile': _tree_scoring,
    'resolve_identity_clusters': _tree_scoring,
    '_cluster_reliability': _tree_scoring,
    'build_probabilistic_profiles': _tree_scoring,
    '_extract_profile_attrs': _tree_scoring,
    '_compute_profile_target_chance': _tree_scoring,
    '_sigmoid': _tree_scoring,
    'normalized_shannon_entropy': _tree_scoring,
    '_best_pivot_target': _tree_builder,
    '_build_cluster_label': _tree_builder,
    '_ext_by_data_type': _tree_builder,
    '_ext_by_platform_or_host': _tree_builder,
    '_ext_by_url_prefix': _tree_builder,
    '_ext_by_temporal_bucket': _tree_builder,
    '_ext_by_source_engine': _tree_builder,
    '_ext_by_confidence_band': _tree_builder,
    '_ext_by_probabilistic_profile': _tree_builder,
    '_ext_by_art': _tree_builder,
    '_ext_by_temporal_era': _tree_builder,
    '_ext_by_specificity_tier': _tree_builder,
    '_ext_by_epistemic_origin': _tree_builder,
    '_sort_leaves': _tree_builder,
    '_format_leaf': _tree_builder,
    '_walk_tree_leaves': _tree_builder,
    '_make_node': _tree_builder,
    '_recompute_node_metrics': _tree_builder,
    '_node_sort_key': _tree_builder,
    'partition_recursive': _tree_builder,
    'compress_single_child_chains': _tree_builder,
    '_build_generic_axis_roots': _tree_builder,
    'build_recursive_tree': _tree_builder,
    'render_tree_markdown': _tree_builder,
    'FACET_EXTRACTORS': _tree_builder,
}
for _n, _m in _MOVED.items():
    if hasattr(_m, _n):
        globals()[_n] = getattr(_m, _n)


def __getattr__(name):
    for _m in _MOVED.values():
        if name in vars(_m):
            return vars(_m)[name]
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
