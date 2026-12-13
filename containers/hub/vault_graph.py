#!/usr/bin/env python3
"""Plan d'amélioration §2.2.2 — sous-module du Coffre (extrait de vault.py, façade de ré-exportation). 100 % stdlib."""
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
import vault_storage
import webcheck
import vault as A

def get_graph_data(inv_id="", limit=220, signal_only=False):
    """Retourne les nœuds, arêtes et la frise chronologique (timeline) pour la vue Graphe & Timeline."""
    A.init_db()
    with A._DB_LOCK:
        conn = A._connect()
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
    A.init_db()
    with A._DB_LOCK:
        conn = A._connect()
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
    A.init_db()
    if not src_id or not dst_id or src_id == dst_id:
        return {"ok": False, "error": "Identifiants de conflit invalides."}

    act = (action or "").strip().lower()
    if act == "force_merge":
        with A._DB_LOCK:
            conn = A._connect()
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
        now = A._utc_now_iso()
        with A._DB_LOCK:
            conn = A._connect()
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
    A.init_db()
    if not keep_id or not merge_id or keep_id == merge_id:
        return {"ok": False, "error": "Sélectionnez deux nœuds distincts à fusionner."}

    with A._DB_LOCK:
        conn = A._connect()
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


def get_critical_correlations(inv_id=""):
    """Détecte les alertes hautes (valeur exposée dans leak + identity/infra) et pivots cross-domaines."""
    A.init_db()
    with A._DB_LOCK:
        conn = A._connect()
        try:
            return vault_correlator.get_critical_correlations_in_conn(conn, inv_id=inv_id)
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


def normalize_text_safe(s):
    return taxonomy.normalize_text(s)


def _attach_display_chips(findings):
    """Spec 06 (cahier UX §6.1) — ajoute `display_chips` à chaque finding retourné (léger, déterministe)."""
    for f in findings or []:
        if isinstance(f, dict) and "display_chips" not in f:
            scope = str(f.get("inv_id") or "")
            f["display_chips"] = taxonomy.build_display_chips(
                f, term_lookup=lambda term, _scope=scope: A.term_lookup(term, inv_id=_scope)
            )
        if isinstance(f, dict):
            f["tags_count"] = len(f.get("display_chips") or [])
    return findings


def search_vault(query="", category="", inv_id="", tags=None, limit=150):
    A.init_db()
    q = (query or "").strip()
    cat = (category or "").strip().lower()
    req_tags = taxonomy.parse_tags_field(tags) if tags else []
    fetch_limit = min(800, limit * 4) if req_tags else limit

    with A._DB_LOCK:
        conn = A._connect()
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


def get_vault_tree(inv_id="", query="", tags=None, family="", min_split=6, max_depth=7, root_axis="identity"):
    """
    Construit (ou renvoie depuis le cache LRU) l'arbre récursif multi-paliers
    selon l'axe racine choisi (`profiles`, `identity`, `art`, `time`, `rarity`, `evidence`).
    """
    A.init_db()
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

    with A._DB_LOCK:
        conn = A._connect()
        try:
            target = A._resolve_investigation_target(conn, inv_id)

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
                    lf["display_chips"] = taxonomy.build_display_chips(
                        lf, term_lookup=lambda term, _scope=inv_id: A.term_lookup(term, inv_id=_scope)
                    )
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
    A.init_db()
    if not finding_id:
        return {"ok": False, "error": "finding_id requis."}
    act = str(action or "confirm").strip().lower()
    if act not in ("confirm", "reject"):
        return {"ok": False, "error": f"Action invalide : {action}"}

    with A._DB_LOCK:
        conn = A._connect()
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
    A.init_db()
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
    A.init_db()
    updated = 0
    with A._DB_LOCK:
        conn = A._connect()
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
                target = A._resolve_investigation_target(conn, iid)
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
                now_ts = A._utc_now_iso()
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
                orig_by_id = {f["id"]: f for f in findings}
                for item in built["enriched"]:
                    orig = orig_by_id.get(item["id"]) or {}
                    orig_state = str(orig.get("triage_state") or "").strip().lower()
                    orig_status = str(orig.get("triage_status") or "").strip().lower()
                    is_rej = (
                        orig_state == "rejected"
                        or orig_status == "rejected"
                        or A.is_rejected_value(iid, item.get("url") or "")
                        or A.is_rejected_value(iid, item.get("value") or "")
                        or A.is_rejected_value(iid, item.get("title") or "")
                    )
                    tags_list = [t for t in (item.get("tags_list") or []) if t != "qual:human_validated"] if is_rej else list(item.get("tags_list") or [])
                    if is_rej:
                        if "qual:human_rejected" not in tags_list:
                            tags_list.append("qual:human_rejected")
                        item["family"] = "family:noise"
                        item["confidence"] = 0.0
                        item["validated_count"] = 0
                    tags_ser = taxonomy.serialize_tags(tags_list)
                    conn.execute(
                        """
                        UPDATE findings
                        SET category = ?, tags = ?, family = ?, cluster_id = ?,
                            data_type = ?, data_domain = ?, anchor_score = ?, confidence = ?,
                            specificity_tier = ?, specificity_score = ?, art_domain = ?,
                            temporal_era = ?, vitality_state = ?, characteristics = ?,
                            primary_profile_path = ?, profile_hypotheses = ?, validated_count = ?,
                            triage_state = CASE WHEN ? THEN 'rejected' ELSE triage_state END,
                            triage_status = CASE WHEN ? THEN 'rejected' ELSE triage_status END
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
                            1 if is_rej else 0,
                            1 if is_rej else 0,
                            item["id"],
                        ),
                    )
                    conn.execute("DELETE FROM vault_fts WHERE ref_type = 'finding' AND ref_id = ?", (item["id"],))
                    fts_tokens = " ".join(tags_list + [item["family"]])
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


