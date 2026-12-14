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
import warning_matcher
import webcheck
import vault as A

def store_findings(inv_id, target, items):
    """Insère, enrichit (taxonomie multi-axes + anchor_score), indexe FTS5 et extrait les triplets relationnels."""
    A.init_db()
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    target_spec = taxonomy.parse_target_spec(target) if target else None
    inserted = 0
    _learn_blobs = []
    with A._DB_LOCK:
        conn = A._connect()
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
                # Spec V2 §1.1 : vérification warning_lists AVANT insertion dans le coffre
                item = warning_matcher.enrich_item(item)
                custom_tags = item.get("tags")
                # Fix fiabilité : un item correspondant à un refus persisté (terme ou domaine
                # racine refusé) est inséré DIRECTEMENT en 'rejected' — une relance de
                # recherche ne le re-propose jamais comme « validé ».
                if inv_id:
                    try:
                        if (is_rejected_value(inv_id, url) or is_rejected_value(inv_id, value)
                                or is_rejected_value(inv_id, title)):
                            item["triage_status"] = "rejected"
                    except Exception:
                        pass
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
                    custom_category=custom_cat if custom_cat in A.CATEGORIES else "",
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
                    (id, inv_id, target, source, category, tags, title, value, url, snippet, engine, created_at, archive_id, dedup_key, confidence, observed_at, family, cluster_id, data_type, data_domain, anchor_score, avatar_dhash, created_at_ext, updated_at_ext, closed_at_ext, external_uid, specificity_tier, specificity_score, art_domain, temporal_era, vitality_state, characteristics, primary_profile_path, profile_hypotheses, shared_infrastructure, warning_reason, triage_status)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        fid, inv_id, target, source, cat, tags_serialized, title, value, url, snippet,
                        engine, now, arch_id, dedup_key, confidence, observed_at,
                        family, "", data_type, data_domain, anchor_score, avatar_dhash,
                        created_at_ext, updated_at_ext, closed_at_ext, external_uid,
                        specificity_tier, specificity_score, art_domain, temporal_era,
                        vitality_state, chars_json, "", "[]",
                        1 if item.get("shared_infrastructure") else 0,
                        str(item.get("warning_reason", "") or ""),
                        str(item.get("triage_status", "pending") or "pending"),
                    ),
                )
                if cur.rowcount > 0:
                    inserted += 1
                    actual_fid = fid
                    if str(item.get("triage_status") or "") == "rejected":
                        conn.execute(
                            "UPDATE findings SET triage_state = 'rejected', family = 'family:noise', confidence = 0.0 WHERE id = ?",
                            (fid,),
                        )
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


def _ensure_root_finding(conn, inv_id, target, now):
    """Crée ou récupère le nœud racine représentant la cible de l'investigation."""
    if not target:
        return None
    dedup_src = f"{inv_id}|target_root|{target}".lower()
    dedup_key = hashlib.sha256(dedup_src.encode("utf-8")).hexdigest()[:32]
    existing = conn.execute("SELECT id FROM findings WHERE dedup_key = ?", (dedup_key,)).fetchone()
    if existing:
        return existing["id"]

    kind = A._detect_value_kind(target)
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


def link_avatar_dhash(finding_id, dhash_hex):
    """Associe un dHash 64-bit à un finding existant et corrèle automatiquement par distance de Hamming."""
    A.init_db()
    dh = str(dhash_hex or "").strip().lower()
    if not finding_id or len(dh) != 16:
        return {"ok": False, "linked": 0}
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    with A._DB_LOCK:
        conn = A._connect()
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


def _correlate_avatar_dhash_in_conn(conn, inv_id, fid, dhash_hex, now):
    return vault_correlator.correlate_avatar_dhash_in_conn(conn, inv_id, fid, dhash_hex, now)


def _correlate_crypto_and_uid_in_conn(conn, inv_id, fid, data_type, value, external_uid, now):
    return vault_correlator.correlate_crypto_and_uid_in_conn(conn, inv_id, fid, data_type, value, external_uid, now)


def save_extracted_entities(inv_id, finding_id, entities, promote_to_queue=True):
    """Persiste les entités extraites (Niveau 1), alimente term_index et promeut en pivot_queue (Niveau 2)."""
    A.init_db()
    if not inv_id or not finding_id or not entities:
        return {"saved": 0, "promoted": 0}
    now = A._utc_now_iso()
    saved = 0
    promoted = 0
    with A._DB_LOCK:
        conn = A._connect()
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
    A.init_db()
    with A._DB_LOCK:
        conn = A._connect()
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


def store_identity_contact_facts(inv_id, facts):
    """Persiste les contacts extraits en les rattachant à leur finding source.

    La table `extracted_entities` conserve déjà valeur brute, valeur normalisée,
    type et `finding_id`. Le finding lié porte l'URL, le moteur, le titre et
    l'extrait source; aucune nouvelle table ni migration n'est nécessaire.
    Les faits non attribuables à un finding de cette enquête sont ignorés.
    Cette écriture n'alimente ni la file de pivots ni l'index global des termes.
    """
    inv = str(inv_id or "").strip()
    if not inv:
        return {"ok": False, "stored": 0, "skipped": len(facts or []), "items": [], "errors": ["missing_inv_id"]}

    items = []
    errors = []
    now = A._utc_now_iso()
    with A._DB_LOCK:
        conn = A._connect()
        try:
            for index, fact in enumerate(facts or []):
                if not isinstance(fact, dict):
                    errors.append({"index": index, "reason": "invalid_fact"})
                    continue

                entity_type = str(fact.get("entity_type") or "").strip().lower()
                if entity_type not in ("type:email", "type:phone"):
                    errors.append({"index": index, "reason": "unsupported_entity_type"})
                    continue
                raw = str(fact.get("value_raw") or "").strip()[:500]
                norm = str(fact.get("value_norm") or "").strip()[:500]
                source_url = str(fact.get("source_url") or fact.get("url") or "").strip()[:800]
                if not raw or not norm or not source_url:
                    errors.append({"index": index, "reason": "missing_value_or_source"})
                    continue
                try:
                    parsed_url = urllib.parse.urlsplit(source_url)
                except ValueError:
                    errors.append({"index": index, "reason": "invalid_source_url"})
                    continue
                if parsed_url.scheme.lower() not in ("http", "https") or not parsed_url.hostname:
                    errors.append({"index": index, "reason": "invalid_source_url"})
                    continue

                engine = str(fact.get("engine") or "").strip()[:120]
                finding_id = str(fact.get("finding_id") or "").strip()[:80]
                if finding_id:
                    source_row = conn.execute(
                        "SELECT id FROM findings WHERE id = ? AND inv_id = ? AND url = ? AND source != 'target_root'",
                        (finding_id, inv, source_url),
                    ).fetchone()
                elif engine:
                    source_row = conn.execute(
                        "SELECT id FROM findings WHERE inv_id = ? AND url = ? AND engine = ? AND source != 'target_root' ORDER BY created_at DESC LIMIT 1",
                        (inv, source_url, engine),
                    ).fetchone()
                else:
                    source_row = conn.execute(
                        "SELECT id FROM findings WHERE inv_id = ? AND url = ? AND source != 'target_root' ORDER BY created_at DESC LIMIT 1",
                        (inv, source_url),
                    ).fetchone()
                if not source_row:
                    errors.append({"index": index, "reason": "source_finding_missing"})
                    continue

                finding_id = source_row["id"]
                try:
                    confidence = max(0.0, min(1.0, float(fact.get("confidence", 0.5))))
                except (TypeError, ValueError):
                    confidence = 0.5
                context = str(fact.get("snippet_ctx") or fact.get("snippet") or "").strip()[:240]
                if not context:
                    row = conn.execute("SELECT snippet FROM findings WHERE id = ?", (finding_id,)).fetchone()
                    context = str(row["snippet"] or "")[:240] if row else ""
                conn.execute(
                    """
                    INSERT INTO extracted_entities
                    (inv_id, finding_id, entity_type, value_raw, value_norm, tier,
                     context_score, snippet_ctx, promoted_to_pivot, created_at)
                    VALUES (?, ?, ?, ?, ?, 'tier:unique', ?, ?, 0, ?)
                    ON CONFLICT(inv_id, finding_id, entity_type, value_norm) DO UPDATE SET
                        value_raw = excluded.value_raw,
                        context_score = MAX(extracted_entities.context_score, excluded.context_score),
                        snippet_ctx = CASE WHEN length(excluded.snippet_ctx) > length(extracted_entities.snippet_ctx)
                                           THEN excluded.snippet_ctx ELSE extracted_entities.snippet_ctx END
                    """,
                    (inv, finding_id, entity_type, raw, norm, confidence, context, now),
                )
                items.append({
                    "finding_id": finding_id,
                    "entity_type": entity_type,
                    "value_norm": norm,
                    "source_url": source_url,
                })
            conn.commit()
        finally:
            conn.close()

    return {"ok": True, "stored": len(items), "skipped": len(errors), "items": items, "errors": errors}


def get_identity_contact_facts(inv_id, limit=100):
    """Retourne les contacts d'une enquête avec les métadonnées de leur finding source."""
    inv = str(inv_id or "").strip()
    if not inv:
        return []
    try:
        cap = max(1, min(1000, int(limit)))
    except (TypeError, ValueError):
        cap = 100
    A.init_db()
    with A._DB_LOCK:
        conn = A._connect()
        try:
            rows = conn.execute(
                """
                SELECT e.inv_id, e.finding_id, e.entity_type, e.value_raw, e.value_norm,
                       e.context_score AS confidence, e.snippet_ctx, e.created_at AS extracted_at,
                       f.source, f.engine, f.title AS source_title, f.url AS source_url,
                       f.snippet AS source_snippet, f.observed_at
                FROM extracted_entities AS e
                JOIN findings AS f ON f.id = e.finding_id AND f.inv_id = e.inv_id
                WHERE e.inv_id = ? AND e.entity_type IN ('type:email', 'type:phone')
                ORDER BY e.context_score DESC, e.created_at DESC
                LIMIT ?
                """,
                (inv, cap),
            ).fetchall()
            return [dict(row) for row in rows]
        finally:
            conn.close()


def store_identity_contact_candidates(inv_id, candidates):
    """Store source-linked contact candidates for independent human review.

    A candidate is stored only when its HTTP(S) source URL and engine match a
    non-root finding in this investigation. This table is deliberately separate
    from ``extracted_entities``: reviewing a contact never validates its source
    finding, promotes a pivot, or teaches the global term index.
    """
    inv = str(inv_id or "").strip()
    if not inv:
        return []

    now = A._utc_now_iso()
    stored = []
    with A._DB_LOCK:
        conn = A._connect()
        try:
            for candidate in list(candidates or [])[:200]:
                if not isinstance(candidate, dict):
                    continue
                entity_type = str(candidate.get("entity_type") or "").strip().lower()
                if entity_type not in ("type:email", "type:phone"):
                    continue
                value_raw = str(candidate.get("value_raw") or "").strip()[:500]
                value_norm = str(candidate.get("value_norm") or "").strip()[:500]
                source_url = str(candidate.get("source_url") or candidate.get("url") or "").strip()[:800]
                engine = str(candidate.get("engine") or "").strip()[:120]
                if not value_raw or not value_norm or not source_url or not engine:
                    continue
                try:
                    parsed_url = urllib.parse.urlsplit(source_url)
                except ValueError:
                    continue
                if parsed_url.scheme.lower() not in ("http", "https") or not parsed_url.hostname:
                    continue

                source_row = conn.execute(
                    """
                    SELECT id FROM findings
                    WHERE inv_id = ? AND url = ? AND engine = ? AND LOWER(source) != 'target_root'
                    ORDER BY created_at DESC LIMIT 1
                    """,
                    (inv, source_url, engine),
                ).fetchone()
                if not source_row:
                    continue
                finding_id = str(source_row["id"])
                requested_finding_id = str(candidate.get("finding_id") or "").strip()
                if requested_finding_id and requested_finding_id != finding_id:
                    continue

                identity_match = str(candidate.get("identity_match") or "unclassified").strip().lower()[:40]
                if identity_match not in ("name_match", "ambiguous", "unanchored", "unclassified", "candidate_match"):
                    identity_match = "unclassified"
                source = str(candidate.get("source") or "").strip()[:120]
                title = str(candidate.get("title") or "").strip()[:300]
                snippet_ctx = str(candidate.get("snippet_ctx") or candidate.get("snippet") or "").strip()[:240]
                conn.execute(
                    """
                    INSERT INTO identity_contact_reviews
                    (inv_id, finding_id, entity_type, value_raw, value_norm, identity_match,
                     source_url, engine, source, title, snippet_ctx, review_status, created_at, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?)
                    ON CONFLICT(inv_id, finding_id, entity_type, value_norm) DO UPDATE SET
                        value_raw = excluded.value_raw,
                        identity_match = excluded.identity_match,
                        source_url = excluded.source_url,
                        engine = excluded.engine,
                        source = excluded.source,
                        title = excluded.title,
                        snippet_ctx = CASE WHEN length(excluded.snippet_ctx) > length(identity_contact_reviews.snippet_ctx)
                                           THEN excluded.snippet_ctx ELSE identity_contact_reviews.snippet_ctx END,
                        updated_at = excluded.updated_at
                    """,
                    (inv, finding_id, entity_type, value_raw, value_norm, identity_match,
                     source_url, engine, source, title, snippet_ctx, now, now),
                )
                row = conn.execute(
                    """
                    SELECT id AS candidate_id, inv_id, finding_id, entity_type, value_raw,
                           value_norm, identity_match, source_url, engine, source, title,
                           snippet_ctx, review_status, created_at, updated_at
                    FROM identity_contact_reviews
                    WHERE inv_id = ? AND finding_id = ? AND entity_type = ? AND value_norm = ?
                    """,
                    (inv, finding_id, entity_type, value_norm),
                ).fetchone()
                if row:
                    stored.append(dict(row))
            conn.commit()
        finally:
            conn.close()
    return stored


def get_identity_contact_candidates(inv_id):
    """Return reviewed and pending contacts with provenance for one investigation."""
    inv = str(inv_id or "").strip()
    if not inv:
        return []
    A.init_db()
    with A._DB_LOCK:
        conn = A._connect()
        try:
            rows = conn.execute(
                """
                SELECT review.id AS candidate_id, review.inv_id, review.finding_id,
                       review.entity_type, review.value_raw, review.value_norm,
                       review.identity_match, review.source_url, review.engine, review.source,
                       review.title, review.snippet_ctx, review.review_status,
                       review.created_at, review.updated_at
                FROM identity_contact_reviews AS review
                JOIN findings AS finding
                  ON finding.id = review.finding_id
                 AND finding.inv_id = review.inv_id
                 AND finding.url = review.source_url
                 AND finding.engine = review.engine
                 AND LOWER(finding.source) != 'target_root'
                WHERE review.inv_id = ?
                ORDER BY review.updated_at DESC, review.id DESC
                """,
                (inv,),
            ).fetchall()
            return [dict(row) for row in rows]
        finally:
            conn.close()


def set_identity_contact_review(inv_id, candidate_id, decision):
    """Update one contact decision without changing its finding or extracted facts."""
    inv = str(inv_id or "").strip()
    state = str(decision or "").strip().lower()
    if not inv:
        return {"ok": False, "error": "missing_inv_id"}
    if state not in ("validated", "rejected"):
        return {"ok": False, "error": "invalid_decision"}
    try:
        candidate = int(candidate_id)
    except (TypeError, ValueError):
        return {"ok": False, "error": "invalid_candidate_id"}
    if candidate <= 0:
        return {"ok": False, "error": "invalid_candidate_id"}

    A.init_db()
    now = A._utc_now_iso()
    with A._DB_LOCK:
        conn = A._connect()
        try:
            cur = conn.execute(
                """
                UPDATE identity_contact_reviews SET review_status = ?, updated_at = ?
                WHERE id = ? AND inv_id = ?
                  AND EXISTS (
                    SELECT 1 FROM findings AS finding
                    WHERE finding.id = identity_contact_reviews.finding_id
                      AND finding.inv_id = identity_contact_reviews.inv_id
                      AND finding.url = identity_contact_reviews.source_url
                      AND finding.engine = identity_contact_reviews.engine
                      AND LOWER(finding.source) != 'target_root'
                  )
                """,
                (state, now, candidate, inv),
            )
            if cur.rowcount != 1:
                conn.rollback()
                return {"ok": False, "error": "contact_candidate_not_found"}
            row = conn.execute(
                """
                SELECT id AS candidate_id, inv_id, finding_id, entity_type, value_raw,
                       value_norm, identity_match, source_url, engine, source, title,
                       snippet_ctx, review_status, created_at, updated_at
                FROM identity_contact_reviews WHERE id = ? AND inv_id = ?
                """,
                (candidate, inv),
            ).fetchone()
            conn.commit()
            return {"ok": True, **dict(row)} if row else {"ok": False, "error": "contact_candidate_not_found"}
        finally:
            conn.close()


def enqueue_pivot(inv_id, entity_type, entity_raw, entity_norm="", source_finding_id="", priority_score=0.50, depth=1):
    # Ne jamais remettre en file un terme ou domaine déjà refusé par l'utilisateur (logique métier)
    if inv_id and is_rejected_value(inv_id, entity_raw):
        return {"ok": True, "enqueued": False, "rejected": True}
    # LOT 5 : stockage délégué à vault_storage
    return vault_storage.enqueue_pivot(
        A.DB_PATH, inv_id, entity_type, entity_raw, entity_norm=entity_norm,
        source_finding_id=source_finding_id, priority_score=priority_score, depth=depth, lock=A._DB_LOCK,
    )


def list_pivot_queue(inv_id, status=None, limit=100):
    A.init_db()
    return vault_storage.list_pivot_queue(A.DB_PATH, inv_id, status=status, limit=limit, lock=A._DB_LOCK)


def update_pivot_status(pivot_id, status, connectors_run=None, findings_produced=0, error_msg=""):
    A.init_db()
    return vault_storage.update_pivot_status(
        A.DB_PATH, pivot_id, status, connectors_run=connectors_run,
        findings_produced=findings_produced, error_msg=error_msg, lock=A._DB_LOCK,
    )


def skip_pivots_for_finding(inv_id, finding_id):
    """Passe en status='skipped' les entrées pending de pivot_queue issues exclusivement de finding_id."""
    A.init_db()
    return vault_storage.skip_pivots_for_finding(A.DB_PATH, inv_id, finding_id, lock=A._DB_LOCK)


def add_extracted_from_relation(inv_id, src_finding_id, dst_finding_id, evidence="", confidence=0.85):
    """Crée une relation EXTRACTED_FROM lorsqu'une entité extraite génère un nouveau finding via pivot."""
    A.init_db()
    if not inv_id or not src_finding_id or not dst_finding_id or src_finding_id == dst_finding_id:
        return False
    now = A._utc_now_iso()
    with A._DB_LOCK:
        conn = A._connect()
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


def set_finding_triage(inv_id, finding_id, triage_state, promote_pivots=True):
    """
    Lot 4 §4.4 : Synchronisation serveur du Triage Bloc 2 (validated / rejected / untriaged).
    """
    A.init_db()
    state = str(triage_state or "untriaged").strip().lower()
    if state not in ("validated", "rejected", "untriaged"):
        return {"ok": False, "error": f"triage_state invalide: {state}"}

    promoted_pivots = 0
    skipped_pivots = 0
    now = A._utc_now_iso()
    with A._DB_LOCK:
        conn = A._connect()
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
                    "UPDATE findings SET triage_state = ?, triage_status = 'validated', confidence = ?, tags = ?, family = ?, validated_count = ? WHERE id = ?",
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
                    "UPDATE findings SET triage_state = ?, triage_status = 'rejected', confidence = ?, tags = ?, family = ? WHERE id = ?",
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
                    "UPDATE findings SET triage_state = 'untriaged', triage_status = 'pending', tags = ? WHERE id = ?",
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


def _merge_tag(tags_str, add_tag="", remove_tag=""):
    parts = [t for t in str(tags_str or "").split() if t]
    if remove_tag:
        parts = [t for t in parts if t != remove_tag]
    if add_tag and add_tag not in parts:
        parts.append(add_tag)
    return " ".join(parts)


def reject_findings_by_source_domain(inv_id, domain):
    """Marque triage_state='rejected' en lot tous les findings untriaged partageant le même domaine racine (eTLD+1)."""
    A.init_db()
    dom = A.extract_root_domain(domain)
    if not inv_id or not dom:
        return {"ok": False, "error": "inv_id et domain requis", "cascade_ids": []}

    cascade_ids = []
    skipped_pivots = 0
    now = A._utc_now_iso()
    with A._DB_LOCK:
        conn = A._connect()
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
                host = A.extract_root_domain(r["url"] or "")
                if host and host == dom:
                    fid = r["id"]
                    new_tags = _merge_tag(r["tags"] or "", add_tag="qual:human_rejected", remove_tag="qual:human_validated")
                    conn.execute(
                        "UPDATE findings SET triage_state = 'rejected', triage_status = 'rejected', family = 'family:noise', confidence = 0.0, tags = ? WHERE id = ?",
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


def add_rejected_item(inv_id, item_type, value_raw):
    A.init_db()
    itype = str(item_type or "term").strip().lower()
    raw_clean = str(value_raw or "").strip().lstrip("-+~")
    if len(raw_clean) > 180 and len(raw_clean.split()) > 12:
        return {"ok": False, "error": "terme trop long (cible complète ignorée)"}
    if itype == "domain":
        norm = A.extract_root_domain(raw_clean)
        raw_clean = norm or raw_clean
    else:
        norm = A.normalize_rejection_key(raw_clean)
    if not inv_id or not norm:
        return {"ok": False, "error": "inv_id et valeur requis"}
    now = A._utc_now_iso()
    with A._DB_LOCK:
        conn = A._connect()
        try:
            conn.execute(
                """
                INSERT OR IGNORE INTO rejected_items (inv_id, item_type, value_norm, value_raw, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (str(inv_id), itype, norm, raw_clean[:180], now),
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
    return {"ok": True, "inv_id": inv_id, "item_type": itype, "value_norm": norm, "value_raw": raw_clean}


def remove_rejected_item(inv_id, item_type, value_raw):
    A.init_db()
    itype = str(item_type or "term").strip().lower()
    norm = A.extract_root_domain(value_raw) if itype == "domain" else A.normalize_rejection_key(value_raw)
    if not inv_id or not norm:
        return {"ok": False}
    with A._DB_LOCK:
        conn = A._connect()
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
    A.init_db()
    if not inv_id:
        return {"terms": [], "domains": [], "findings": []}
    with A._DB_LOCK:
        conn = A._connect()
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
    A.init_db()
    if not inv_id or not value_raw:
        return False
    norm = A.normalize_rejection_key(value_raw)
    dom = A.extract_root_domain(value_raw) if "." in str(value_raw) else ""
    with A._DB_LOCK:
        conn = A._connect()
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


def has_executed_query(inv_id, engine, query):
    A.init_db()
    secret_key = A.get_or_create_secret_key()
    inv_key = str(inv_id or "")
    engine_key = str(engine or "searxng")
    query_key = A._executed_query_digest(inv_key, engine_key, query, secret_key)
    if not inv_key or not query_key:
        return False
    with A._DB_LOCK:
        conn = A._connect()
        try:
            row = conn.execute(
                "SELECT 1 FROM executed_queries WHERE inv_id = ? AND engine = ? AND query_norm = ?",
                (inv_key, engine_key, query_key),
            ).fetchone()
            return row is not None
        finally:
            conn.close()


def record_executed_query(inv_id, engine, query, result_count=0):
    A.init_db()
    secret_key = A.get_or_create_secret_key()
    inv_key = str(inv_id or "")
    engine_key = str(engine or "searxng")
    query_key = A._executed_query_digest(inv_key, engine_key, query, secret_key)
    if not inv_key or not query_key:
        return False
    now = A._utc_now_iso()
    with A._DB_LOCK:
        conn = A._connect()
        try:
            cur = conn.execute(
                """
                INSERT INTO executed_queries (inv_id, engine, query_norm, query_raw, result_count, executed_at)
                VALUES (?, ?, ?, '', ?, ?)
                ON CONFLICT(inv_id, engine, query_norm) DO UPDATE SET
                    result_count = MAX(executed_queries.result_count, excluded.result_count),
                    executed_at = excluded.executed_at,
                    query_raw = ''
                """,
                (inv_key, engine_key, query_key, int(result_count or 0), now),
            )
            conn.commit()
            return cur.rowcount > 0
        finally:
            conn.close()


def filter_unexecuted_queries(inv_id, engine, queries):
    """Filtre une liste de requêtes pour ne conserver que celles jamais émises pour (inv_id, engine)."""
    A.init_db()
    secret_key = A.get_or_create_secret_key()
    inv_key = str(inv_id or "")
    engine_key = str(engine or "searxng")
    fresh = []
    skipped = []
    seen_batch = set()
    with A._DB_LOCK:
        conn = A._connect() if inv_key else None
        try:
            for q in queries or []:
                query_key = A._executed_query_digest(inv_key, engine_key, q, secret_key)
                if not query_key:
                    continue
                already_executed = False
                if conn is not None:
                    already_executed = conn.execute(
                        "SELECT 1 FROM executed_queries WHERE inv_id = ? AND engine = ? AND query_norm = ?",
                        (inv_key, engine_key, query_key),
                    ).fetchone() is not None
                if query_key in seen_batch or already_executed:
                    skipped.append(q)
                    continue
                seen_batch.add(query_key)
                fresh.append(q)
        finally:
            if conn is not None:
                conn.close()
    return fresh, skipped


def list_executed_queries(inv_id, engine="", limit=200):
    A.init_db()
    with A._DB_LOCK:
        conn = A._connect()
        try:
            if engine:
                rows = conn.execute(
                    "SELECT id, inv_id, engine, query_norm, result_count, executed_at FROM executed_queries WHERE inv_id = ? AND engine = ? ORDER BY executed_at DESC LIMIT ?",
                    (str(inv_id), str(engine), int(limit)),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT id, inv_id, engine, query_norm, result_count, executed_at FROM executed_queries WHERE inv_id = ? ORDER BY executed_at DESC LIMIT ?",
                    (str(inv_id), int(limit)),
                ).fetchall()
            return [dict(r) for r in rows]
        finally:
            conn.close()


def _make_call_cache_key(engine, *parts):
    # LOT 5 : délégué à la couche de stockage pure (vault_storage.py)
    return vault_storage.make_call_cache_key(engine, *parts, key=A.get_or_create_secret_key())


def get_cached_call(engine, *parts, inv_id=None):
    """Retourne le résultat JSON mis en cache d'un appel externe déjà effectué (ou None)."""
    A.init_db()
    return vault_storage.get_cached_call(
        A.DB_PATH, engine, *parts, lock=A._DB_LOCK, inv_id=inv_id,
        hmac_key=A.get_or_create_secret_key() if inv_id is not None else None,
    )


def put_cached_call(engine, response_dict, result_count, *parts, inv_id=None):
    """Persiste la réponse réussie d'un appel externe pour ne jamais le refaire inutilement."""
    A.init_db()
    vault_storage.put_cached_call(
        A.DB_PATH, engine, response_dict, result_count, *parts, lock=A._DB_LOCK,
        inv_id=inv_id, hmac_key=A.get_or_create_secret_key() if inv_id is not None else None,
    )


def get_call_cache_stats():
    """Retourne les statistiques détaillées du cache d'appels externes par moteur."""
    A.init_db()
    return vault_storage.get_call_cache_stats(A.DB_PATH, lock=A._DB_LOCK)


def purge_investigation_data(inv_id):
    """Purge scoped vault and derived provider-cache rows before removing dossier files."""
    scope = str(inv_id or "").strip()
    if not scope:
        return vault_storage.purge_investigation_data(
            A.DB_PATH, inv_id, A.ARCHIVES_DIR,
            dossiers_root=A.DATA_DIR / "dossiers", lock=A._DB_LOCK,
        )
    cache_db = A.DATA_DIR / "keyless_cache.db"
    cache_paths = [cache_db, *(Path(str(cache_db) + suffix) for suffix in ("-wal", "-shm", "-journal"))]
    deleted_cache_rows = 0
    if any(path.exists() or path.is_symlink() for path in cache_paths):
        try:
            import keyless_cache

            deleted_cache_rows = keyless_cache.KeylessCache(db_path=cache_db).purge_investigation(scope)
        except Exception:
            return {
                "ok": False,
                "complete": False,
                "retryable": True,
                "inv_id": scope,
                "deleted_rows": {},
                "deleted_files": 0,
                "retained_external_archives": 0,
                "retained_shared_snapshots": 0,
                "partial_reasons": ["keyless_cache_purge_failed"],
                "errors": ["keyless_cache_purge_failed"],
            }
    result = vault_storage.purge_investigation_data(
        A.DB_PATH,
        scope,
        A.ARCHIVES_DIR,
        dossiers_root=A.DATA_DIR / "dossiers",
        lock=A._DB_LOCK,
    )
    result.setdefault("deleted_rows", {})
    result["deleted_rows"]["keyless_cache"] = deleted_cache_rows
    if result.get("ok") or result.get("deleted_rows"):
        tree_engine.invalidate_tree_cache()
    return result


def clear_call_cache(engine="", inv_id=None):
    """Vide le cache d'appels externes (globalement ou pour un moteur spécifique)."""
    A.init_db()
    return vault_storage.clear_call_cache(A.DB_PATH, engine=engine, lock=A._DB_LOCK, inv_id=inv_id)


def learn_term(term, kind="", label="", expansions=None, source="", inv_id=""):
    """Upsert d'un terme appris : chaque co-occurrence détectée ou confirmation utilisateur ajoute +1 preuve."""
    A.init_db()
    t = taxonomy.normalize_text(term)
    if not t or len(t) > 80:
        return False
    scope = str(inv_id or "").strip()
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    exps = sorted({taxonomy.normalize_text(e) for e in (expansions or []) if e and taxonomy.normalize_text(e) != t})
    with A._DB_LOCK:
        conn = A._connect()
        try:
            row = conn.execute(
                "SELECT label, expansions, evidence, sources FROM term_index WHERE term_norm = ? AND inv_id = ?",
                (t, scope),
            ).fetchone()
            if row:
                old_exps = set(json.loads(row["expansions"] or "[]"))
                merged = sorted(old_exps | set(exps))
                srcs = sorted({s for s in (row["sources"] or "").split(",") if s} | ({source} if source else set()))
                conn.execute(
                    "UPDATE term_index SET label = ?, expansions = ?, evidence = ?, sources = ?, last_seen = ? WHERE term_norm = ? AND inv_id = ?",
                    (label or row["label"], json.dumps(merged, ensure_ascii=False), int(row["evidence"]) + 1, ",".join(srcs[:12]), now, t, scope),
                )
            else:
                conn.execute(
                    "INSERT INTO term_index (term_norm, kind, label, expansions, evidence, sources, inv_id, first_seen, last_seen) VALUES (?,?,?,?,?,?,?,?,?)",
                    (t, kind, label, json.dumps(exps, ensure_ascii=False), 1, (source or "")[:60], scope, now, now),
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


def get_term(term_norm, inv_id=""):
    """Retourne un terme dans une seule portée: enquête nommée ou portée globale vide."""
    A.init_db()
    t = taxonomy.normalize_text(term_norm)
    if not t:
        return None
    scope = str(inv_id or "").strip()
    with A._DB_LOCK:
        conn = A._connect()
        try:
            row = conn.execute("SELECT * FROM term_index WHERE term_norm = ? AND inv_id = ?", (t, scope)).fetchone()
            if not row:
                return None
            d = dict(row)
            d["expansions"] = json.loads(d.get("expansions") or "[]")
            return d
        finally:
            conn.close()


def term_lookup(term_norm, inv_id=""):
    """Expansions apprises dans une portée explicite, sans fallback vers une autre enquête."""
    row = get_term(term_norm, inv_id=inv_id)
    return list(row["expansions"]) if row else []


def search_terms(q="", limit=12, inv_id=""):
    """Autocomplétion limitée à une enquête; inv_id vide désigne le catalogue global."""
    A.init_db()
    qn = taxonomy.normalize_text(taxonomy.collapse_spaced_numbers(q or ""))
    scope = str(inv_id or "").strip()
    out = []
    if qn:
        with A._DB_LOCK:
            conn = A._connect()
            try:
                rows = conn.execute(
                    "SELECT term_norm, kind, label, expansions, evidence FROM term_index WHERE inv_id = ? AND term_norm LIKE ? ORDER BY evidence DESC, last_seen DESC LIMIT ?",
                    (scope, qn + "%", limit),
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
                out.append({"term": loc, "kind": "location", "label": loc.capitalize(), "expansions": term_lookup(loc, inv_id=scope), "evidence": 0})
                seen.add(loc)
    return out


def get_terms_for_inv(inv_id="", max_findings=300):
    """
    Termes du dossier regroupés par catégorie (location, postal_code, role, year…), enrichis par
    l'index appris : chaque entrée {term, kind, label, count, evidence, expansions}, triée par
    fréquence dans le dossier puis preuve (ex. Colmar, puis Mulhouse, puis les zones/départements).
    """
    A.init_db()
    groups = {}
    if inv_id:
        with A._DB_LOCK:
            conn = A._connect()
            try:
                rows = conn.execute(
                    "SELECT title, value, url, snippet FROM findings WHERE inv_id = ? AND source != 'target_root' LIMIT ?",
                    (inv_id, max_findings),
                ).fetchall()
            finally:
                conn.close()
        dept_norms = {A.normalize_text_safe(d) for d in taxonomy.DEPARTMENTS.values()}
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
                row = get_term(term, inv_id=inv_id)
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
        with A._DB_LOCK:
            conn = A._connect()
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


def extend_investigation_root_target(inv_id, new_target):
    """
    Spec 06 (cahier UX §6.1, mode incrémental) — Fait évoluer la cible racine d'un dossier
    existant (`target` + `dedup_key`) pour que la reclassification intègre les nouveaux
    tags ajoutés comme qualificateurs (corroboration C(v)). Idempotent.
    """
    A.init_db()
    new_target = str(new_target or "").strip()
    if not inv_id or not new_target:
        return False
    with A._DB_LOCK:
        conn = A._connect()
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


def get_pivoted_entities(inv_id):
    """Retourne l'ensemble des entités (normalisées) déjà pivotées pour ce dossier (anti-redondance)."""
    A.init_db()
    if not inv_id:
        return set()
    with A._DB_LOCK:
        conn = A._connect()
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
    A.init_db()
    if not inv_id or not entity_raw:
        return
    entity_norm = taxonomy.normalize_text(entity_raw)
    now = A._utc_now_iso()
    with A._DB_LOCK:
        conn = A._connect()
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




# --- Spec V2 §2.1 : statut de triage binaire (pending/validated/rejected) ---
def set_triage_status(inv_id, finding_id, status):
    """Pose le champ `triage_status` (pending|validated|rejected) sur un finding et synchronise `triage_state`."""
    status = str(status or "pending").strip().lower()
    if status not in ("pending", "validated", "rejected"):
        return {"ok": False, "error": f"triage_status invalide: {status}"}
    mapped_state = "untriaged" if status == "pending" else status
    A.init_db()
    with A._DB_LOCK:
        conn = A._connect()
        try:
            if status == "rejected":
                cur = conn.execute(
                    "UPDATE findings SET triage_status = ?, triage_state = ?, family = 'family:noise', confidence = 0.0 WHERE id = ? AND (inv_id = ? OR ? = '')",
                    (status, mapped_state, str(finding_id), str(inv_id or ""), str(inv_id or "")),
                )
            else:
                cur = conn.execute(
                    "UPDATE findings SET triage_status = ?, triage_state = ? WHERE id = ? AND (inv_id = ? OR ? = '')",
                    (status, mapped_state, str(finding_id), str(inv_id or ""), str(inv_id or "")),
                )
            conn.commit()
            return {"ok": cur.rowcount > 0, "finding_id": finding_id, "triage_status": status, "updated": cur.rowcount}
        finally:
            conn.close()


def set_relation_triage_status(inv_id, relation_id, status):
    """Pose le champ `triage_status` sur une relation du graphe."""
    status = str(status or "pending").strip().lower()
    if status not in ("pending", "validated", "rejected"):
        return {"ok": False, "error": f"triage_status invalide: {status}"}
    A.init_db()
    with A._DB_LOCK:
        conn = A._connect()
        try:
            cur = conn.execute(
                "UPDATE relations SET triage_status = ? WHERE id = ? AND (inv_id = ? OR ? = '')",
                (status, int(relation_id), str(inv_id or ""), str(inv_id or "")),
            )
            conn.commit()
            return {"ok": cur.rowcount > 0, "relation_id": int(relation_id), "triage_status": status, "updated": cur.rowcount}
        finally:
            conn.close()
