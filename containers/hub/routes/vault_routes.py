#!/usr/bin/env python3
"""Routes Coffre & graphe du Hub (/api/vault/*, /api/archives*) — extraites de app.py §2.2.1. 100 % stdlib."""

import hashlib
import json
import os
import re
import signal
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import apikeys
import connector_result
import darkweb
import deep_sources
from connectors import registry as connectors_registry
import export_service
import error_privacy
import http_router
import investigation_service
import mcp_server
import pivot_playbooks
import raw_extractor
import sse_bus
import taxonomy
import tree_engine
import vault
import webcheck
import app as A


def handle_get(handler, parsed, qs, A=None) -> bool:
    if parsed.path == "/api/contact-reviews":
        inv_id = str((qs.get("inv_id") or [""])[0] or "").strip()
        if not inv_id:
            handler._send_json({"ok": False, "error": "Paramètre 'inv_id' requis."}, status=400)
            return True
        contacts = vault.get_identity_contact_candidates(inv_id)
        handler._send_json({"ok": True, "inv_id": inv_id, "contacts": contacts})
        return True
    if parsed.path == "/api/vault/tree":
        inv_id = qs.get("inv_id", [""])[0]
        q = qs.get("q", [""])[0]
        tags = qs.get("tags", [""])[0]
        family = qs.get("family", [""])[0]
        axis = qs.get("axis", ["profiles"])[0] or "profiles"
        try:
            min_split = int(qs.get("min_split", ["6"])[0] or "6")
        except ValueError:
            min_split = 6
        try:
            max_depth = int(qs.get("max_depth", ["7"])[0] or "7")
        except ValueError:
            max_depth = 7
        res = vault.get_vault_tree(
            inv_id=inv_id,
            query=q,
            tags=tags,
            family=family,
            min_split=min_split,
            max_depth=max_depth,
            root_axis=axis,
        )
        res["correlations"] = vault.get_critical_correlations(inv_id=inv_id)
        handler._send_json(res)
        return True
    if parsed.path == "/api/vault/profiles":
        inv_id = qs.get("inv_id", [""])[0]
        handler._send_json(vault.get_vault_profiles(inv_id=inv_id))
        return True
    if parsed.path == "/api/vault/tags":
        inv_id = qs.get("inv_id", [""])[0]
        family = qs.get("family", [""])[0]
        handler._send_json(vault.get_vault_tags(inv_id=inv_id, family=family))
        return True
    if parsed.path == "/api/vault/search":
        q = qs.get("q", [""])[0]
        cat = qs.get("category", ["all"])[0]
        inv_id = qs.get("inv_id", [""])[0]
        tags = qs.get("tags", [""])[0]
        res = vault.search_vault(query=q, category=cat, inv_id=inv_id, tags=tags)
        handler._send_json({
            "ok": True,
            "stats": vault.get_vault_stats(),
            "categories": vault.CATEGORIES,
            "correlations": vault.get_critical_correlations(inv_id=inv_id),
            **res,
        })
        return True
    if parsed.path == "/api/vault/graph":
        inv_id = qs.get("inv_id", [""])[0]
        signal_only = qs.get("signal_only", ["0"])[0] in ("1", "true", "yes")
        graph = vault.get_graph_data(inv_id=inv_id, signal_only=signal_only)
        corrs = vault.get_critical_correlations(inv_id=inv_id)
        handler._send_json({"ok": True, "correlations": corrs, **graph})
        return True
    if parsed.path == "/api/vault/correlations":
        inv_id = qs.get("inv_id", [""])[0]
        handler._send_json({"ok": True, "correlations": vault.get_critical_correlations(inv_id=inv_id)})
        return True
    if parsed.path == "/api/vault/conflicts":
        inv_id = qs.get("inv_id", [""])[0]
        handler._send_json({"ok": True, "conflicts": vault.get_conflicts(inv_id=inv_id)})
        return True
    if parsed.path == "/api/pivot-queue":
        inv_id = qs.get("inv_id", [""])[0]
        status_f = qs.get("status", [""])[0] or None
        handler._send_json({"ok": True, "items": vault.list_pivot_queue(inv_id, status=status_f)})
        return True
    if parsed.path == "/api/extracted-entities":
        inv_id = qs.get("inv_id", [""])[0]
        finding_id = qs.get("finding_id", [""])[0] or None
        handler._send_json({"ok": True, "items": vault.get_extracted_entities(inv_id, finding_id=finding_id)})
        return True
    if parsed.path == "/api/vault/rejected":
        inv_id = qs.get("inv_id", [""])[0]
        handler._send_json({"ok": True, **vault.get_rejected_items(inv_id)})
        return True
    if parsed.path == "/api/vault/executed-queries":
        inv_id = qs.get("inv_id", [""])[0]
        engine = qs.get("engine", [""])[0]
        handler._send_json({"ok": True, "items": vault.list_executed_queries(inv_id, engine=engine)})
        return True
    if parsed.path == "/api/archives":
        inv_id = qs.get("inv_id", [""])[0]
        res = vault.search_vault(query="", category="all", inv_id=inv_id)
        handler._send_json({"ok": True, "archives": res["archives"]})
        return True
    if parsed.path.startswith("/api/archives/") and parsed.path.endswith("/view"):
        parts = parsed.path.strip("/").split("/")
        arch_id = parts[2] if len(parts) >= 4 else ""
        mode = qs.get("mode", ["text"])[0]
        data = vault.get_archive_content(arch_id, mode=mode)
        if not data:
            handler._send_json({"ok": False, "error": "Archive introuvable"}, status=404)
            return True
        handler._send_bytes(data["content"], data["content_type"])
        return True
    if parsed.path == "/api/vault/triage/queue":
        import urllib.parse as _up
        _qs = _up.parse_qs(parsed.query)
        import triage_service
        inv_id = _qs.get("inv_id", [""])[0]
        status = _qs.get("status", ["pending"])[0]
        handler._send_json(triage_service.queue(inv_id, status=status))
        return True
    if parsed.path == "/api/vault/triage/stats":
        import urllib.parse as _up
        _qs = _up.parse_qs(parsed.query)
        import triage_service
        handler._send_json(triage_service.stats(_qs.get("inv_id", [""])[0]))
        return True
    return False


def handle_post(handler, parsed, body, A=None) -> bool:
    if parsed.path == "/api/contact-reviews":
        payload = body if isinstance(body, dict) else {}
        inv_id = str(payload.get("inv_id") or "").strip()
        raw_candidate_id = payload.get("candidate_id")
        decision = str(payload.get("decision") or "").strip()
        if not inv_id:
            handler._send_json({"ok": False, "error": "Paramètre 'inv_id' requis."}, status=400)
            return True
        if isinstance(raw_candidate_id, bool) or not isinstance(raw_candidate_id, (int, str)):
            handler._send_json({"ok": False, "error": "Paramètre 'candidate_id' entier requis."}, status=400)
            return True
        try:
            candidate_id = int(raw_candidate_id)
        except (TypeError, ValueError):
            handler._send_json({"ok": False, "error": "Paramètre 'candidate_id' entier requis."}, status=400)
            return True
        if candidate_id <= 0:
            handler._send_json({"ok": False, "error": "Paramètre 'candidate_id' invalide."}, status=400)
            return True
        if decision not in ("validated", "rejected"):
            handler._send_json({"ok": False, "error": "decision doit être 'validated' ou 'rejected'."}, status=400)
            return True

        result = vault.set_identity_contact_review(inv_id, candidate_id, decision)
        if result.get("ok"):
            handler._send_json(result)
            return True
        error = str(result.get("error") or "")
        if error == "contact_candidate_not_found":
            status = 404
        elif error in ("missing_inv_id", "invalid_decision", "invalid_candidate_id"):
            status = 400
        else:
            safe_error = error_privacy.report_http_error(
                "vault", "POST", "api.vault.contact_reviews", "ContactReviewFailure",
                error_kind="internal_error",
            )
            handler._send_json(safe_error, status=500)
            return True
        handler._send_json(result, status=status)
        return True
    if parsed.path == "/api/vault/merge":
        keep_id = str(body.get("keep_id", "")).strip()
        merge_id = str(body.get("merge_id", "")).strip()
        handler._send_json(vault.merge_findings(keep_id, merge_id))
        return True
    if parsed.path == "/api/vault/conflict/resolve":
        inv_id = str(body.get("inv_id", "")).strip()
        src_id = str(body.get("src_id", "")).strip()
        dst_id = str(body.get("dst_id", "")).strip()
        action = str(body.get("action", "confirm_homonym")).strip()
        res = vault.resolve_conflict(inv_id, src_id, dst_id, action=action)
        if res.get("ok"):
            A.log_activity("conflict", f"Arbitrage humain ({action}) sur {src_id} ↔ {dst_id}")
        handler._send_json(res, status=200 if res.get("ok") else 400)
        return True
    if parsed.path == "/api/vault/profiles/confirm":
        inv_id = str(body.get("inv_id", "")).strip()
        finding_id = str(body.get("finding_id", "")).strip()
        profile_path = str(body.get("profile_path", "")).strip()
        action = str(body.get("action", "confirm")).strip()
        res = vault.confirm_profile_hypothesis(inv_id, finding_id, profile_path, action=action)
        if res.get("ok"):
            A.log_activity("profiles", f"Hypothèse sous-profil ({action}) : {finding_id} -> {profile_path}")
        handler._send_json(res, status=200 if res.get("ok") else 400)
        return True
    if parsed.path == "/api/vault/reclassify":
        inv_id = str(body.get("inv_id", "")).strip()
        res = vault.reclassify_investigation(inv_id=inv_id)
        A.log_activity("taxonomy", f"Reclassification multi-axes ({inv_id or 'global'}) -> {res.get('reclassified', 0)} découverte(s)")
        handler._send_json(res)
        return True
    if parsed.path == "/api/archives/verify-all":
        inv_id = str(body.get("inv_id", "")).strip()
        res = vault.verify_all_archives(inv_id=inv_id)
        A.log_activity(
            "integrity",
            "Audit archives : "
            f"{res['valid']} vérifiée(s), {res['legacy_content_only']} legacy v1 à portée limitée, "
            f"{res['unsigned_legacy']} legacy non scellée(s), {res['tampered']} altérée(s), "
            f"{res['unsupported_version'] + res['invalid']} non vérifiable(s) "
            f"sur {res['total']} archive(s).",
        )
        handler._send_json(res)
        return True
    if parsed.path.startswith("/api/archives/") and parsed.path.endswith("/verify"):
        parts = parsed.path.strip("/").split("/")
        arch_id = parts[2] if len(parts) >= 4 else ""
        res = vault.verify_archive(arch_id)
        status_messages = {
            "verified": "vérifiée",
            "legacy_content_only": "legacy v1 vérifiée dans sa portée limitée",
            "unsigned_legacy": "legacy non scellée, preuve HMAC absente",
            "tampered": "altération détectée",
            "unsupported_version": "version de sceau non prise en charge",
            "invalid": "non vérifiable",
        }
        status_message = status_messages.get(res.get("verification_status"), "non vérifiable")
        A.log_activity("integrity", f"Vérification archive {arch_id} -> {status_message}")
        handler._send_json(res)
        return True
    if parsed.path == "/api/vault/sync-spiderfoot":
        scan_id = str(body.get("scan_id", "")).strip()
        inv_id = str(body.get("inv_id", "")).strip() or scan_id
        target = str(body.get("target", "")).strip() or scan_id
        res = A.http_json(f"{A.SPIDERFOOT_URL}/scaneventresults?id={urllib.parse.quote(scan_id)}", timeout=20)
        rows = res["json"] if res["ok"] and isinstance(res["json"], list) else []
        to_store = []
        for r in rows[:500]:
            val = str(r[1] if len(r) > 1 else "")
            mod = str(r[3] if len(r) > 3 else "")
            ev_type = str(r[10] if len(r) > 10 else (r[4] if len(r) > 4 else ""))
            url = val if val.startswith(("http://", "https://")) else ""
            to_store.append({
                "source": "spiderfoot",
                "title": f"{ev_type}: {val[:140]}",
                "value": val,
                "url": url,
                "snippet": f"Module SpiderFoot : {mod}",
                "engine": mod,
                "sf_type": ev_type,
            })
        inserted = vault.store_findings(inv_id, target, to_store)
        if inserted > 0 and inv_id:
            vault.reclassify_investigation(inv_id=inv_id)
        handler._send_json({"ok": True, "synced": inserted, "total_events": len(rows), "stats": vault.get_vault_stats()})
        return True
    if parsed.path == "/api/vault/triage/set":
        import triage_service
        inv_id = str(body.get("inv_id", "")).strip()
        finding_id = str(body.get("finding_id", "")).strip()
        status = str(body.get("status", "pending")).strip()
        if not finding_id:
            handler._send_json({"ok": False, "error": "finding_id requis."}, status=400)
            return True
        res = triage_service.set_triage(inv_id, finding_id, status, actor=str(body.get("actor", "human")))
        handler._send_json(res, status=200 if res.get("ok") else 400)
        return True
    if parsed.path == "/api/vault/triage/relation":
        import triage_service
        res = triage_service.set_relation_triage(
            str(body.get("inv_id", "")), int(body.get("relation_id", 0) or 0), str(body.get("status", "pending")))
        handler._send_json(res, status=200 if res.get("ok") else 400)
        return True
    return False


