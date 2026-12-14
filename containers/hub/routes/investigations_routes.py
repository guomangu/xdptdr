#!/usr/bin/env python3
"""Routes enquêtes/dossiers du Hub (/api/investigate*, /api/investigations*, dispatch actions, SSE) — extraites de app.py §2.2.1. 100 % stdlib."""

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


def _safe_purge_failure(purge):
    """Keep retry state and counts while dropping database/filesystem error text."""
    purge = purge if isinstance(purge, dict) else {}
    safe_counts = {}
    raw_counts = purge.get("deleted_rows")
    if isinstance(raw_counts, dict):
        for key, value in raw_counts.items():
            if not isinstance(key, str) or not re.fullmatch(r"[A-Za-z0-9_:.-]{1,80}", key):
                continue
            try:
                safe_counts[key] = max(0, int(value))
            except (TypeError, ValueError):
                continue
    reason_allowlist = {
        "archivebox_external_retained",
        "keyless_cache_purge_failed",
        "local_dossier_cleanup_failed",
        "renderer_snapshot_shared_retained",
    }
    return {
        "complete": False,
        "partial": True,
        "retryable": bool(purge.get("retryable")),
        "deleted_rows": safe_counts,
        "deleted_files": max(0, int(purge.get("deleted_files", 0) or 0)) if str(purge.get("deleted_files", 0) or 0).isdigit() else 0,
        "retained_external_archives": max(0, int(purge.get("retained_external_archives", 0) or 0)) if str(purge.get("retained_external_archives", 0) or 0).isdigit() else 0,
        "retained_shared_snapshots": max(0, int(purge.get("retained_shared_snapshots", 0) or 0)) if str(purge.get("retained_shared_snapshots", 0) or 0).isdigit() else 0,
        "partial_reasons": [reason for reason in purge.get("partial_reasons", []) if isinstance(reason, str) and reason in reason_allowlist]
        if isinstance(purge.get("partial_reasons"), list) else [],
    }


def handle_get(handler, parsed, qs, A=None) -> bool:
    if parsed.path == "/api/terms":
        q = qs.get("q", [""])[0]
        inv_id = qs.get("inv_id", [""])[0]
        kind = qs.get("kind", [""])[0]
        if inv_id and q:
            handler._send_json({"ok": True, "inv_id": inv_id, "terms": vault.search_terms(q, limit=14, inv_id=inv_id)})
        elif inv_id:
            res = vault.get_terms_for_inv(inv_id=inv_id)
            groups = res.get("groups") or {}
            if kind:
                groups = {kind: groups.get(kind, [])}
            handler._send_json({"ok": True, "inv_id": inv_id, "groups": groups, "total_terms": res.get("total_terms", 0)})
        else:
            handler._send_json({"ok": True, "terms": vault.search_terms(q, limit=14)})
        return True
    if parsed.path == "/api/investigate/status":
        job_values = urllib.parse.parse_qs(parsed.query, keep_blank_values=True).get("job_id")
        if job_values is not None:
            if len(job_values) != 1 or not re.fullmatch(r"[A-Za-z0-9_-]{8,64}", job_values[0]):
                handler._send_json({"ok": False, "error": "Identifiant de tâche invalide."}, status=400)
                return True
            projection = A.enrichment_job_status(job_values[0])
            if projection is None:
                handler._send_json({"ok": False, "error": "Tâche introuvable ou expirée."}, status=404)
                return True
            handler._send_json({"ok": True, **projection})
            return True
        handler._send_json({"ok": True, "status": A.investigate_status()})
        return True
    if parsed.path == "/api/stream":
        inv_id = qs.get("inv_id", [""])[0]
        raw_last = handler.headers.get("Last-Event-ID") or qs.get("last_event_id", ["0"])[0]
        http_router.handle_sse_stream(handler, inv_id, last_event_id_raw=raw_last)
        return True
    if parsed.path == "/api/investigate/autopivot/status":
        inv_id = qs.get("inv_id", [""])[0]
        with A._AUTOPIVOT_LOCK:
            st = A.serialize_autopivot_state(A._AUTOPIVOT_STATE.get(inv_id), inv_id)
        handler._send_json({"ok": True, "status": st})
        return True
    if parsed.path == "/api/investigations":
        items, readable = A.load_investigations_result()
        if not readable:
            error = error_privacy.report_http_error(
                "investigations", "GET", "api.investigations", "StorageUnavailable",
                error_kind="storage_unavailable",
            )
            handler._send_json(
                error,
                status=500,
            )
            return True
        handler._send_json({"ok": True, "items": items})
        return True
    if parsed.path.startswith("/api/investigations/") and parsed.path.endswith("/portrait"):
        parts = parsed.path.strip("/").split("/")
        inv_id = parts[2] if len(parts) >= 4 else ""
        handler._send_json(vault.build_investigation_portrait(inv_id=inv_id))
        return True
    if parsed.path.startswith("/api/investigations/") and parsed.path.endswith("/export"):
        parts = parsed.path.strip("/").split("/")
        inv_id = parts[2] if len(parts) >= 4 else ""
        fmt = qs.get("format", ["md"])[0]
        http_router.handle_export_investigation(handler, inv_id, fmt, A.load_investigations, vault)
        return True
    return False


def handle_post(handler, parsed, body, A=None) -> bool:
    if parsed.path == "/api/actions/dispatch":
        resp, code = A.dispatch_async_action(body)
        handler._send_json(resp, status=code)
        return True
    if parsed.path == "/api/investigate":
        target = str(body.get("target", "")).strip()
        if not target:
            handler._send_json({"ok": False, "error": "Veuillez saisir une cible."}, status=400)
            return True
        try:
            searxng_engines = investigation_service.validate_searxng_engines(
                body["searxng_engines"] if "searxng_engines" in body else []
            )
        except ValueError as exc:
            handler._send_json({"ok": False, "error": str(exc)}, status=400)
            return True
        run_external_enrichments = body.get("run_external_enrichments", True)
        if not isinstance(run_external_enrichments, bool):
            handler._send_json({
                "ok": False,
                "error": "run_external_enrichments doit être un booléen.",
            }, status=400)
            return True
        if body.get("run_searxng", True) and searxng_engines:
            engine_error = A.searxng_engine_selection_error(searxng_engines)
            if engine_error:
                handler._send_json({"ok": False, "error": engine_error}, status=503)
                return True
        inv_id_req = str(body.get("inv_id", "")).strip()
        append_tokens = body.get("append_tokens")
        if not isinstance(append_tokens, list):
            append_tokens = [str(append_tokens)] if append_tokens else []
        if not A._investigate_begin(target, inv_id_req):
            handler._send_json({
                "ok": False,
                "busy": True,
                "error": "Une recherche est déjà en cours (1 recherche max à la fois) — elle est affichée dans la page Investigation.",
                "running": A.investigate_status(),
            }, status=409)
            return True
        job_creation_error = None
        try:
            enrichment_job_id = A.create_enrichment_job()
        except Exception as exc:
            job_creation_error = exc
            enrichment_job_id = None
        if not enrichment_job_id:
            error = error_privacy.report_http_error(
                "investigations", "POST", "api.investigations.perform",
                job_creation_error or "TrackingUnavailable",
                error_kind="tracking_unavailable",
            )
            A._investigate_end(
                ok=False,
                error=f"{error_privacy.GENERIC_INTERNAL_ERROR} Correlation : {error['correlation_id']}",
            )
            handler._send_json({
                **error,
            }, status=503)
            return True
        A.set_investigate_enrichment_job(enrichment_job_id)
        try:
            res = A.perform_investigation(
                target=target,
                name=str(body.get("name", "")).strip(),
                run_searx=bool(body.get("run_searxng", True)),
                run_sf=bool(body.get("run_spiderfoot", not bool(inv_id_req and append_tokens))),
                run_socmint=bool(body.get("run_socmint", True)),
                auto_archive=bool(body.get("auto_archive", True)),
                auto_forensics=bool(body.get("auto_forensics", True)),
                run_external_enrichments=run_external_enrichments,
                searxng_engines=searxng_engines,
                preset=str(body.get("dork_preset", "general")),
                categories=str(body.get("categories", "general")),
                sf_usecase=str(body.get("sf_usecase", "passive")),
                autopivot_depth=int(body.get("autopivot_depth", 0) if body.get("autopivot_depth") is not None else (2 if not inv_id_req else 0)),
                inv_id=inv_id_req or None,
                append_tokens=append_tokens,
                enrichment_job_id=enrichment_job_id,
            )
        except Exception as exc:  # la recherche ne doit jamais laisser le verrou bloqué
            correlation_id = error_privacy.log_internal_error(
                "investigations", "POST", "api.investigations.perform", exc
            )
            res = error_privacy.http_error_payload(correlation_id, error_kind="investigation_failed")
            A.seal_enrichment_job(enrichment_job_id, failed=True)
            A._investigate_end(
                ok=False,
                error=f"{error_privacy.GENERIC_INTERNAL_ERROR} Correlation : {correlation_id}",
            )
            projection = A.enrichment_job_status(enrichment_job_id)
            if projection:
                res.update(projection)
            handler._send_json(res, status=500)
            return True
        A.seal_enrichment_job(enrichment_job_id, failed=not bool(res.get("ok")))
        projection = A.enrichment_job_status(enrichment_job_id)
        if projection:
            res.update(projection)
        A._investigate_end(ok=bool(res.get("ok")), error=str(res.get("error", "")))
        handler._send_json(res)
        return True
    if parsed.path == "/api/terms/confirm":
        term = str(body.get("term", "")).strip()
        expansion = str(body.get("expansion", "")).strip()
        inv_id = str(body.get("inv_id", "")).strip()
        if not term:
            handler._send_json({"ok": False, "error": "Paramètre 'term' requis."}, status=400)
            return True
        ok = vault.learn_term(
            term,
            kind=str(body.get("kind", ""))[:40],
            label=str(body.get("label", ""))[:120],
            expansions=[expansion] if expansion else None,
            source="user_confirm",
            inv_id=inv_id,
        )
        row = vault.get_term(term, inv_id=inv_id)
        A.log_activity("terms", f"Terme confirmé par l'opérateur (preuve {row['evidence'] if row else 0}).")
        handler._send_json({"ok": ok, "term": row})
        return True
    if parsed.path == "/api/investigate/autopivot":
        inv_id = str(body.get("inv_id", "")).strip()
        if not inv_id:
            handler._send_json({"ok": False, "error": "inv_id requis pour l'auto-pivot."}, status=400)
            return True
        max_depth = body.get("max_depth", 2)
        max_pivots = body.get("max_pivots", 5)
        min_confidence = body.get("min_confidence", 0.55)
        handler._send_json(A.start_autopivot(inv_id, max_depth=max_depth, max_pivots=max_pivots, min_confidence=min_confidence))
        return True
    if parsed.path == "/api/investigate/autopivot/stop":
        inv_id = str(body.get("inv_id", "")).strip()
        if not inv_id:
            handler._send_json({"ok": False, "error": "inv_id requis."}, status=400)
            return True
        handler._send_json(A.stop_autopivot(inv_id))
        return True
    if parsed.path == "/api/investigate/autopivot/pause":
        inv_id = str(body.get("inv_id", "")).strip()
        if not inv_id:
            handler._send_json({"ok": False, "error": "inv_id requis."}, status=400)
            return True
        handler._send_json(A.pause_autopivot(inv_id))
        return True
    if parsed.path == "/api/investigate/autopivot/resume":
        inv_id = str(body.get("inv_id", "")).strip()
        if not inv_id:
            handler._send_json({"ok": False, "error": "inv_id requis."}, status=400)
            return True
        handler._send_json(A.resume_autopivot(inv_id))
        return True
    if parsed.path == "/api/investigations/save-now":
        # Sauvegarde un dossier À LA VOLÉE (bouton pendant une recherche en cours)
        res = A.save_investigation_now(
            target=str(body.get("target", "")).strip(),
            inv_id=str(body.get("inv_id", "")).strip(),
            name=str(body.get("name", "")).strip(),
        )
        handler._send_json(res)
        return True
    if parsed.path == "/api/pivot/zero-key":
        inv_id = str(body.get("inv_id", "")).strip()
        entity_type = str(body.get("entity_type", "type:keyword")).strip()
        entity_value = str(body.get("entity_value", "")).strip()
        if not inv_id or not entity_value:
            handler._send_json({"ok": False, "error": "inv_id et entity_value requis."}, status=400)
            return True
        res = A.run_zero_key_pivot(
            inv_id, entity_type, entity_value,
            max_depth=body.get("max_depth", 3),
            core_entity=str(body.get("target", "") or entity_value),
        )
        A.log_activity("pivot", f"zero_key_auto_pivot terminé : {res.get('pivots_run', 0)} pivot(s), +{res.get('findings_produced', 0)} finding(s).")
        handler._send_json(res)
        return True
    if parsed.path == "/api/investigations/notes":
        inv_id = str(body.get("id", ""))
        notes = str(body.get("notes", ""))
        items = A.load_investigations()
        for item in items:
            if item.get("id") == inv_id:
                item["notes"] = notes
                A.save_investigations(items)
                handler._send_json({"ok": True})
                return True
        handler._send_json({"ok": False, "error": "Dossier introuvable"}, status=404)
        return True
    if parsed.path == "/api/investigations/delete":
        inv_id = str(body.get("id", "")).strip()
        if not inv_id:
            handler._send_json({"ok": False, "error": "Paramètre 'id' requis."}, status=400)
            return True
        if body.get("human_confirmed") is not True:
            handler._send_json({"ok": False, "error": "Confirmation humaine requise.", "human_confirmation_required": True}, status=400)
            return True
        items = A.load_investigations()
        if not any(i.get("id") == inv_id for i in items):
            handler._send_json({"ok": False, "error": "Dossier introuvable."}, status=404)
            return True
        try:
            purge = vault.purge_investigation_data(inv_id)
        except Exception as exc:
            error = error_privacy.report_http_error(
                "investigations", "POST", "api.investigations.delete", exc,
                error_kind="purge_incomplete",
            )
            handler._send_json(error, status=500)
            return True
        if not isinstance(purge, dict):
            error = error_privacy.report_http_error(
                "investigations", "POST", "api.investigations.delete", "PurgeResultInvalid",
                error_kind="purge_result_invalid",
            )
            handler._send_json(error, status=500)
            return True
        if not purge.get("ok"):
            correlation_id = error_privacy.log_internal_error(
                "investigations", "POST", "api.investigations.delete", "PurgeIncomplete"
            )
            handler._send_json({
                "ok": False,
                "error": "La purge est incomplète; le dossier est conservé pour une nouvelle tentative.",
                "error_kind": "purge_incomplete",
                "correlation_id": correlation_id,
                "purge": _safe_purge_failure(purge),
            }, status=500)
            return True
        A.save_investigations([i for i in items if i.get("id") != inv_id])
        from control_service import delete_purge_summary
        handler._send_json({
            "ok": True,
            "deleted": inv_id,
            **delete_purge_summary(purge),
            "purge": purge,
            "errors": list(purge.get("errors") or []),
        }, status=200)
        return True
    return False


