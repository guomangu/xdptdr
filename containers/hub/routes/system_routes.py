#!/usr/bin/env python3
"""Routes système du Hub (statique, health, ponts Sentinel/SpiderFoot, clés API, MCP) — extraites de app.py §2.2.1. 100 % stdlib."""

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
import control_service
import darkweb
import deep_sources
from connectors import registry as connectors_registry
import export_service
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


SENTINEL_NODE_ERROR_KINDS = frozenset({
    "command_failed",
    "json_missing",
    "json_invalid",
    "schema_invalid",
    "upstream_error",
    "internal_error",
})


def _sentinel_nodes_error(status="page_error", error_kind=None):
    if status not in ("invalid_cursor", "page_error"):
        status = "page_error"
    message = (
        "Curseur invalide ou expiré."
        if status == "invalid_cursor"
        else "Impossible de lire la liste des nœuds Sentinel."
    )
    response = {"ok": False, "status": status, "error": message, "output": message}
    if status == "page_error" and isinstance(error_kind, str) and error_kind in SENTINEL_NODE_ERROR_KINDS:
        response["error_kind"] = error_kind
    return response


def handle_get(handler, parsed, qs, A=None) -> bool:
    if parsed.path == "/":
        html_bytes = A.INDEX_HTML_PATH.read_bytes()
        # Toujours servir la dernière UI (sinon le navigateur garde une vieille copie
        # heuristiquement et l'utilisateur ne voit « aucun changement » après un push)
        handler._send_bytes(
            html_bytes,
            "text/html; charset=utf-8",
            extra_headers={"Cache-Control": "no-store, must-revalidate", "Pragma": "no-cache"},
        )
        return True
    if parsed.path.startswith("/static/"):
        rel = urllib.parse.unquote(parsed.path[len("/static/"):]).lstrip("/")
        static_root = A.STATIC_DIR.resolve()
        try:
            target_file = (static_root / rel).resolve()
            target_file.relative_to(static_root)
        except (ValueError, OSError):
            handler._send_json({"ok": False, "error": "Chemin statique interdit"}, status=403)
            return True
        if not target_file.is_file():
            handler._send_json({"ok": False, "error": "Ressource statique introuvable"}, status=404)
            return True
        mime = A._STATIC_MIME.get(target_file.suffix.lower(), "application/octet-stream")
        handler._send_bytes(
            target_file.read_bytes(),
            mime,
            extra_headers={"Cache-Control": "no-store, must-revalidate", "Pragma": "no-cache"},
        )
        return True
    if parsed.path == "/api/health":
        handler._send_json(A.get_global_health())
        return True
    if parsed.path == "/api/parse-target":
        q = qs.get("q", [""])[0]
        inv_id = qs.get("inv_id", [""])[0]
        preset = qs.get("preset", ["general"])[0]
        spec = taxonomy.parse_target_spec(q)
        queries_preview = A.build_osint_queries(q, preset=preset) if q.strip() else []
        exec_plan = dict(spec.get("execution_plan") or {})
        exec_plan["queries"] = queries_preview
        handler._send_json({
            "ok": True,
            "parsed": {
                "kind": spec["kind"],
                "is_raw_dump": spec.get("is_raw_dump", False),
                "core_entity": spec["core_entity"],
                "sf_target": spec["sf_target"],
                "qualifiers": spec["qualifiers"],
                "exclusions": spec.get("exclusions", []),
                "resolvability": spec.get("resolvability", {}),
                "tiered_tokens": spec.get("tiered_tokens", {}),
                "execution_plan": exec_plan,
                "variants": taxonomy.generate_identity_variants(spec, max_variants=8),
                "queries_preview": queries_preview,
                "term_expansions": A.learned_expansions_for_target(q, inv_id=inv_id),
            },
        })
        return True
    if parsed.path == "/api/activity":
        with A._ACTIVITY_LOCK:
            events = list(A._ACTIVITY_LOG[-40:])
        handler._send_json({"ok": True, "events": events})
        return True
    if parsed.path == "/api/sentinel/nodes":
        free = qs.get("free", ["1"])[0]
        cursor_values = urllib.parse.parse_qs(
            parsed.query, keep_blank_values=True
        ).get("cursor", [])
        if len(cursor_values) > 1:
            handler._send_json(_sentinel_nodes_error("invalid_cursor"))
            return True
        cursor = cursor_values[0] if cursor_values else ""
        if cursor and (
            free != "1"
            or len(cursor) > 8192
            or any(ord(char) < 0x20 or ord(char) == 0x7F for char in cursor)
            or re.fullmatch(r"[A-Za-z0-9_-]+", cursor) is None
        ):
            handler._send_json(_sentinel_nodes_error("invalid_cursor"))
            return True
        target_url = f"{A.SENTINEL_URL}/api/nodes?free={urllib.parse.quote(free)}"
        if cursor:
            target_url += f"&cursor={urllib.parse.quote(cursor, safe='')}"
        try:
            res = A.http_json(target_url, timeout=50)
        except Exception:
            handler._send_json(_sentinel_nodes_error(error_kind="internal_error"))
            return True
        if not isinstance(res, dict):
            handler._send_json(_sentinel_nodes_error(error_kind="internal_error"))
            return True
        if res.get("ok") is not True:
            handler._send_json(_sentinel_nodes_error(error_kind="command_failed"))
            return True

        payload = res.get("json")
        if not isinstance(payload, dict):
            kind = "json_invalid" if payload is None else "schema_invalid"
            handler._send_json(_sentinel_nodes_error(error_kind=kind))
            return True
        if payload.get("ok") is False:
            status = payload.get("status")
            if status == "invalid_cursor":
                handler._send_json(_sentinel_nodes_error("invalid_cursor"))
            elif status == "page_error":
                handler._send_json(_sentinel_nodes_error(error_kind=payload.get("error_kind")))
            else:
                handler._send_json(_sentinel_nodes_error())
            return True
        if payload.get("ok") is not True or payload.get("status") in ("invalid_cursor", "page_error"):
            handler._send_json(_sentinel_nodes_error(error_kind="schema_invalid"))
            return True

        safe_payload = payload.copy()
        upstream_kind = safe_payload.get("error_kind")
        if not isinstance(upstream_kind, str) or upstream_kind not in SENTINEL_NODE_ERROR_KINDS:
            safe_payload.pop("error_kind", None)
        handler._send_json(safe_payload)
        return True
    if parsed.path == "/api/sentinel/autoconnect/status":
        res = A.http_json(f"{A.SENTINEL_URL}/api/autoconnect/status", timeout=8)
        handler._send_json(res["json"] or {"running": False, "log": []})
        return True
    if parsed.path == "/api/spiderfoot/scans":
        res = A.http_json(f"{A.SPIDERFOOT_URL}/scanlist", timeout=10)
        if res["ok"] and isinstance(res["json"], list):
            scans = []
            for row in res["json"]:
                ev_raw = row[7] if len(row) > 7 else 0
                if isinstance(ev_raw, dict):
                    ev_count = sum(v for v in ev_raw.values() if isinstance(v, (int, float)))
                else:
                    ev_count = ev_raw
                scans.append({
                    "id": row[0] if len(row) > 0 else "",
                    "name": row[1] if len(row) > 1 else "",
                    "target": row[2] if len(row) > 2 else "",
                    "created": row[3] if len(row) > 3 else "",
                    "started": row[4] if len(row) > 4 else "",
                    "ended": row[5] if len(row) > 5 else "",
                    "status": row[6] if len(row) > 6 else "",
                    "events": ev_count,
                })
            handler._send_json({"ok": True, "scans": scans})
        else:
            handler._send_json({"ok": False, "scans": [], "error": res.get("error", "SpiderFoot indisponible")})
        return True
    if parsed.path == "/api/spiderfoot/summary":
        scan_id = qs.get("id", [""])[0]
        res = A.http_json(f"{A.SPIDERFOOT_URL}/scansummary?id={urllib.parse.quote(scan_id)}&by=type", timeout=10)
        handler._send_json({"ok": res["ok"], "summary": res["json"] or [], "error": res.get("error", "")})
        return True
    if parsed.path == "/api/spiderfoot/live":
        scan_id = qs.get("id", [""])[0]
        limit = qs.get("limit", ["10"])[0]
        st_res = A.http_json(f"{A.SPIDERFOOT_URL}/scanstatus?id={urllib.parse.quote(scan_id)}", timeout=8)
        log_res = A.http_json(f"{A.SPIDERFOOT_URL}/scanlog?id={urllib.parse.quote(scan_id)}&limit={urllib.parse.quote(limit)}", timeout=8)

        st_data = st_res["json"] if st_res["ok"] and isinstance(st_res["json"], list) else []
        # SpiderFoot /scanstatus retourne [id, name, created, started, ended, status, correlations_dict]
        status_val = st_data[5] if len(st_data) > 5 and isinstance(st_data[5], str) else ("RUNNING" if st_res["ok"] else "UNKNOWN")
        started_val = st_data[3] if len(st_data) > 3 else ""
        ended_val = st_data[4] if len(st_data) > 4 else ""
        corr = st_data[6] if len(st_data) > 6 and isinstance(st_data[6], dict) else {}
        events_val = sum(v for v in corr.values() if isinstance(v, (int, float))) if corr else 0

        raw_logs = log_res["json"] if log_res["ok"] and isinstance(log_res["json"], list) else []
        lines = []
        for row in reversed(raw_logs[-10:]):
            lines.append({
                "time": row[0] if len(row) > 0 else "",
                "component": row[1] if len(row) > 1 else "",
                "level": row[2] if len(row) > 2 else "INFO",
                "message": re.sub(r"&quot;", '"', re.sub(r"&amp;", "&", str(row[3] if len(row) > 3 else ""))),
            })

        handler._send_json({
            "ok": st_res["ok"] or log_res["ok"],
            "scan_id": scan_id,
            "status": status_val,
            "started": started_val,
            "ended": ended_val,
            "events": events_val,
            "lines": lines,
        })
        return True
    if parsed.path == "/api/spiderfoot/results":
        scan_id = qs.get("id", [""])[0]
        ev_type = qs.get("eventType", [""])[0]
        url = f"{A.SPIDERFOOT_URL}/scaneventresults?id={urllib.parse.quote(scan_id)}"
        if ev_type:
            url += f"&eventType={urllib.parse.quote(ev_type)}"
        res = A.http_json(url, timeout=15)
        rows = res["json"] if res["ok"] and isinstance(res["json"], list) else []
        formatted = []
        for r in rows[:300]:
            formatted.append({
                "time": r[0] if len(r) > 0 else "",
                "data": r[1] if len(r) > 1 else "",
                "source": r[2] if len(r) > 2 else "",
                "module": r[3] if len(r) > 3 else "",
                "type": r[10] if len(r) > 10 else (r[4] if len(r) > 4 else ""),
            })
        handler._send_json({"ok": res["ok"], "count": len(rows), "results": formatted, "error": res.get("error", "")})
        return True
    if parsed.path == "/api/settings/apikeys":
        # L'état invalid est une condition de configuration à afficher dans
        # l'interface, pas une erreur interne du Hub.
        handler._send_json(apikeys.get_masked_keys())
        return True
    if parsed.path == "/api/cache/stats":
        handler._send_json(vault.get_call_cache_stats())
        return True
    return False


def _authorize_mcp_request(handler, payload):
    scope = mcp_server.required_scope_for_request(payload)
    has_origin = handler.headers.get("Origin") is not None or handler.headers.get("Referer") is not None
    if has_origin and (
        not http_router.request_origin_allowed(handler)
        or not http_router.request_host_matches_origin(handler)
    ):
        handler._send_json({"ok": False, "error": "Origine MCP absente ou non autorisée."}, status=403)
        return None

    if scope is None and has_origin:
        return {"actor": "same_origin_mcp_ui"}

    # Originless protocol metadata is still authenticated. Private methods always
    # require the tool/resource scope, even for a same-origin browser request.
    required_scope = scope or "read_only"
    auth = control_service.authorize(handler.headers, required_scope)
    if not auth.get("ok") or not auth.get("token_id"):
        handler._send_json({
            "ok": False,
            "error": "Token agent absent, invalide ou scope MCP insuffisant.",
            "scope": required_scope,
        }, status=403)
        return None
    return auth


def handle_post(handler, parsed, body, A=None) -> bool:
    if parsed.path == "/api/ui/ack":
        inv_id = str(body.get("inv_id", "")) if isinstance(body, dict) else ""
        event_id = body.get("event_id") if isinstance(body, dict) else None
        handler._send_json(control_service.ui_ack(event_id, inv_id=inv_id))
        return True
    if parsed.path == "/api/mcp":
        auth = _authorize_mcp_request(handler, body)
        if auth is None:
            return True
        handler._send_json(A.dispatch_mcp(body, actor=auth.get("actor", "mcp_agent")))
        return True
    if parsed.path == "/api/cache/clear":
        eng = str(body.get("engine", "")).strip()
        res = vault.clear_call_cache(engine=eng)
        A.log_activity("cache", f"Cache d'appels vidé ({eng or 'tous moteurs'}) : {res.get('deleted', 0)} entrée(s)")
        handler._send_json(res)
        return True
    if parsed.path == "/api/settings/apikeys":
        saved = apikeys.save_keys(body)
        if not saved.get("ok"):
            if saved.get("state") == "invalid":
                handler._send_json(saved, status=409)
                return True
            code = 500 if "fichier" in str(saved.get("error", "")).lower() or "stockage" in str(saved.get("error", "")).lower() else 400
            handler._send_json(saved, status=code)
            return True
        sf_sync = apikeys.sync_keys_to_spiderfoot(A.SPIDERFOOT_URL, A.http_json)
        saved["spiderfoot_sync"] = sf_sync
        handler._send_json(saved)
        return True
    if parsed.path == "/api/sentinel/autoconnect":
        res = A.http_json(f"{A.SENTINEL_URL}/api/autoconnect", method="POST", data=body, timeout=15)
        handler._send_json(res["json"] or {"ok": False, "message": res.get("error", "Erreur auto-connexion")})
        return True
    if parsed.path == "/api/sentinel/connect":
        res = A.http_json(f"{A.SENTINEL_URL}/api/connect", method="POST", data=body, timeout=35)
        handler._send_json(res["json"] or {"ok": False, "output": res.get("error", "Erreur connexion Sentinel")})
        return True
    if parsed.path == "/api/sentinel/disconnect":
        res = A.http_json(f"{A.SENTINEL_URL}/api/disconnect", method="POST", data={}, timeout=25)
        handler._send_json(res["json"] or {"ok": False, "output": res.get("error", "Erreur déconnexion Sentinel")})
        return True
    if parsed.path == "/api/sentinel/killswitch":
        res = A.http_json(f"{A.SENTINEL_URL}/api/killswitch", method="POST", data=body, timeout=10)
        handler._send_json(res["json"] or {"ok": False, "error": res.get("error", "Erreur Kill Switch")})
        return True
    if parsed.path == "/api/spiderfoot/stop":
        scan_id = str(body.get("id", "")).strip()
        if not scan_id:
            handler._send_json({"ok": False, "message": "Aucun ID de scan fourni."}, status=400)
            return True
        res = A.http_request(
            f"{A.SPIDERFOOT_URL}/stopscan?id={urllib.parse.quote(scan_id)}",
            headers={"Accept": "application/json"},
            timeout=12,
        )
        msg = ""
        if res["ok"]:
            msg = f"Arrêt du scan {scan_id} demandé avec succès (ABORT-REQUESTED)."
        else:
            # Extraire le message JSON éventuel de SpiderFoot (ex: {"error": {"message": "..."}})
            raw_err = res.get("text") or res.get("error", "")
            try:
                j = json.loads(raw_err)
                msg = (j.get("error") or {}).get("message") or str(j)
            except Exception:
                msg = A._clean_sf_error(raw_err)
            # Si le scan est déjà en ABORT-REQUESTED / ABORTED / FINISHED, informer clairement
            if any(k in msg.upper() for k in ("ABORT-REQUESTED", "ALREADY ABORTED", "ALREADY FINISHED")):
                handler._send_json({"ok": True, "already_stopped": True, "message": msg})
                return True
        handler._send_json({"ok": res["ok"], "message": msg})
        return True
    if parsed.path == "/api/spiderfoot/autoconfig-searxng":
        handler._send_json(A.sf_auto_configure_searxng())
        return True
    return False


