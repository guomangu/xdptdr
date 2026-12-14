#!/usr/bin/env python3
"""Routes connecteurs & workers du Hub (/api/webcheck, /api/deep/*, /api/darkweb/*, /api/socmint/*, /api/forensics/*, /api/archive*) — extraites de app.py §2.2.1. 100 % stdlib."""

import hashlib
import hmac
import ipaddress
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

_CONTAINERS_ROOT = str(Path(__file__).resolve().parents[2])
if _CONTAINERS_ROOT not in sys.path:
    sys.path.insert(0, _CONTAINERS_ROOT)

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
from common import url_security
import webcheck
import app as A


def handle_post(handler, parsed, body, A=None) -> bool:
    if parsed.path == "/api/webcheck":
        raw_url = str(body.get("url", "")).strip()
        try:
            url = url_security.validate_web_target(raw_url).url
        except url_security.UnsafeURL as exc:
            handler._send_json({"ok": False, "error": str(exc)}, status=400)
            return True
        inv_id = str(body.get("inv_id", "")).strip() or "webcheck"
        target = str(body.get("target", "")).strip()
        force_refresh = bool(body.get("force_refresh", False))
        if not url:
            handler._send_json({"ok": False, "error": "URL ou domaine requis."}, status=400)
            return True
        wc = A.run_webcheck_cached(url, timeout=6.0, force_refresh=force_refresh, inv_id=inv_id)
        # LOT 3 : enrichissement keyless automatique (DoH/OTX/InternetDB/RIPEstat) en arrière-plan
        threading.Thread(target=webcheck.enrich_host_keyless, args=(url, inv_id, target or url), daemon=True).start()
        stored = 0
        if wc.get("ok"):
            wc_items = webcheck.webcheck_to_findings(wc, target=target or wc.get("host", ""))
            if wc_items:
                stored = vault.store_findings(inv_id, target or wc.get("host", ""), wc_items)
                if stored > 0 and inv_id and inv_id != "webcheck":
                    vault.reclassify_investigation(inv_id=inv_id)
        handler._send_json({"ok": wc.get("ok", False), "webcheck": wc, "stored_findings": stored})
        return True
    if parsed.path == "/api/deep/enrich":
        source_type = str(body.get("source", "all")).strip().lower()
        query = str(body.get("query", "")).strip()
        inv_id = str(body.get("inv_id", "manual")).strip()
        target = str(body.get("target", query)).strip()
        force_refresh = bool(body.get("force_refresh", False))
        if not query:
            handler._send_json({"ok": False, "error": "Paramètre 'query' requis."}, status=400)
            return True
        if source_type == "git":
            res = deep_sources.enrich_git_identity_artifacts(
                query, platform=str(body.get("platform", "github")), inv_id=inv_id, target=target, force_refresh=force_refresh
            )
        elif source_type == "pgp":
            res = deep_sources.query_pgp_keyserver(query, inv_id=inv_id, target=target, force_refresh=force_refresh)
        elif source_type == "crtsh":
            res = deep_sources.query_crtsh_logs(query, inv_id=inv_id, target=target, force_refresh=force_refresh)
        elif source_type == "wayback":
            res = deep_sources.query_wayback_cdx(
                query, inv_id=inv_id, target=target, is_dead=bool(body.get("is_dead", False)), force_refresh=force_refresh
            )
        elif source_type == "telegram":
            res = deep_sources.query_telegram_public([query], inv_id=inv_id, target=target, force_refresh=force_refresh)
        elif source_type == "pastes":
            res = deep_sources.query_paste_mirrors(query, inv_id=inv_id, target=target, force_refresh=force_refresh)
        elif source_type in ("keyless", "internetdb", "ripestat", "doh", "otx"):
            # LOT 3 : sources publiques 100 % sans clé API (pipeline principal keyless)
            import keyless_providers
            otype = keyless_providers.detect_observable(query)
            srcs = None if source_type == "keyless" else [source_type]
            res = keyless_providers.enrich_observable(
                otype, query, inv_id=inv_id, target=target, force_refresh=force_refresh, sources=srcs
            )
        elif source_type == "connectors":
            # LOT 5 : exécution via le registre de connecteurs auto-découverts (zero-key d'abord)
            import keyless_providers as _kp
            otype = _kp.detect_observable(query)
            res = connectors_registry.run_for(
                otype, query, inv_id=inv_id, target=target,
                sse_publish=(lambda i, e, d: sse_bus.publish(i, e, d)) if inv_id else None,
            )
        else:
            spec = taxonomy.parse_target_spec(query)
            A.run_deep_sources_async(spec, inv_id, [])
            res = {"ok": True, "async": True, "message": f"Enrichissement Deep Web lancé en arrière-plan pour '{query}'."}
        handler._send_json(res)
        return True
    if parsed.path == "/api/darkweb/search":
        query = str(body.get("query", "")).strip()
        onion_url = str(body.get("onion_url", "")).strip()
        inv_id = str(body.get("inv_id", "")).strip()
        target = str(body.get("target", query or onion_url)).strip()
        allow_onion_fetch = bool(body.get("allow_onion_fetch", False))
        force_refresh = bool(body.get("force_refresh", False))
        if onion_url:
            health = A.get_global_health()
            vpn_ip = health["services"]["sentinel"]["public_ip"].get("ip", "Tor-over-VPN")
            res = darkweb.fetch_onion_active(
                onion_url, inv_id=inv_id, target=target, allow_onion_fetch=allow_onion_fetch, vpn_ip=vpn_ip
            )
            A.log_activity("darkweb", f"Fetch .onion actif terminé ({'OK' if res.get('ok') else 'BLOQUÉ'}).")
            handler._send_json(res, status=200 if res.get("ok") else 400)
            return True
        if not query:
            handler._send_json({"ok": False, "error": "Paramètre 'query' ou 'onion_url' requis."}, status=400)
            return True
        # LOT 2 : micro-service darkweb autonome d'abord (zéro clé API), repli Ahmia local.
        # Tolérance : une erreur darkweb renvoie un JSON d'erreur propre (jamais de
        # connexion coupée) — la recherche en cours n'est JAMAIS interrompue par ça.
        try:
            res = darkweb.search_darkweb_service(
                query, inv_id=inv_id, target=target, force_refresh=force_refresh,
                sse_publish=(lambda i, e, d: sse_bus.publish(i, e, d)) if inv_id else None,
            )
            if res is None:
                res = darkweb.search_ahmia_passive(
                    query, inv_id=inv_id, target=target, force_refresh=force_refresh,
                    fallback_searxng_fn=lambda q_fb: A.searxng_search(q_fb, categories="general", inv_id=inv_id),
                )
        except Exception as exc:
            failure = error_privacy.report_http_error(
                "connectors", "POST", "api.connectors.darkweb", exc,
                error_kind="internal_error",
            )
            res = {**failure, "results": [], "engine": "darkweb-service"}
        A.log_activity(
            "darkweb",
            f"Recherche Dark Web terminée : {len(res.get('results') or [])} résultat(s).",
        )
        handler._send_json(res)
        return True
    if parsed.path == "/api/archive/snapshot":
        url = str(body.get("url", "")).strip()
        inv_id = str(body.get("inv_id", "")).strip() or "snapshot"
        target = str(body.get("target", "") or url).strip()
        use_tor = bool(body.get("use_tor", False))
        if not url:
            handler._send_json({"ok": False, "error": "Paramètre 'url' requis."}, status=400)
            return True
        try:
            url = url_security.validate_url(url, allow_onion=bool(use_tor)).url
        except url_security.UnsafeURL as exc:
            handler._send_json({"ok": False, "error": str(exc)}, status=400)
            return True
        snap = A.http_json(
            f"{A.RENDERER_URL}/snapshot", method="POST",
            data={"url": url, "use_tor": use_tor}, timeout=90,
            follow_redirects=False,
        )
        if not snap.get("ok") or not isinstance(snap.get("json"), dict) or not snap["json"].get("ok"):
            failure = error_privacy.report_http_error(
                "connectors", "POST", "api.archive.snapshot", "RendererUnavailable",
                error_kind="renderer_unavailable",
            )
            handler._send_json(failure, status=502)
            return True
        meta = snap["json"]
        insp = A.http_json(
            f"{A.FORENSICS_URL}/inspect-local", method="POST",
            data={"path": meta.get("path", "")}, timeout=30,
            follow_redirects=False,
        )
        forensics_meta = insp.get("json") if insp.get("ok") and isinstance(insp.get("json"), dict) else {}
        health = A.get_global_health()
        vpn_ip = health["services"]["sentinel"]["public_ip"].get("ip", "Inconnu")
        stored = vault.store_snapshot_archive(
            inv_id, target, url, meta.get("sha256", ""), meta.get("path", ""),
            title=meta.get("title") or forensics_meta.get("title", ""),
            vpn_ip=vpn_ip, size_bytes=meta.get("size_bytes", 0),
        )
        if inv_id and inv_id != "snapshot":
            sse_bus.publish(inv_id, "finding.upserted", {
                "inv_id": inv_id,
                "finding": {"url": url, "source": "renderer-singlefile", "sha256": meta.get("sha256", "")},
                "source": "snapshot",
            })
            sse_bus.publish(inv_id, "tree.invalidated", {"inv_id": inv_id, "stats": {"snapshot": url}})
        A.log_activity("snapshot", f"Snapshot SingleFile terminé (+{int(stored.get('findings_added') or 0)} finding(s)).")
        handler._send_json({"ok": True, "snapshot": meta, "forensics": forensics_meta, **stored})
        return True
    if parsed.path == "/api/socmint/lookup":
        target = str(body.get("target", "")).strip()
        mode = str(body.get("mode", "auto")).strip().lower()
        inv_id = str(body.get("inv_id", "")).strip()
        handler._send_json(A.run_socmint_sync(target, mode=mode, inv_id=inv_id))
        return True
    if parsed.path == "/api/socmint/callback":
        try:
            peer = ipaddress.ip_address(handler.client_address[0])
            if peer.ipv4_mapped:
                peer = peer.ipv4_mapped
        except (ValueError, IndexError, TypeError):
            peer = None
        supplied = str(handler.headers.get("X-SOCMINT-Callback-Token", ""))
        expected = str(getattr(A, "SOCMINT_CALLBACK_TOKEN", ""))
        if not peer or not peer.is_loopback or not expected or not hmac.compare_digest(supplied, expected):
            handler._send_json({"ok": False, "error": "Callback SOCMINT non autorisé."}, status=403)
            return True
        inv_id = str(body.get("inv_id", "")).strip() or urllib.parse.parse_qs(parsed.query).get("inv_id", [""])[0] or "socmint"
        target = str(body.get("target", "") or body.get("query", "")).strip()
        raw_results = body.get("results") if isinstance(body.get("results"), list) else [body]

        def _pub(i, e, d):
            sse_bus.publish(i, "socmint_hit", d)
            sse_bus.publish(i, "finding.upserted", {"inv_id": i, "finding": d, "source": "socmint"})

        ingest = connector_result.ingest_connector_results(
            raw_results, inv_id=inv_id, target=target or "socmint",
            sse_publish=_pub, sse_event="socmint_hit",
        )
        A.log_activity("socmint", f"Callback énumération keyless : {ingest['ingested']} hit(s) (+{ingest['stored']} au Coffre)")
        handler._send_json({"ok": True, **ingest})
        return True
    if parsed.path == "/api/forensics/inspect":
        url = str(body.get("url", "")).strip()
        inv_id = str(body.get("inv_id", "")).strip()
        target = str(body.get("target", "")).strip()
        try:
            url = url_security.validate_url(url).url
        except url_security.UnsafeURL as exc:
            handler._send_json({"ok": False, "error": str(exc)}, status=400)
            return True
        handler._send_json(A.run_forensics_inspect(url, inv_id=inv_id, target=target))
        return True
    if parsed.path == "/api/archive":
        url = str(body.get("url", "")).strip()
        title = str(body.get("title", "")).strip()
        inv_id = str(body.get("inv_id", "")).strip()
        target = str(body.get("target", "")).strip()
        send_ab = bool(body.get("send_to_archivebox", True))
        visual_capture = bool(body.get("visual_capture", False))
        try:
            url = url_security.validate_url(url).url
        except url_security.UnsafeURL as exc:
            handler._send_json({"ok": False, "error": str(exc)}, status=400)
            return True
        health = A.get_global_health()
        vpn_ip = health["services"]["sentinel"]["public_ip"].get("ip", "Inconnue")
        res = vault.archive_url(
            url,
            title=title,
            inv_id=inv_id,
            target=target,
            vpn_ip=vpn_ip,
            send_archivebox=send_ab,
            visual_capture=visual_capture,
        )
        handler._send_json(res)
        return True
    if parsed.path == "/api/archive/batch":
        urls_items = body.get("urls") or []
        if not isinstance(urls_items, list):
            handler._send_json({"ok": False, "error": "Le champ 'urls' doit être une liste."}, status=400)
            return True
        safe_urls = []
        for index, item in enumerate(urls_items[:10]):
            if not isinstance(item, dict):
                handler._send_json({"ok": False, "error": f"URL invalide à l’index {index}."}, status=400)
                return True
            try:
                safe_url = url_security.validate_url(str(item.get("url", ""))).url
            except url_security.UnsafeURL as exc:
                handler._send_json({"ok": False, "error": f"URL refusée à l’index {index}: {exc}"}, status=400)
                return True
            safe_urls.append({**item, "url": safe_url})
        inv_id = str(body.get("inv_id", "")).strip()
        target = str(body.get("target", "")).strip()
        health = A.get_global_health()
        vpn_ip = health["services"]["sentinel"]["public_ip"].get("ip", "Inconnue")
        vault.archive_batch_async(safe_urls, inv_id=inv_id, target=target, vpn_ip=vpn_ip)
        handler._send_json({"ok": True, "queued": len(safe_urls)})
        return True
    return False


