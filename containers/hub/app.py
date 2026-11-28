#!/usr/bin/env python3
"""
OSINT Command Center (Hub) — Port 8090
Pont central entre Sentinel dVPN (:3845), SpiderFoot (:5001), SearXNG (:8080) et Portainer (:9000).
Bibliothèque standard Python uniquement (zéro dépendance externe).
"""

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

# Ré-export des connecteurs Deep Web V2.1 / V2.4 pour cohérence d'API
enrich_git_identity_artifacts = deep_sources.enrich_git_identity_artifacts
query_pgp_keyserver = deep_sources.query_pgp_keyserver
query_crtsh_logs = deep_sources.query_crtsh_logs
query_wayback_cdx = deep_sources.query_wayback_cdx
query_telegram_public = deep_sources.query_telegram_public
query_paste_mirrors = deep_sources.query_paste_mirrors

HUB_PORT = int(os.environ.get("HUB_PORT", "8090"))
DATA_DIR = Path(os.environ.get("HUB_DATA_DIR", "/data"))
INVESTIGATIONS_FILE = DATA_DIR / "investigations.json"

SENTINEL_URL = os.environ.get("SENTINEL_INTERNAL_URL", "http://127.0.0.1:3845")
SPIDERFOOT_URL = os.environ.get("SPIDERFOOT_INTERNAL_URL", "http://127.0.0.1:5001")
SEARXNG_URL = os.environ.get("SEARXNG_INTERNAL_URL", "http://127.0.0.1:8080")
ARCHIVEBOX_URL = os.environ.get("ARCHIVEBOX_INTERNAL_URL", "http://127.0.0.1:8000")
SOCMINT_URL = os.environ.get("SOCMINT_INTERNAL_URL", "http://127.0.0.1:8091")
RENDERER_URL = os.environ.get("RENDERER_INTERNAL_URL", "http://127.0.0.1:8092")
FORENSICS_URL = os.environ.get("FORENSICS_INTERNAL_URL", "http://127.0.0.1:8093")
DARKWEB_URL = os.environ.get("DARKWEB_INTERNAL_URL", "http://127.0.0.1:8094")
NETRECON_URL = os.environ.get("NETRECON_INTERNAL_URL", "http://127.0.0.1:8095")

_AUTOPIVOT_LOCK = threading.Lock()
_AUTOPIVOT_STATE = {}
_INV_LOCK = threading.Lock()
_ACTIVITY_LOCK = threading.Lock()
_ACTIVITY_LOG = []
_VPN_ROTATE_LOCK = threading.Lock()
_LAST_VPN_ROTATE_TS = 0.0
_SEARX_EMPTY_STREAK = 0

# Une seule recherche (/api/investigate) à la fois, avec état exposé pour que l'UI
# puisse toujours ré-afficher une recherche en cours (même après rechargement de page).
_INVESTIGATE_LOCK = threading.Lock()
_INVESTIGATE_STATE = {"running": False, "target": "", "inv_id": "", "started_at": "", "finished_at": "", "ok": None, "error": ""}

# Lot 4 : Pool dédié aux micro-actions asynchrones (distinct de _INVESTIGATE_LOCK -> jamais 409 busy)
_ACTION_POOL = ThreadPoolExecutor(max_workers=4, thread_name_prefix="osint-act")
_INFLIGHT_LOCK = threading.Lock()
_INFLIGHT_ACTIONS = set()
_SUPPORTED_ACTIONS = frozenset({
    "pivot_entity", "archive_url", "enrich_deep", "webcheck",
    "socmint", "forensics", "triage_set", "triage_reject_source",
    "confirm_term", "reject_term", "unreject_term",
})


def _canonical_action_target(action, payload):
    p = payload if isinstance(payload, dict) else {}
    if action in ("triage_set",):
        return f"{p.get('finding_id', '')}:{p.get('triage_state', '')}"
    if action == "triage_reject_source":
        return str(p.get("domain") or p.get("host") or "").strip().lower()
    if action == "pivot_entity":
        return f"{p.get('entity_type', '')}:{str(p.get('entity_raw') or p.get('token') or '').strip().lower()}"
    if action in ("archive_url", "webcheck", "forensics"):
        return str(p.get("url") or "").strip().lower()
    if action in ("confirm_term", "reject_term", "unreject_term"):
        return str(p.get("term") or p.get("token") or p.get("value") or "").strip().lower()
    return str(p.get("query") or p.get("target") or p.get("value") or "").strip().lower()


def _run_dispatched_action(job_id, inv_id, action, payload, client_seq, inflight_key):
    target_id = _canonical_action_target(action, payload)
    sse_bus.publish(inv_id, "action.ack", {
        "job_id": job_id, "action": action, "target_id": target_id,
        "client_seq": client_seq, "state": "running",
    })
    try:
        p = payload if isinstance(payload, dict) else {}
        result = {"ok": True}

        if action == "triage_set":
            fid = str(p.get("finding_id") or "").strip()
            tstate = str(p.get("triage_state") or "untriaged").strip().lower()
            result = vault.set_finding_triage(inv_id, fid, tstate, promote_pivots=bool(p.get("promote_pivots", True)))
            if result.get("ok"):
                sse_bus.publish(inv_id, "triage.updated", {
                    "inv_id": result.get("inv_id") or inv_id,
                    "finding_id": fid,
                    "triage_state": result.get("triage_state"),
                    "confidence": result.get("confidence"),
                    "family": result.get("family"),
                    "cascade_ids": [fid],
                    "promoted_pivots": result.get("promoted_pivots", 0),
                    "skipped_pivots": result.get("skipped_pivots", 0),
                    "client_seq": client_seq,
                })
                sse_bus.publish(inv_id, "tree.invalidated", {"inv_id": inv_id, "stats": {"triage": tstate}, "client_seq": client_seq})

        elif action == "triage_reject_source":
            dom = str(p.get("domain") or p.get("host") or "").strip()
            result = vault.reject_findings_by_source_domain(inv_id, dom)
            if result.get("ok"):
                sse_bus.publish(inv_id, "triage.updated", {
                    "inv_id": inv_id,
                    "finding_id": "",
                    "triage_state": "rejected",
                    "confidence": 0.0,
                    "cascade_ids": result.get("cascade_ids", []),
                    "domain": result.get("domain", dom),
                    "client_seq": client_seq,
                })
                sse_bus.publish(inv_id, "tree.invalidated", {"inv_id": inv_id, "stats": {"rejected_domain": dom}, "client_seq": client_seq})

        elif action == "confirm_term":
            term = str(p.get("term") or p.get("token") or "").strip()
            kind = str(p.get("kind") or "").strip()
            label = str(p.get("label") or term).strip()
            exp = p.get("expansion") or p.get("expansions") or []
            if isinstance(exp, str):
                exp = [exp] if exp else []
            vault.learn_term(term, kind=kind, label=label, expansions=exp, source="user_action", inv_id=inv_id)
            if inv_id and term:
                vault.remove_rejected_item(inv_id, "term", term)
            sse_bus.publish(inv_id, "tree.invalidated", {"inv_id": inv_id, "stats": {"confirmed_term": term}, "client_seq": client_seq})

        elif action == "reject_term":
            term = str(p.get("term") or p.get("token") or p.get("value") or "").strip()
            itype = str(p.get("item_type") or "term").strip()
            result = vault.add_rejected_item(inv_id, itype, term)
            if result.get("ok"):
                sse_bus.publish(inv_id, "triage.updated", {
                    "inv_id": inv_id, "finding_id": "", "triage_state": "rejected",
                    "rejected_term": result.get("value_norm"), "item_type": itype, "client_seq": client_seq,
                })

        elif action == "unreject_term":
            term = str(p.get("term") or p.get("token") or p.get("value") or "").strip()
            itype = str(p.get("item_type") or "term").strip()
            result = vault.remove_rejected_item(inv_id, itype, term)

        elif action == "pivot_entity":
            etype = str(p.get("entity_type") or p.get("kind") or "type:keyword").strip()
            eraw = str(p.get("entity_raw") or p.get("token") or "").strip()
            core = str(p.get("core_entity") or p.get("target") or "").strip()
            src_fid = str(p.get("source_finding_id") or "").strip()
            plan = pivot_playbooks.plan_pivot_playbook(etype, eraw, core_entity=core, context=p.get("context") or {})
            enq = vault.enqueue_pivot(
                inv_id, plan["entity_type"], plan["entity_raw"], plan["entity_norm"],
                source_finding_id=src_fid, priority_score=0.90, depth=1,
            )
            piv_item = enq.get("item") or {}
            piv_id = piv_item.get("id")
            if piv_id:
                vault.update_pivot_status(piv_id, "running")
            sse_bus.publish(inv_id, "pivot.progress", {
                "inv_id": inv_id,
                "current_entity": plan["entity_raw"],
                "entity_type": plan["entity_type"],
                "queue_pending": len(vault.list_pivot_queue(inv_id, status="pending")),
                "queue_done": len(vault.list_pivot_queue(inv_id, status="done")),
                "findings_added": 0,
                "client_seq": client_seq,
            })

            def _run_sx(q):
                if not inv_id:
                    return 0
                fresh, _ = vault.filter_unexecuted_queries(inv_id, "searxng", [q])
                if not fresh:
                    return 0
                sx = searxng_search(q, categories="general")
                vault.record_executed_query(inv_id, "searxng", q, len(sx.get("results") or []))
                rows = [
                    {
                        "source": "searxng",
                        "title": r.get("title", ""),
                        "value": r.get("url", ""),
                        "url": r.get("url", ""),
                        "snippet": r.get("content", ""),
                        "engine": r.get("engine", "searxng"),
                    }
                    for r in (sx.get("results") or [])[:12]
                ]
                if not rows:
                    return 0
                st_res = vault.store_findings(inv_id, core or eraw, rows)
                return int(st_res or 0)

            exec_res = pivot_playbooks.execute_pivot_playbook(plan, searxng_fn=_run_sx)
            if piv_id:
                vault.update_pivot_status(
                    piv_id,
                    "done" if exec_res.get("ok") else ("skipped" if exec_res.get("skipped") else "error"),
                    connectors_run=exec_res.get("connectors_run", []),
                    findings_produced=exec_res.get("findings_produced", 0),
                    error_msg="; ".join(exec_res.get("errors", [])),
                )
            sse_bus.publish(inv_id, "pivot.progress", {
                "inv_id": inv_id,
                "current_entity": plan["entity_raw"],
                "queue_pending": len(vault.list_pivot_queue(inv_id, status="pending")),
                "queue_done": len(vault.list_pivot_queue(inv_id, status="done")),
                "findings_added": exec_res.get("findings_produced", 0),
                "client_seq": client_seq,
            })
            if exec_res.get("findings_produced", 0) > 0:
                sse_bus.publish(inv_id, "tree.invalidated", {"inv_id": inv_id, "stats": {"pivot_added": exec_res["findings_produced"]}, "client_seq": client_seq})
            result = exec_res

        elif action == "archive_url":
            url = str(p.get("url") or "").strip()
            title = str(p.get("title") or "").strip()
            target = str(p.get("target") or "").strip()
            if url:
                res = vault.archive_url(url=url, title=title, inv_id=inv_id, target=target)
                result = res if isinstance(res, dict) else {"ok": True}
                arch_id = result.get("archive_id") or (result.get("archive") or {}).get("id")
                if arch_id:
                    ac = vault.get_archive_content(arch_id, mode="html") or vault.get_archive_content(arch_id, mode="text")
                    if ac and ac.get("content"):
                        raw_txt = ac["content"].decode("utf-8", errors="ignore")
                        ext = raw_extractor.extract_all_from_document(raw_txt, core_entity=target, is_html=(ac.get("content_type", "").startswith("text/html")))
                        fid = str(p.get("finding_id") or arch_id)
                        vault.save_extracted_entities(inv_id, fid, ext["entities"])
                        sse_bus.publish(inv_id, "finding.upserted", {
                            "inv_id": inv_id, "finding": {"id": fid, "url": url, "archive_id": arch_id},
                            "chips": ext["display_chips"], "extracted_count": len(ext["entities"]),
                            "client_seq": client_seq,
                        })

        elif action == "webcheck":
            url = str(p.get("url") or "").strip()
            target = str(p.get("target") or url).strip()
            if url:
                wc = webcheck.run_webcheck(url)
                result = wc if isinstance(wc, dict) else {"ok": True}
                sse_bus.publish(inv_id, "finding.upserted", {
                    "inv_id": inv_id, "finding": {"url": url, "source": "webcheck"},
                    "chips": [], "extracted_count": 0, "client_seq": client_seq,
                })

        elif action == "enrich_deep":
            q = str(p.get("query") or p.get("target") or "").strip()
            if q:
                spec = taxonomy.parse_target_spec(q)
                run_deep_sources_async(spec, inv_id or "manual", [])
                result = {"ok": True, "action": "enrich_deep", "query": q}

        elif action == "socmint":
            tgt = str(p.get("target") or p.get("query") or p.get("value") or "").strip()
            mode = str(p.get("mode") or "auto").strip()
            if tgt:
                result = run_socmint_sync(tgt, mode=mode, inv_id=inv_id)
                sse_bus.publish(inv_id, "tree.invalidated", {"inv_id": inv_id, "stats": {"socmint": tgt}, "client_seq": client_seq})

        elif action == "forensics":
            url = str(p.get("url") or "").strip()
            tgt = str(p.get("target") or url).strip()
            if url:
                result = run_forensics_inspect(url, inv_id=inv_id, target=tgt)
                sse_bus.publish(inv_id, "tree.invalidated", {"inv_id": inv_id, "stats": {"forensics": url}, "client_seq": client_seq})

        sse_bus.publish(inv_id, "action.ack", {
            "job_id": job_id, "action": action, "target_id": target_id,
            "client_seq": client_seq, "state": "done" if result.get("ok", True) else "error",
            "result": result,
        })
    except Exception as exc:
        sse_bus.publish(inv_id, "action.ack", {
            "job_id": job_id, "action": action, "target_id": target_id,
            "client_seq": client_seq, "state": "error", "error": str(exc)[:240],
        })
    finally:
        with _INFLIGHT_LOCK:
            _INFLIGHT_ACTIONS.discard(inflight_key)


def dispatch_async_action(body):
    """Dispatcher unifié POST /api/actions/dispatch (retourne 202 Accepted immédiatement)."""
    if not isinstance(body, dict):
        return {"ok": False, "error": "Corps JSON requis"}, 400
    action = str(body.get("action") or "").strip()
    if action not in _SUPPORTED_ACTIONS:
        return {"ok": False, "error": f"Action non supportée: {action}"}, 400
    inv_id = str(body.get("inv_id") or "").strip()
    payload = body.get("payload") if isinstance(body.get("payload"), dict) else {}
    client_seq = int(body.get("client_seq") or 0)
    canonical = _canonical_action_target(action, payload)
    inflight_key = (inv_id, action, canonical)

    with _INFLIGHT_LOCK:
        if inflight_key in _INFLIGHT_ACTIONS:
            return {
                "ok": True,
                "job_id": f"dedup-{uuid.uuid4().hex[:8]}",
                "client_seq": client_seq,
                "status": "deduplicated",
            }, 202
        _INFLIGHT_ACTIONS.add(inflight_key)

    job_id = f"act-{uuid.uuid4().hex[:10]}"
    _ACTION_POOL.submit(_run_dispatched_action, job_id, inv_id, action, payload, client_seq, inflight_key)
    return {
        "ok": True,
        "job_id": job_id,
        "client_seq": client_seq,
        "status": "accepted",
    }, 202


def investigate_status():
    with _INV_LOCK:
        return dict(_INVESTIGATE_STATE)


def _investigate_begin(target, inv_id=""):
    """Tente de verrouiller la recherche : False si une recherche est déjà en cours (1 max)."""
    if not _INVESTIGATE_LOCK.acquire(blocking=False):
        return False
    with _INV_LOCK:
        _INVESTIGATE_STATE.update({
            "running": True,
            "target": str(target or ""),
            "inv_id": str(inv_id or ""),
            "started_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "finished_at": "",
            "ok": None,
            "error": "",
        })
    return True


def _investigate_end(ok=None, error=""):
    with _INV_LOCK:
        _INVESTIGATE_STATE.update({
            "running": False,
            "finished_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "ok": ok,
            "error": str(error or ""),
        })
    _INVESTIGATE_LOCK.release()


def log_activity(component, message, level="info"):
    """Enregistre une action dans le journal temps réel unifié du Hub (50 dernières entrées)."""
    entry = {
        "time": datetime.now(timezone.utc).strftime("%H:%M:%S"),
        "component": str(component),
        "level": str(level).lower(),
        "message": str(message)[:280],
    }
    with _ACTIVITY_LOCK:
        _ACTIVITY_LOG.append(entry)
        if len(_ACTIVITY_LOG) > 50:
            del _ACTIVITY_LOG[:-50]

PUBLIC_SENTINEL_PORT = os.environ.get("SENTINEL_PORT", "3845")
PUBLIC_SPIDERFOOT_PORT = os.environ.get("SPIDERFOOT_PORT", "5001")
PUBLIC_SEARXNG_PORT = os.environ.get("SEARXNG_PORT", "8080")
PUBLIC_ARCHIVEBOX_PORT = os.environ.get("ARCHIVEBOX_PORT", "8000")
PUBLIC_PORTAINER_PORT = os.environ.get("PORTAINER_PORT", "9000")

INDEX_HTML_PATH = Path(__file__).parent / "index.html"
STATIC_DIR = Path(__file__).parent / "static"
_STATIC_MIME = {
    ".css": "text/css; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".mjs": "application/javascript; charset=utf-8",
    ".svg": "image/svg+xml",
    ".json": "application/json; charset=utf-8",
    ".html": "text/html; charset=utf-8",
}


_DIRECT_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def http_request(url, method="GET", data=None, headers=None, timeout=12):
    req_headers = {"User-Agent": "OSINT-Hub/1.0"}
    if headers:
        req_headers.update(headers)
    body = None
    if data is not None:
        if isinstance(data, bytes):
            body = data
        elif isinstance(data, str):
            body = data.encode("utf-8")
        else:
            body = json.dumps(data).encode("utf-8")
            req_headers.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=body, headers=req_headers, method=method)
    try:
        with _DIRECT_OPENER.open(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return {"ok": True, "status": resp.status, "text": raw}
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace") if exc.fp else str(exc)
        return {"ok": False, "status": exc.code, "text": raw, "error": f"HTTP {exc.code}"}
    except Exception as exc:
        return {"ok": False, "status": 0, "text": "", "error": str(exc)}


def http_json(url, method="GET", data=None, headers=None, timeout=12):
    res = http_request(url, method=method, data=data, headers=headers, timeout=timeout)
    if res["ok"]:
        try:
            res["json"] = json.loads(res["text"]) if res["text"] else {}
        except json.JSONDecodeError:
            res["json"] = None
    else:
        res["json"] = None
    return res


def load_investigations():
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    if not INVESTIGATIONS_FILE.exists():
        return []
    try:
        return json.loads(INVESTIGATIONS_FILE.read_text(encoding="utf-8"))
    except Exception:
        return []


def save_investigations(items):
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    tmp_file = INVESTIGATIONS_FILE.with_suffix(".json.tmp")
    with _INV_LOCK:
        tmp_file.write_text(
            json.dumps(items, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        os.replace(tmp_file, INVESTIGATIONS_FILE)


def detect_target_type(target):
    return taxonomy.parse_target_spec(target)["kind"]


def _format_qualifier_clause(qualifiers, max_items=4):
    return investigation_service.format_qualifier_clause(qualifiers, max_items=max_items)


def build_osint_queries(target, preset="general"):
    return investigation_service.build_osint_queries(target, preset=preset)


def extract_entities(results):
    return investigation_service.extract_entities(results)


def run_webcheck_cached(url, timeout=6.0, force_refresh=False):
    """Exécute Web-Check avec cache persistant SQLite par hôte pour éviter les appels redondants."""
    host = taxonomy.extract_host(url) or str(url).strip().lower()
    if not force_refresh and host:
        cached = vault.get_cached_call("webcheck", host)
        if cached is not None:
            log_activity("cache", f"[CACHE] webcheck '{host}' réutilisé (appel économisé)")
            return cached
    wc = webcheck.run_webcheck(url, timeout=timeout)
    if wc.get("ok") and host:
        vault.put_cached_call("webcheck", wc, len((wc.get("tls") or {}).get("san") or []), host)
    return wc


def _is_searx_saturated(res, items, unresponsive):
    """Détecte une saturation / rate-limit (HTTP 429/503 ou majorité CAPTCHA/429)."""
    if res.get("status") in (429, 503):
        return True
    if unresponsive:
        bad = sum(
            1 for entry in unresponsive
            if any(k in str(entry).lower() for k in ("429", "captcha", "too many", "blocked", "suspended"))
        )
        if bad >= 2 and len(items) == 0:
            return True
    return False


def _maybe_rotate_vpn_on_saturation(reason="saturation SearXNG"):
    """
    P6 — Auto-rotation VPN protégée par verrou (_VPN_ROTATE_LOCK) avec cooldown de 45s.
    Appelle Sentinel /api/autoconnect et attend une nouvelle IP publique (max 25s).
    """
    global _LAST_VPN_ROTATE_TS
    with _VPN_ROTATE_LOCK:
        now = time.monotonic()
        if now - _LAST_VPN_ROTATE_TS < 45.0:
            return False
        _LAST_VPN_ROTATE_TS = now
        log_activity("vpn", f"Rotation VPN automatique déclenchée ({reason})...", level="warn")
        st_before = http_json(f"{SENTINEL_URL}/api/status", timeout=5)
        old_ip = ((st_before.get("json") or {}).get("public_ip") or {}).get("ip", "")
        rot = http_json(
            f"{SENTINEL_URL}/api/autoconnect",
            method="POST",
            data={"country": "", "max_attempts": 7},
            timeout=12,
        )
        if not rot.get("ok"):
            return False
        deadline = time.monotonic() + 25.0
        while time.monotonic() < deadline:
            time.sleep(2.5)
            st_now = http_json(f"{SENTINEL_URL}/api/status", timeout=4)
            j = st_now.get("json") or {}
            pub = j.get("public_ip") or {}
            ac = j.get("autoconnect") or {}
            new_ip = pub.get("ip", "")
            if pub.get("reachable") and new_ip and new_ip != old_ip and not ac.get("running"):
                log_activity("vpn", f"Rotation VPN réussie : nouvelle IP publique {new_ip} (ex: {old_ip or 'n/a'})")
                return True
        return False


def searxng_search(query, categories="general", engines="", force_refresh=False, _allow_rotate=True):
    global _SEARX_EMPTY_STREAK
    if not force_refresh:
        cached = vault.get_cached_call("searxng", query, categories, engines)
        if cached is not None:
            log_activity("cache", f"[CACHE] searxng '{query[:60]}' -> {cached.get('count', 0)} résultat(s) (0 ms)")
            return cached

    params = {"q": query, "format": "json"}
    if categories:
        params["categories"] = categories
    if engines:
        params["engines"] = engines
    url = f"{SEARXNG_URL}/search?{urllib.parse.urlencode(params)}"
    res = http_json(url, timeout=20)

    if not res["ok"] or not isinstance(res["json"], dict):
        if _allow_rotate and res.get("status") in (429, 503):
            if _maybe_rotate_vpn_on_saturation(f"HTTP {res.get('status')} SearXNG"):
                return searxng_search(query, categories=categories, engines=engines, force_refresh=force_refresh, _allow_rotate=False)
        return {
            "ok": False,
            "query": query,
            "results": [],
            "error": res.get("error") or "Réponse SearXNG invalide (vérifiez le tunnel Sentinel dVPN).",
        }

    items = res["json"].get("results", [])
    unresponsive = res["json"].get("unresponsive_engines", [])

    if _is_searx_saturated(res, items, unresponsive):
        _SEARX_EMPTY_STREAK += 1
        if _allow_rotate and _maybe_rotate_vpn_on_saturation("HTTP 429/CAPTCHA moteurs SearXNG"):
            return searxng_search(query, categories=categories, engines=engines, force_refresh=force_refresh, _allow_rotate=False)
    elif len(items) == 0:
        _SEARX_EMPTY_STREAK += 1
        if _allow_rotate and _SEARX_EMPTY_STREAK >= 2:
            _SEARX_EMPTY_STREAK = 0
            if _maybe_rotate_vpn_on_saturation("2 requêtes SearXNG vides consécutives"):
                return searxng_search(query, categories=categories, engines=engines, force_refresh=force_refresh, _allow_rotate=False)
    else:
        _SEARX_EMPTY_STREAK = 0

    cleaned = []
    for item in items:
        cleaned.append({
            "title": item.get("title", ""),
            "url": item.get("url", ""),
            "content": item.get("content", ""),
            "engine": item.get("engine", ""),
            "engines": item.get("engines", []),
            "category": item.get("category", ""),
            "publishedDate": item.get("publishedDate", ""),
            "query": query,
        })
    result = {
        "ok": True,
        "query": query,
        "count": len(cleaned),
        "results": cleaned,
        "unresponsive_engines": unresponsive,
    }
    if cleaned:
        vault.put_cached_call("searxng", result, len(cleaned), query, categories, engines)
    return result


def learned_expansions_for_target(target):
    """
    Spec 06 — Boucle d'auto-enrichissement des termes : expansions apprises dans `term_index`
    (ex. « 68 000 » -> colmar, haut-rhin) pour une cible donnée (CP, lieux, années détectés).
    """
    out = []
    try:
        spec = taxonomy.parse_target_spec(target)
        cands = set(spec.get("postal_codes") or []) | set(spec.get("locations") or []) | set(spec.get("years") or [])
        for tok in re.findall(r"\b\d{5}\b", taxonomy.normalize_text(taxonomy.collapse_spaced_numbers(str(target or "")))):
            cands.add(tok)
        t_norm = taxonomy.normalize_text(target)
        for t in cands:
            row = vault.get_term(t)
            if row:
                for e in row.get("expansions") or []:
                    if e and e not in t_norm and e not in out:
                        out.append(e)
    except Exception:
        pass
    return out


def expand_target_with_terms(target):
    """Ajoute les expansions apprises à la cible avant génération des requêtes (élargissement OR contrôlé)."""
    try:
        exps = learned_expansions_for_target(target)
    except Exception:
        return target
    if not exps:
        return target
    return f"{target} {' '.join(exps[:4])}".strip()


def sanitize_person_queries(queries, target):
    """
    Recherche par PHRASE complète du nom : toute requête contenant un token isolé du noyau
    (« guillaume » ou « anguenot » seuls) sans la phrase citée est reconstruite autour de la
    phrase citée — fini les « tous les Guillaume » / « tous les Anguenot ».
    """
    spec = taxonomy.parse_target_spec(target)
    if spec.get("kind") not in ("person", "username"):
        return list(queries or [])
    core = spec.get("core_entity") or ""
    core_tokens = [t for t in (spec.get("core_tokens") or []) if len(t) >= 3]
    if len(core_tokens) < 2 or not core:
        return list(queries or [])
    core_q = f'"{core}"' if " " in core else core
    out = []
    for q in queries or []:
        if core_q in q:
            out.append(q)
            continue
        qn = taxonomy.normalize_text(q)
        padded = f" {qn} "
        bare = [t for t in core_tokens if f" {t} " in padded or f" {t})" in padded or f"({t} " in padded or f'"{t}"' in qn]
        if not bare:
            out.append(q)
            continue
        q2 = q
        for t in bare:
            q2 = re.sub(rf'(?<![\w"]){re.escape(t)}(?![\w"])', " ", q2, flags=re.IGNORECASE)
        q2 = re.sub(r"\s{2,}", " ", q2).strip()
        out.append(f"{core_q} {q2}".strip())
    return out


def run_unified_searxng(target, preset="general", categories="general", engines="", inv_id=""):
    raw_queries = sanitize_person_queries(build_osint_queries(expand_target_with_terms(target), preset=preset), target)
    if inv_id:
        queries, skipped_queries = vault.filter_unexecuted_queries(inv_id, "searxng", raw_queries)
    else:
        queries, skipped_queries = raw_queries, []
    seen_urls = set()
    merged = []
    errors = []
    for q in queries:
        sr = searxng_search(q, categories=categories, engines=engines)
        if not sr["ok"]:
            errors.append(f"{q}: {sr.get('error')}")
            continue
        if inv_id:
            vault.record_executed_query(inv_id, "searxng", q, len(sr.get("results") or []))
        for item in sr["results"]:
            u = item.get("url", "")
            if u and u in seen_urls:
                continue
            if u:
                seen_urls.add(u)
            merged.append(item)
    merged, dropped_names = taxonomy.filter_name_collisions(merged, taxonomy.parse_target_spec(target))
    return {
        "ok": True if not queries else (len(errors) < len(queries)),
        "queries": queries,
        "skipped_queries": skipped_queries,
        "count": len(merged),
        "results": merged,
        "entities": extract_entities(merged),
        "errors": errors,
        "dropped_name_collisions": dropped_names,
    }


def run_delta_searxng(base_target, append_tokens, full_target, preset="general", categories="general", inv_id=""):
    """
    Spec 06 (cahier UX §6.1) — Mode incrémental « Compléter la recherche » :
    ne génère que les requêtes booléennes impliquant les nouveaux `append_tokens`
    combinés au noyau (`core_entity`), et bloque toute ré-émission de requête déjà exécutée.
    """
    append_tokens = [str(t).strip() for t in (append_tokens or []) if str(t).strip()]
    all_queries = sanitize_person_queries(build_osint_queries(expand_target_with_terms(full_target), preset=preset), full_target)
    norm_tokens = [taxonomy.normalize_text(t) for t in append_tokens]
    norm_tokens = [t for t in norm_tokens if t]
    delta_queries = [q for q in all_queries if any(tok in taxonomy.normalize_text(q) for tok in norm_tokens)]
    if not delta_queries and append_tokens:
        # Filet de sécurité : requêter explicitement le noyau + le premier nouveau tag
        spec = taxonomy.parse_target_spec(full_target)
        core = spec["core_entity"] or base_target
        core_q = f'"{core}"' if " " in core else core
        delta_queries = [f"{core_q} {append_tokens[0]}"]
    if inv_id:
        delta_queries, skipped_queries = vault.filter_unexecuted_queries(inv_id, "searxng", delta_queries)
    else:
        skipped_queries = []
    seen_urls = set()
    merged = []
    errors = []
    for q in delta_queries:
        sr = searxng_search(q, categories=categories)
        if not sr["ok"]:
            errors.append(f"{q}: {sr.get('error')}")
            continue
        if inv_id:
            vault.record_executed_query(inv_id, "searxng", q, len(sr.get("results") or []))
        for item in sr["results"]:
            u = item.get("url", "")
            if u and u in seen_urls:
                continue
            if u:
                seen_urls.add(u)
            merged.append(item)
    merged, dropped_names = taxonomy.filter_name_collisions(merged, taxonomy.parse_target_spec(full_target))
    return {
        "ok": True if not delta_queries else (len(errors) < max(1, len(delta_queries))),
        "queries": delta_queries,
        "skipped_queries": skipped_queries,
        "delta": True,
        "count": len(merged),
        "results": merged,
        "entities": extract_entities(merged),
        "errors": errors,
        "dropped_name_collisions": dropped_names,
    }


def _clean_sf_error(raw_text):
    if not raw_text:
        return "Erreur SpiderFoot inconnue."
    m = re.search(r"<h4[^>]*>(.*?)</h4>", raw_text, re.IGNORECASE | re.DOTALL)
    if m:
        return re.sub(r"<[^>]+>", "", m.group(1)).strip()
    if "<html" in raw_text.lower() or "<!doctype" in raw_text.lower():
        return "Cible non reconnue par SpiderFoot (utilisez un domaine, e-mail, IP, ou un nom/pseudo entre guillemets)."
    return raw_text.strip()[:300]


def _post_sf_startscan(scan_name, scantarget, uc):
    payload = urllib.parse.urlencode({
        "scanname": scan_name,
        "scantarget": scantarget,
        "modulelist": "",
        "typelist": "",
        "usecase": uc,
    }).encode("utf-8")
    return http_json(
        f"{SPIDERFOOT_URL}/startscan",
        method="POST",
        data=payload,
        headers={
            "Content-Type": "application/x-www-form-urlencoded",
            "Accept": "application/json",
        },
        timeout=15,
    )


def sf_start_scan(scan_name, target, usecase="passive"):
    # ATTENTION SpiderFoot 4.0 : 'all' est en minuscules, mais 'Passive'/'Footprint'/'Investigate' ont une majuscule !
    usecase_map = {
        "all": "all",
        "footprint": "Footprint",
        "investigate": "Investigate",
        "passive": "Passive",
    }
    uc = usecase_map.get(usecase.lower(), "Passive")
    effective_target = target

    def _try_start(t_val, u_val):
        r = _post_sf_startscan(scan_name, t_val, u_val)
        d = r.get("json")
        if r["ok"] and isinstance(d, list) and len(d) >= 2 and d[0] == "SUCCESS":
            return True, d[1], ""
        if isinstance(d, list) and len(d) >= 2:
            return False, None, str(d[1])
        return False, None, _clean_sf_error(r.get("text") or r.get("error", ""))

    ok, scan_id, err_msg = _try_start(effective_target, uc)
    if ok:
        return {"ok": True, "scan_id": scan_id, "effective_target": effective_target, "usecase": uc}

    # Repli 1 : si la cible n'est pas reconnue (nom/pseudo sans guillemets), ajouter des guillemets
    err_lower = err_msg.lower()
    if any(k in err_lower for k in ("invalid target", "unrecognised target", "unrecognized target")) and not (
        effective_target.startswith('"') and effective_target.endswith('"')
    ):
        effective_target = f'"{effective_target}"'
        ok, scan_id, err_msg = _try_start(effective_target, uc)
        if ok:
            return {"ok": True, "scan_id": scan_id, "effective_target": effective_target, "usecase": uc}
        err_lower = err_msg.lower()

    # Repli 2 : si aucun module trouvé pour ce profil, basculer automatiquement sur 'all'
    if "no modules" in err_lower and uc != "all":
        ok, scan_id, err_msg = _try_start(effective_target, "all")
        if ok:
            return {"ok": True, "scan_id": scan_id, "effective_target": effective_target, "usecase": "all"}

    return {"ok": False, "error": err_msg}


def sf_auto_configure_searxng():
    """Tente de configurer automatiquement tout module sfp_searx* si présent dans SpiderFoot."""
    opts = http_json(f"{SPIDERFOOT_URL}/optsraw", timeout=10)
    if not opts["ok"] or not isinstance(opts["json"], list) or len(opts["json"]) < 2:
        return {"ok": False, "message": "Impossible de lire la configuration SpiderFoot."}
    if opts["json"][0] != "SUCCESS":
        return {"ok": False, "message": "Réponse inattendue de SpiderFoot."}

    payload = opts["json"][1]
    token = payload.get("token", "")
    data = payload.get("data", {})
    updated_keys = []

    for k in list(data.keys()):
        if "searx" in k.lower() and ("url" in k.lower() or "host" in k.lower() or "instance" in k.lower()):
            data[k] = f"http://127.0.0.1:{PUBLIC_SEARXNG_PORT}"
            updated_keys.append(k)

    if not updated_keys:
        return {
            "ok": True,
            "configured": False,
            "message": "Aucun module sfp_searx* natif détecté dans cette version de SpiderFoot. Le Hub 8090 assure déjà le pont automatique SearXNG ↔ SpiderFoot !",
        }

    form = urllib.parse.urlencode({
        "allopts": json.dumps(data),
        "token": token,
    }).encode("utf-8")
    save_res = http_json(
        f"{SPIDERFOOT_URL}/savesettingsraw",
        method="POST",
        data=form,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        timeout=10,
    )
    return {
        "ok": save_res["ok"],
        "configured": True,
        "updated_keys": updated_keys,
        "message": f"Module(s) SpiderFoot configuré(s) sur http://127.0.0.1:{PUBLIC_SEARXNG_PORT} : {', '.join(updated_keys)}",
    }


def get_global_health():
    sentinel = http_json(f"{SENTINEL_URL}/api/status", timeout=5)
    sf = http_request(f"{SPIDERFOOT_URL}/scanlist", timeout=4)
    searx = http_request(f"{SEARXNG_URL}/", timeout=4)
    abox = http_request(f"{ARCHIVEBOX_URL}/", timeout=4)
    socmint = http_json(f"{SOCMINT_URL}/health", timeout=1.5)
    renderer = http_json(f"{RENDERER_URL}/health", timeout=1.5)
    forensics = http_json(f"{FORENSICS_URL}/health", timeout=1.5)
    tor_st = darkweb.check_tor_socks(timeout=1.0)
    darkweb_svc = darkweb.darkweb_service_health()
    netrecon = http_json(f"{NETRECON_URL}/health", timeout=1.5)

    sentinel_data = sentinel["json"] if sentinel["ok"] and isinstance(sentinel["json"], dict) else {}
    return {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "ports": {
            "hub": HUB_PORT,
            "sentinel": PUBLIC_SENTINEL_PORT,
            "spiderfoot": PUBLIC_SPIDERFOOT_PORT,
            "searxng": PUBLIC_SEARXNG_PORT,
            "archivebox": PUBLIC_ARCHIVEBOX_PORT,
            "portainer": PUBLIC_PORTAINER_PORT,
        },
        "vault": vault.get_vault_stats(),
        "services": {
            "sentinel": {
                "up": sentinel["ok"],
                "interfaces": sentinel_data.get("interfaces", []),
                "killswitch": sentinel_data.get("killswitch", {"active": False}),
                "public_ip": sentinel_data.get("public_ip", {"reachable": False, "ip": "Inconnu"}),
                "keys": sentinel_data.get("keys", {}),
                "active_tunnel": sentinel_data.get("active_tunnel"),
                "autoconnect": sentinel_data.get("autoconnect", {}),
            },
            "spiderfoot": {"up": sf["ok"]},
            "searxng": {"up": searx["ok"]},
            "archivebox": {"up": abox["ok"]},
            "socmint": {"up": bool(socmint["ok"])},
            "renderer": {"up": bool(renderer["ok"])},
            "forensics": {"up": bool(forensics["ok"])},
            "tor": {"up": bool(tor_st.get("up")), "socks": f"{tor_st.get('host', '127.0.0.1')}:{tor_st.get('port', 9050)}"},
            "darkweb": {"up": bool(darkweb_svc.get("up")), "tor_socks": darkweb_svc.get("tor_socks", {}), "engines": darkweb_svc.get("engines", [])},
            "netrecon": {"up": bool(netrecon["ok"])},
        },
    }


def build_markdown_report(inv):
    return export_service.build_markdown_report(inv, vault)


def compute_avatar_dhash(image_url):
    """P4 — Délègue le calcul de l'empreinte perceptuelle dHash 64-bit à osint-forensics (:8093)."""
    u = str(image_url or "").strip()
    if not u.startswith(("http://", "https://")):
        return ""
    cached = vault.get_cached_call("avatar-dhash", u)
    if cached and cached.get("dhash"):
        return str(cached["dhash"])
    res = http_json(f"{FORENSICS_URL}/avatar-hash", method="POST", data={"url": u}, timeout=10)
    if res["ok"] and isinstance(res["json"], dict) and res["json"].get("ok") and res["json"].get("dhash"):
        dh = str(res["json"]["dhash"]).strip().lower()
        vault.put_cached_call("avatar-dhash", {"ok": True, "dhash": dh}, 1, u)
        return dh
    return ""


def enrich_email_gravatar(email, inv_id="", target=""):
    """
    P1 — Pivot passif Gravatar v3 par empreinte SHA-256 (+ MD5 de corrélation) via tunnel VPN.
    Extrait nom public, fonction, entreprise, lieu, bio, avatar (+ dHash) et comptes vérifiés.
    """
    em = str(email or "").strip().lower()
    if not em or "@" not in em:
        return []
    sha256_hash = hashlib.sha256(em.encode("utf-8")).hexdigest()
    md5_hash = hashlib.md5(em.encode("utf-8")).hexdigest()

    data = None
    cached = vault.get_cached_call("gravatar", sha256_hash)
    if cached is not None:
        data = cached.get("profile")
    else:
        res = http_json(f"https://api.gravatar.com/v3/profiles/{sha256_hash}", timeout=8)
        if res["ok"] and isinstance(res["json"], dict) and res["json"].get("hash"):
            data = res["json"]
            vault.put_cached_call("gravatar", {"ok": True, "profile": data}, 1, sha256_hash)
        elif res.get("status") == 404:
            vault.put_cached_call("gravatar", {"ok": True, "profile": None}, 0, sha256_hash)
            return []

    if not isinstance(data, dict):
        return []

    display_name = str(data.get("display_name") or "").strip()
    job_title = str(data.get("job_title") or "").strip()
    company = str(data.get("company") or "").strip()
    location = str(data.get("location") or "").strip()
    description = str(data.get("description") or "").strip()
    avatar_url = str(data.get("avatar_url") or "").strip()
    profile_url = str(data.get("profile_url") or f"https://gravatar.com/{sha256_hash}").strip()
    dhash = compute_avatar_dhash(avatar_url) if avatar_url else ""

    snippet_parts = [p for p in (job_title, company, location, description[:300], f"MD5:{md5_hash}") if p]
    to_store = [{
        "source": "gravatar",
        "title": f"Profil Gravatar : {display_name or em}",
        "value": em,
        "url": profile_url,
        "snippet": " · ".join(snippet_parts),
        "engine": "gravatar-v3",
        "category": "identity",
        "tags": ["src:gravatar", "type:social_profile", "domain:identity_civil", "qual:corroborated"],
        "confidence": 0.95,
        "relation_type": "HAS_PROFILE",
        "avatar_dhash": dhash,
    }]

    if avatar_url:
        to_store.append({
            "source": "gravatar",
            "title": f"Avatar Gravatar : {display_name or em}",
            "value": avatar_url,
            "url": avatar_url,
            "snippet": f"Avatar public associé à {em}" + (f" (dHash: {dhash})" if dhash else ""),
            "engine": "gravatar-v3",
            "category": "identity",
            "tags": ["src:gravatar", "type:avatar", "domain:identity_civil"],
            "confidence": 0.93,
            "relation_type": "HAS_PROFILE",
            "avatar_dhash": dhash,
        })

    for acc in (data.get("verified_accounts") or [])[:15]:
        acc_url = str(acc.get("url") or "").strip()
        acc_name = str(acc.get("service_label") or acc.get("shortname") or "Compte vérifié").strip()
        if acc_url:
            to_store.append({
                "source": "gravatar",
                "title": f"Compte vérifié Gravatar ({acc_name}) : {display_name or em}",
                "value": acc_url,
                "url": acc_url,
                "snippet": f"Compte officiellement vérifié sur le profil Gravatar de {em}",
                "engine": "gravatar-v3",
                "category": "identity",
                "tags": ["src:gravatar", "type:social_profile", "domain:social_network", "qual:corroborated"],
                "confidence": 0.95,
                "relation_type": "HAS_PROFILE",
            })

    if inv_id and to_store:
        stored = vault.store_findings(inv_id, target or em, to_store)
        if stored > 0:
            log_activity("gravatar", f"Gravatar '{em}' -> +{stored} preuve(s) (+{len(data.get('verified_accounts') or [])} compte(s) vérifié(s))")
    return to_store


def query_opendata_gouv_entreprises(target_spec, inv_id):
    """
    P5 — Connecteur Open Data Entreprises (recherche-entreprises.api.gouv.fr, 100 % stdlib).
    Extrait dirigeants, qualité, SIREN, NAF, commune et corrobore lieu/année de naissance.
    """
    core = (target_spec or {}).get("core_entity", "").strip()
    if not core:
        return 0
    cached = vault.get_cached_call("opendata-gouv", core)
    results = None
    if cached is not None:
        results = cached.get("results") or []
    else:
        url = f"https://recherche-entreprises.api.gouv.fr/search?q={urllib.parse.quote(core)}&per_page=5"
        res = http_json(url, timeout=8)
        if res["ok"] and isinstance(res["json"], dict):
            results = res["json"].get("results") or []
            vault.put_cached_call("opendata-gouv", {"ok": True, "results": results}, len(results), core)
    if not results:
        return 0

    t_locs = {taxonomy.normalize_text(x) for x in (target_spec.get("locations") or [])}
    t_years = set(target_spec.get("years") or [])
    core_tokens = target_spec.get("core_tokens") or []
    to_store = []

    for ent in results[:5]:
        siren = str(ent.get("siren") or "").strip()
        nom_ent = str(ent.get("nom_complet") or ent.get("nom_raison_sociale") or "").strip()
        naf = str(ent.get("activite_principale") or "").strip()
        siege = ent.get("siege") or {}
        commune = str(siege.get("libelle_commune") or "").strip()
        cp = str(siege.get("code_postal") or "").strip()
        dirigeants = ent.get("dirigeants") or []

        matched_dir = None
        for d in dirigeants:
            d_nom = taxonomy.normalize_text(f"{d.get('prenoms', '')} {d.get('nom', '')}")
            if core_tokens and all(tok in d_nom for tok in core_tokens):
                matched_dir = d
                break

        dir_info = ""
        birth_match = False
        if matched_dir:
            qualite = str(matched_dir.get("qualite") or "Dirigeant").strip()
            ddn = str(matched_dir.get("date_de_naissance") or "").strip()
            dir_info = f"{qualite} : {matched_dir.get('prenoms', '')} {matched_dir.get('nom', '')}" + (f" (né(e) {ddn})" if ddn else "")
            if ddn and any(y in ddn for y in t_years):
                birth_match = True

        loc_match = bool(commune and taxonomy.normalize_text(commune) in t_locs)
        conf = 0.95 if (matched_dir and (loc_match or birth_match)) else (0.86 if matched_dir else 0.65)
        snippet = " | ".join(p for p in (dir_info, f"SIREN: {siren}", f"NAF: {naf}", f"Siège: {cp} {commune}".strip()) if p)
        to_store.append({
            "source": "opendata-gouv",
            "title": f"Entreprise ({siren}) : {nom_ent}" + (f" — {commune}" if commune else ""),
            "value": siren or nom_ent,
            "url": f"https://annuaire-entreprises.data.gouv.fr/entreprise/{siren}" if siren else "",
            "snippet": snippet[:950],
            "engine": "api.gouv.fr",
            "category": "identity" if matched_dir else "web",
            "tags": ["src:opendata_gov", "domain:corporate_legal", "type:person_name" if matched_dir else "type:web_page", "qual:corroborated"],
            "confidence": conf,
            "relation_type": "AFFILIATED_WITH",
        })

    if to_store:
        stored = vault.store_findings(inv_id, target_spec.get("raw") or core, to_store)
        if stored > 0:
            log_activity("opendata", f"API Entreprises (gouv.fr) '{core}' -> +{stored} entité(s) juridique(s)")
        return stored
    return 0


def query_orcid_public(target_spec, inv_id):
    """
    P5 — Connecteur Académique Open Data (ORCID public API v3.0, 100 % stdlib).
    Extrait ORCID-ID, noms, institutions et e-mails académiques publics.
    """
    core = (target_spec or {}).get("core_entity", "").strip()
    if not core:
        return 0
    cached = vault.get_cached_call("orcid", core)
    items = None
    if cached is not None:
        items = cached.get("results") or []
    else:
        url = f"https://pub.orcid.org/v3.0/expanded-search/?q={urllib.parse.quote(core)}&rows=5"
        res = http_json(url, headers={"Accept": "application/json"}, timeout=8)
        if res["ok"] and isinstance(res["json"], dict):
            items = res["json"].get("expanded-result") or []
            vault.put_cached_call("orcid", {"ok": True, "results": items}, len(items), core)
    if not items:
        return 0

    to_store = []
    for r in items[:5]:
        oid = str(r.get("orcid-id") or "").strip()
        if not oid:
            continue
        given = str(r.get("given-names") or "").strip()
        family = str(r.get("family-names") or "").strip()
        full_name = f"{given} {family}".strip() or core
        insts = [str(i).strip() for i in (r.get("institution-name") or []) if i]
        emails = [str(e).strip().lower() for e in (r.get("email") or []) if e]
        snippet = " | ".join(p for p in (
            f"ORCID: {oid}",
            f"Institutions: {', '.join(insts[:4])}" if insts else "",
            f"Emails: {', '.join(emails[:3])}" if emails else "",
        ) if p)
        to_store.append({
            "source": "orcid",
            "title": f"Chercheur ORCID : {full_name}" + (f" ({insts[0]})" if insts else ""),
            "value": oid,
            "url": f"https://orcid.org/{oid}",
            "snippet": snippet[:950],
            "engine": "orcid-v3",
            "category": "identity",
            "tags": ["src:orcid", "domain:identity_civil", "type:person_name"],
            "confidence": 0.85,
            "relation_type": "AFFILIATED_WITH",
        })
        for em in emails[:3]:
            to_store.append({
                "source": "orcid",
                "title": f"E-mail académique ORCID : {em}",
                "value": em,
                "url": f"https://orcid.org/{oid}",
                "snippet": f"E-mail public extrait du profil ORCID {oid} ({full_name})",
                "engine": "orcid-v3",
                "category": "contact",
                "tags": ["src:orcid", "type:email", "domain:identity_civil"],
                "confidence": 0.90,
                "relation_type": "HAS_CONTACT",
            })

    if to_store:
        stored = vault.store_findings(inv_id, target_spec.get("raw") or core, to_store)
        if stored > 0:
            log_activity("opendata", f"ORCID '{core}' -> +{stored} profil(s) académique(s)")
        return stored
    return 0


def run_person_enrichments_async(target_spec, inv_id):
    """Lance en parallèle les connecteurs Open Data (Entreprises gouv.fr + ORCID) et les variantes dérivées SOCMINT."""
    def _worker():
        added = 0
        try:
            added += query_opendata_gouv_entreprises(target_spec, inv_id)
        except Exception:
            pass
        try:
            added += query_orcid_public(target_spec, inv_id)
        except Exception:
            pass
        # P1 : Permutations d'identifiants (Top 2 variantes) via SOCMINT avec garde-fou qual:derived_variant
        try:
            variants = taxonomy.generate_identity_variants(target_spec, max_variants=2)
            for v in variants:
                uname = v["username"]
                soc = run_socmint_sync(uname, mode="username", inv_id=inv_id, extra_tags=["qual:derived_variant"])
                if soc.get("ok"):
                    added += int(soc.get("stored_findings") or 0)
        except Exception:
            pass
        if added > 0:
            vault.reclassify_investigation(inv_id=inv_id)

    threading.Thread(target=_worker, daemon=True).start()


def run_socmint_sync(target, mode="auto", inv_id="", force_refresh=False, extra_tags=None):
    """Exécute socmint-worker (:8091) (Maigret pour pseudo ou Holehe pour e-mail) avec cache persistant."""
    target = str(target or "").strip()
    if not target:
        return {"ok": False, "error": "Cible SOCMINT vide.", "results": []}

    eff_mode = mode if mode in ("username", "email") else detect_target_type(target)
    if eff_mode not in ("username", "email"):
        eff_mode = "username"

    if eff_mode == "username":
        clean_u = target.lstrip("@")
        hits = None
        from_cache = False
        if not force_refresh:
            cached = vault.get_cached_call("socmint-maigret", clean_u)
            if cached is not None:
                hits = cached.get("results") or []
                from_cache = True
                log_activity("cache", f"[CACHE] Maigret '{clean_u}' -> {len(hits)} profil(s) réutilisés")
        if hits is None:
            res = http_json(
                f"{SOCMINT_URL}/lookup/username",
                method="POST",
                data={"username": clean_u, "top_sites": 150},
                timeout=35,
            )
            if not res["ok"] or not isinstance(res["json"], dict):
                return {"ok": False, "error": res.get("error") or "Micro-conteneur socmint-worker (:8091) indisponible.", "results": []}
            hits = res["json"].get("results") or []
            vault.put_cached_call("socmint-maigret", {"ok": True, "results": hits}, len(hits), clean_u)

        to_store = []
        base_extra = list(extra_tags or [])
        for h in hits:
            site = h.get("site", "Social")
            url = h.get("url", "")
            meta = h.get("metadata") or {}
            og_img = str(meta.get("og_image") or h.get("og_image") or "").strip()
            dhash = compute_avatar_dhash(og_img) if og_img else ""
            to_store.append({
                "source": "socmint-maigret",
                "title": f"Profil {site} : {clean_u}",
                "value": url or clean_u,
                "url": url,
                "snippet": str(meta.get("description") or f"Compte détecté par Maigret/WMN sur {site}")[:600],
                "engine": str(h.get("engine") or "maigret"),
                "category": "identity",
                "tags": ["socmint", "maigret", "profil", site.lower()] + base_extra,
                "confidence": float(h.get("confidence", 0.94)),
                "relation_type": "HAS_PROFILE",
                "avatar_dhash": dhash,
            })
        stored = vault.store_findings(inv_id or "socmint", target, to_store) if to_store else 0
        if stored > 0 and inv_id:
            vault.reclassify_investigation(inv_id=inv_id)
        if not from_cache:
            log_activity("socmint", f"Maigret '{clean_u}' -> {len(hits)} profil(s) trouvé(s) (+{stored} au Coffre)")
        return {"ok": True, "engine": "maigret", "target": clean_u, "count": len(hits), "stored_findings": stored, "cached": from_cache, "results": hits}

    hits = None
    from_cache = False
    if not force_refresh:
        cached = vault.get_cached_call("socmint-holehe", target)
        if cached is not None:
            hits = cached.get("results") or []
            from_cache = True
            log_activity("cache", f"[CACHE] Holehe '{target}' -> {len(hits)} service(s) réutilisés")
    if hits is None:
        res = http_json(
            f"{SOCMINT_URL}/lookup/email",
            method="POST",
            data={"email": target},
            timeout=35,
        )
        if not res["ok"] or not isinstance(res["json"], dict):
            return {"ok": False, "error": res.get("error") or "Micro-conteneur socmint-worker (:8091) indisponible.", "results": []}
        hits = res["json"].get("results") or []
        vault.put_cached_call("socmint-holehe", {"ok": True, "results": hits}, len(hits), target)

    to_store = []
    for h in hits:
        svc = h.get("service", "Service")
        dom = h.get("domain", "")
        to_store.append({
            "source": "socmint-holehe",
            "title": f"E-mail enregistré sur {svc}",
            "value": target,
            "url": f"https://{dom}" if dom else "",
            "snippet": f"Holehe confirme l'existence d'un compte pour {target} sur {svc}",
            "engine": "holehe",
            "category": "identity",
            "tags": ["socmint", "holehe", "email", svc.lower()],
            "confidence": float(h.get("confidence", 0.92)),
            "relation_type": "HAS_PROFILE",
        })
    stored = vault.store_findings(inv_id or "socmint", target, to_store) if to_store else 0
    if stored > 0 and inv_id:
        vault.reclassify_investigation(inv_id=inv_id)
    if not from_cache:
        log_activity("socmint", f"Holehe '{target}' -> {len(hits)} service(s) confirmé(s) (+{stored} au Coffre)")
    return {"ok": True, "engine": "holehe", "target": target, "count": len(hits), "stored_findings": stored, "cached": from_cache, "results": hits}


def run_socmint_async(target, inv_id):
    """Appelle socmint-worker (:8091) en arrière-plan si cible = pseudo ou e-mail (fallback silencieux)."""
    ttype = detect_target_type(target)
    if ttype not in ("username", "email"):
        return

    def _worker():
        try:
            run_socmint_sync(target, mode=ttype, inv_id=inv_id)
        except Exception:
            pass

    threading.Thread(target=_worker, daemon=True).start()


def run_auto_forensics_async(classified_results, inv_id, target):
    """Analyse automatiquement en arrière-plan jusqu'aux 3 premiers PDF/documents trouvés via doc-forensics (:8093)."""
    doc_urls = []
    for r in classified_results or []:
        u = str(r.get("url") or "").strip()
        if not u:
            continue
        if r.get("category") == "document" or urllib.parse.urlparse(u.lower()).path.endswith(".pdf"):
            if u not in doc_urls:
                doc_urls.append(u)
        if len(doc_urls) >= 3:
            break
    if not doc_urls:
        return

    def _worker():
        for u in doc_urls:
            try:
                res = run_forensics_inspect(u, inv_id=inv_id, target=target)
                if res.get("ok"):
                    log_activity("forensics", f"Auto-analyse document {u[:60]} -> +{res.get('stored_findings', 0)} entités")
            except Exception:
                pass

    threading.Thread(target=_worker, daemon=True).start()


def run_github_enrichment_async(target, inv_id):
    """Enrichit via l'API publique GitHub (avec token si configuré dans api_keys.json)."""
    token = apikeys.get_raw_key("github")
    if not token:
        return

    def _worker():
        try:
            q = urllib.parse.quote(target)
            res = http_json(
                f"https://api.github.com/search/users?q={q}&per_page=5",
                headers={
                    "Accept": "application/vnd.github+json",
                    "Authorization": f"Bearer {token}",
                },
                timeout=12,
            )
            if not res["ok"] or not isinstance(res["json"], dict):
                return
            to_store = []
            for u in (res["json"].get("items") or [])[:5]:
                login = u.get("login", "")
                html_url = u.get("html_url", "")
                if login:
                    to_store.append({
                        "source": "github-api",
                        "title": f"GitHub User : {login}",
                        "value": login,
                        "url": html_url,
                        "snippet": f"Compte GitHub enrichi via API (score: {u.get('score', '')})",
                        "engine": "github-api",
                        "category": "identity",
                        "tags": ["github", "api", "profil"],
                        "confidence": 0.9,
                        "relation_type": "HAS_PROFILE",
                    })
            if to_store:
                vault.store_findings(inv_id, target, to_store)
        except Exception:
            pass

    threading.Thread(target=_worker, daemon=True).start()


def run_forensics_inspect(url, inv_id="", target="", force_refresh=False):
    """Appelle le micro-conteneur doc-forensics (:8093) avec cache persistant et indexe dans le coffre."""
    url = (url or "").strip()
    if not url.startswith(("http://", "https://")):
        return {"ok": False, "error": "URL de document invalide."}

    data = None
    from_cache = False
    if not force_refresh:
        cached = vault.get_cached_call("forensics", url)
        if cached is not None:
            data = cached
            from_cache = True
            log_activity("cache", f"[CACHE] forensics '{url[:60]}' réutilisé")
    if data is None:
        res = http_json(
            f"{FORENSICS_URL}/inspect",
            method="POST",
            data={"url": url, "max_bytes": 15728640},
            timeout=45,
        )
        if not res["ok"] or not isinstance(res["json"], dict):
            return {
                "ok": False,
                "error": res.get("error") or "Micro-conteneur doc-forensics (:8093) indisponible.",
            }
        data = res["json"]
        if not data.get("ok"):
            return data
        vault.put_cached_call("forensics", data, len((data.get("metadata") or {})), url)

    meta = data.get("metadata") or {}
    extracted_text = str(data.get("extracted_text") or "")
    entities = data.get("entities") or {}
    t_val = target or urllib.parse.urlparse(url).hostname or "document"
    to_store = []

    meta_summary = " | ".join(f"{k}: {v}" for k, v in list(meta.items())[:12] if v)
    to_store.append({
        "source": "doc-forensics",
        "title": f"Métadonnées EXIF/PDF : {Path(urllib.parse.urlparse(url).path).name or url[:60]}",
        "value": meta_summary[:450] or url,
        "url": url,
        "snippet": (extracted_text[:600] or meta_summary)[:900],
        "engine": "exiftool+pdftotext",
        "category": "document",
        "tags": ["forensics", "metadata", "document"],
        "confidence": 0.95,
        "relation_type": "MENTIONED_IN_DOC",
    })

    for key in ("Author", "Creator", "LastModifiedBy", "Producer"):
        val = str(meta.get(key) or "").strip()
        if val and len(val) >= 2:
            to_store.append({
                "source": "doc-forensics",
                "title": f"Auteur/Créateur ({key}) : {val}",
                "value": val,
                "url": url,
                "snippet": f"Extrait des métadonnées du document {url}",
                "engine": "exiftool",
                "category": "identity",
                "tags": ["forensics", "author", key.lower()],
                "confidence": 0.9,
                "relation_type": "AUTHORED_BY",
            })

    gps = str(meta.get("GPSPosition") or "").strip()
    if gps:
        to_store.append({
            "source": "doc-forensics",
            "title": f"Coordonnées GPS EXIF : {gps}",
            "value": gps,
            "url": url,
            "snippet": f"Géolocalisation EXIF extraite de {url}",
            "engine": "exiftool-gps",
            "category": "infra",
            "tags": ["forensics", "gps", "geo"],
            "confidence": 0.96,
            "relation_type": "LOCATED_AT",
        })

    for em in (entities.get("emails") or [])[:20]:
        to_store.append({
            "source": "doc-forensics",
            "title": f"E-mail extrait du document : {em}",
            "value": em.lower(),
            "url": url,
            "snippet": f"E-mail extrait par OCR/texte depuis {url}",
            "engine": "doc-forensics",
            "category": "contact",
            "tags": ["forensics", "email"],
            "confidence": 0.92,
            "relation_type": "CONTAINS_CONTACT",
        })

    stored = vault.store_findings(inv_id or "forensics", t_val, to_store)
    if stored > 0 and inv_id:
        vault.reclassify_investigation(inv_id=inv_id)
    return {
        "ok": True,
        "stored_findings": stored,
        "metadata": meta,
        "extracted_text_preview": extracted_text[:2000],
        "entities": entities,
    }


_GENERIC_PIVOT_DOMAINS = {
    "wikipedia.org", "wikimedia.org", "google.com", "bing.com", "duckduckgo.com",
    "yahoo.com", "prezi.com", "indeed.fr", "indeed.com", "leboncoin.fr", "amazon.fr",
    "amazon.com", "apple.com", "microsoft.com", "w3.org", "schema.org", "cloudflare.com",
    "118000.fr", "le118000.fr", "pagesjaunes.fr", "pagesblanches.fr", "dna.fr",
    "societe.com", "pappers.fr", "verif.com", "infogreffe.fr", "copainsdavant.com",
    "linternaute.com", "viadeo.com", "journaldunet.com", "lefigaro.fr", "lemonde.fr",
}

_ORG_STOPWORDS = {
    "linkedin", "facebook", "instagram", "twitter", "github", "gitlab", "youtube",
    "reddit", "wikipedia", "google", "prezi", "annuaire", "profil", "profiles",
    "photos", "videos", "france", "recherche", "poste", "business", "plan", "pdf",
    "numéro", "numero", "telephone", "adresse", "necrologie", "edition", "carnet",
    "site", "site personnel", "portfolio", "ancien", "ancienne", "nouveau", "nouvelle",
    "accueil", "contact", "bonjour", "bienvenue", "page", "pages", "membre", "compte",
}


_SOCIAL_NON_USER_SEGS = {
    "in", "pub", "dir", "p", "u", "user", "users", "profile", "profiles", "people",
    "search", "explore", "topics", "watch", "posts", "status", "questions", "hashtag",
    "reel", "reels", "stories", "events", "groups", "pages", "company", "school",
    "jobs", "login", "signup", "about", "help", "privacy", "terms", "share", "intent",
}


def _extract_username_from_url(url):
    """Extrait un pseudonyme/slug exploitable depuis une URL de profil social ou forge de code."""
    if not url:
        return []
    host = taxonomy.extract_host(url)
    if not (any(h in host for h in taxonomy.SOCIAL_HOSTS) or any(h in host for h in taxonomy.CODE_DEVOPS_HOSTS)):
        return []
    segs = [s.strip() for s in urllib.parse.urlparse(url).path.strip("/").split("/") if s.strip()]
    if not segs:
        return []

    cand = ""
    if segs[0].lower() in ("in", "u", "user", "users", "profile", "people") and len(segs) >= 2:
        cand = segs[1]
    elif segs[0].lower() not in _SOCIAL_NON_USER_SEGS:
        cand = segs[0]

    cand = cand.lstrip("@").strip()
    if not cand or len(cand) < 3 or len(cand) > 64 or cand.lower() in _SOCIAL_NON_USER_SEGS:
        return []

    out = [cand]
    stripped_li = re.sub(r"-[0-9a-f]{6,}$", "", cand, flags=re.IGNORECASE)
    if stripped_li != cand and len(stripped_li) >= 4:
        out.append(stripped_li)
    stripped_fb = re.sub(r"\.\d{1,4}$", "", cand)
    if stripped_fb != cand and len(stripped_fb) >= 4:
        out.append(stripped_fb)
    return list(dict.fromkeys(out))


def _extract_org_clues(title, snippet, core_norm):
    """
    Extrait des indices d'organisations, entreprises ou écoles mentionnés aux côtés de l'identité
    dans les titres/snippets (même quand l'URL ne contient pas le nom de la personne).
    """
    clues = []
    text = f"{title} | {snippet}"
    patterns = (
        r"(?:\bchez\b|\bat\b|\bpour\b)\s+([A-Z][A-Za-z0-9À-ÿ&'\- ]{2,30})",
        r"\b((?:SAS|SARL|EURL|SA|SASU|Université|Universite|IUT|École|Ecole|Lycée|Lycee|Institut)\s+[A-Za-z0-9À-ÿ&'\- ]{2,28})",
        r"(?:\s[-–—|]\s)([A-Z][A-Za-z0-9À-ÿ&'\-]{2,24}(?:\s+[A-Z][A-Za-z0-9À-ÿ&'\-]{2,18})?)",
    )
    for pat in patterns:
        for m in re.findall(pat, text):
            raw_c = m.strip(" .,;:-–—|()[]")
            norm_c = taxonomy.normalize_text(raw_c)
            if len(norm_c) < 3 or len(norm_c) > 40:
                continue
            if norm_c in _ORG_STOPWORDS or norm_c in taxonomy.SINGLE_ROLES or norm_c in taxonomy.MULTIWORD_ROLES or norm_c in taxonomy.KNOWN_LOCATIONS:
                continue
            if core_norm and (norm_c in core_norm or core_norm in norm_c):
                continue
            clues.append(raw_c)
    return list(dict.fromkeys(clues))[:4]


def _extract_handles_from_text(title, snippet):
    """Extrait les @pseudos mentionnés dans le titre ou le snippet (ex: '(@guillaume.anguenot)')."""
    handles = []
    for m in re.findall(r"(?:^|[\s(\[\"'])(@[a-zA-Z0-9][a-zA-Z0-9._-]{2,34})(?=$|[\s)\],;:\"'!?.])", f"{title} {snippet}"):
        clean = m.lstrip("@").strip("._-")
        if len(clean) >= 3 and "." not in clean[-1:] and not clean.isdigit():
            handles.append(clean)
    return list(dict.fromkeys(handles))


def _is_generic_or_platform_host(host, reg):
    return (
        (reg in _GENERIC_PIVOT_DOMAINS)
        or any(h in host for h in taxonomy.SOCIAL_HOSTS)
        or any(h in host for h in taxonomy.CODE_DEVOPS_HOSTS)
        or any(h in host for h in taxonomy.PASTE_HOSTS)
        or any(h in host for h in taxonomy.LEGAL_CORPORATE_HOSTS)
        or any(h in host for h in taxonomy.DIRECTORY_NOISE_HOSTS)
    )


def extract_pivot_candidates(nodes, inv_target, already_pivoted, min_confidence=0.55):
    """
    Extrait TOUTES les entités pivotables centrées sur l'IDENTITÉ :
      - Ne pivote JAMAIS sur un site/domaine générique seul (ex: linkedin.com, dna.fr, 118000.fr)
      - Pour une enquête d'identité (`person`/`username`), un domaine tiers découvert n'est jamais
        cherché seul : il est requêté en `site:<domaine> "<identité>"` (`site_scoped`), sauf s'il
        contient le nom de la personne (site personnel -> `domain`).
      - Extrait aussi les @handles, e-mails, organisations/entreprises/écoles et téléphones
        directement depuis les titres et snippets (même si l'URL ne contient pas le nom !).
      - Classe strictement du plus probable au moins probable.
    """
    t_spec = taxonomy.parse_target_spec(inv_target) if inv_target else None
    inv_kind = (t_spec or {}).get("kind", "keyword")
    core_entity = (t_spec or {}).get("core_entity", inv_target or "")
    core_norm = (t_spec or {}).get("core_norm", "")
    core_tokens = (t_spec or {}).get("core_tokens") or []
    is_identity_inv = inv_kind in ("person", "username", "email")

    skip_norms = set(already_pivoted or set())
    if t_spec:
        for s in (t_spec.get("norm"), core_norm):
            if s:
                skip_norms.add(s)

    fam_weights = {
        "family:direct": 1.00,
        "family:ecosystem": 0.88,
        "family:homonym": 0.64,
        "family:noise": 0.25,
    }
    type_weights = {
        "email": 1.00,
        "analytics": 0.98,
        "username": 0.95,
        "org_context": 0.91,
        "domain": 0.90,
        "site_scoped": 0.86,
        "person": 0.85,
        "ip": 0.82,
    }

    pool = {}  # norm_key -> candidate dict

    def _register(entity_raw, ptype, node, dedup_prefix=""):
        ent = str(entity_raw or "").strip()
        if not ent or len(ent) < 3 or len(ent) > 120:
            return
        ent_norm = taxonomy.normalize_text(f"{dedup_prefix}{ent}")
        if not ent_norm or ent_norm in skip_norms or taxonomy.normalize_text(ent) in skip_norms:
            return
        # Anti-faux-positifs (enquête d'identité à noyau multi-mots) : jamais de pivot sur un
        # seul token du nom (« guillaume » ou « anguenot » seuls) — il faut le nom complet
        # (tous les tokens du noyau) ou une entité technique unique (e-mail, @handle, domaine perso).
        if is_identity_inv and len(core_tokens) >= 2:
            if ent_norm in core_tokens:
                return
            if ptype == "person" and not all(tok in ent_norm for tok in core_tokens):
                return
        fam = str(node.get("family") or "family:ecosystem")
        if fam == "family:noise":
            return
        conf = float(node.get("confidence") or 0.5)
        if conf < min_confidence and fam != "family:direct":
            return

        prob = round(
            min(1.0, fam_weights.get(fam, 0.5) * max(conf, 0.5) * type_weights.get(ptype, 0.8)),
            4,
        )
        slot = pool.get(ent_norm)
        if slot is None:
            pool[ent_norm] = {
                "entity": ent,
                "entity_norm": ent_norm,
                "type": ptype,
                "prob_score": prob,
                "family": fam,
                "parent_finding_id": node.get("id", ""),
                "corroborations": 1,
                "core_entity": core_entity,
            }
        else:
            slot["corroborations"] += 1
            slot["prob_score"] = round(min(1.0, max(slot["prob_score"], prob) + 0.04), 4)
            if fam == "family:direct" and slot["family"] != "family:direct":
                slot["family"] = fam
                slot["parent_finding_id"] = node.get("id", "")

    for n in nodes or ():
        if n.get("source") == "target_root":
            continue
        url = str(n.get("url") or "")
        val = str(n.get("value") or "").strip()
        title = str(n.get("title") or "")
        snippet = str(n.get("snippet") or "")
        dtype = str(n.get("data_type") or "")
        blob = f"{title} {val} {snippet}"

        # 1. E-mails présents dans valeur, titre ou snippet
        for em in taxonomy.EMAIL_RE.findall(blob):
            _register(em.lower(), "email", n)

        # 2. Analytics IDs (pivots techniques ultra-forts)
        for aid in taxonomy.ANALYTICS_RE.findall(blob):
            _register(aid, "analytics", n)

        # 3. Usernames / slugs extraits des URLs de profils sociaux & forges de code
        for uname in _extract_username_from_url(url):
            _register(uname, "username", n)

        # 4. @handles extraits directement des titres & snippets (même si l'URL est opaque)
        for hdl in _extract_handles_from_text(title, snippet):
            _register(hdl, "username", n)

        # 5. Organisations / Entreprises / Écoles extraites des titres & snippets pour croisement d'identité
        if is_identity_inv and core_entity:
            for org in _extract_org_clues(title, snippet, core_norm):
                _register(org, "org_context", n, dedup_prefix="org:")

        # 6. Valeur directe non-URL (domaine, pseudo, IP, auteur EXIF)
        if val and not val.startswith(("http://", "https://")):
            if taxonomy.IPV4_RE.fullmatch(val) and not is_identity_inv:
                _register(val, "ip", n)
            elif taxonomy.DOMAIN_RE.fullmatch(val):
                h_low = val.lower()
                reg = taxonomy.extract_registrable_domain(h_low)
                if reg and not _is_generic_or_platform_host(h_low, reg):
                    if is_identity_inv:
                        # Domaine personnel contenant le nom -> domaine complet ; sinon recherche scopée sur l'identité
                        is_personal = any(len(tok) >= 4 and tok in reg for tok in core_tokens)
                        _register(reg, "domain" if is_personal else "site_scoped", n, dedup_prefix="" if is_personal else "site:")
                    else:
                        _register(h_low, "domain", n)
            elif dtype == "type:person_name" or "qual:has_author_meta" in str(n.get("tags") or ""):
                _register(val, "person", n)
            elif dtype == "type:username" and " " not in val:
                _register(val.lstrip("@"), "username", n)

        # 7. Domaine d'une URL (JAMAIS cherché seul si enquête d'identité, sauf site personnel !)
        if url:
            host = taxonomy.extract_host(url)
            reg = taxonomy.extract_registrable_domain(host)
            if reg and not _is_generic_or_platform_host(host, reg):
                if is_identity_inv:
                    is_personal = any(len(tok) >= 4 and tok in reg for tok in core_tokens)
                    if is_personal:
                        _register(reg, "domain", n)
                    elif core_entity:
                        _register(reg, "site_scoped", n, dedup_prefix="site:")
                else:
                    _register(reg, "domain", n)

    ordered = sorted(
        pool.values(),
        key=lambda c: (-c["prob_score"], -c["corroborations"], c["entity_norm"]),
    )
    return ordered


def stop_autopivot(inv_id):
    """Demande l'arrêt gracieux d'un auto-pivot récursif en cours."""
    with _AUTOPIVOT_LOCK:
        st = _AUTOPIVOT_STATE.get(inv_id)
        if not st or not st.get("running"):
            return {"ok": True, "already_stopped": True, "status": st or {"inv_id": inv_id, "running": False}}
        st["stop_requested"] = True
        st["log"].append("⏹️ Arrêt gracieux demandé par l'opérateur...")
        return {"ok": True, "stopping": True, "status": st}


def start_autopivot(inv_id, max_depth=2, max_pivots=5, min_confidence=0.55):
    """
    Lance un auto-pivot récursif multi-niveaux (1..5 niveaux) en arrière-plan :
    - Classe tous les pivots candidats du plus probable au moins probable
    - Ne refait jamais les pivots déjà enregistrés dans `autopivot_history`
    - Croise SearXNG + SOCMINT (Maigret/Holehe) + Web-Check à chaque niveau
    - Reclassifie et propage le graphe BFS entre chaque niveau pour alimenter le niveau suivant.
    """
    max_depth = max(1, min(5, int(max_depth or 2)))
    max_pivots = max(1, min(10, int(max_pivots or 5)))
    min_confidence = max(0.0, min(1.0, float(min_confidence if min_confidence is not None else 0.55)))

    with _AUTOPIVOT_LOCK:
        st = _AUTOPIVOT_STATE.get(inv_id)
        if st and st.get("running"):
            return {"ok": True, "already_running": True, "status": st}

        state = {
            "inv_id": inv_id,
            "running": True,
            "stop_requested": False,
            "current_level": 0,
            "max_depth": max_depth,
            "max_pivots_per_level": max_pivots,
            "current_entity": "",
            "started_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "pivots": [],
            "findings_added": 0,
            "correlations_count": 0,
            "log": [f"Démarrage Auto-Pivot récursif ({max_depth} niveau(x), max {max_pivots}/niveau)..."],
        }
        _AUTOPIVOT_STATE[inv_id] = state

    def _append_log(msg):
        state["log"].append(msg)
        if len(state["log"]) > 50:
            del state["log"][:-50]

    def _worker():
        try:
            # Récupérer la cible originale de l'investigation pour ancrer tous les pivots sur le même dossier
            invs = load_investigations()
            inv_obj = next((i for i in invs if i.get("id") == inv_id), None)
            inv_target = (inv_obj or {}).get("target", "")

            for level in range(1, max_depth + 1):
                if state.get("stop_requested"):
                    _append_log("⏹️ Auto-Pivot interrompu proprement.")
                    break

                state["current_level"] = level
                graph = vault.get_graph_data(inv_id=inv_id, limit=500)
                nodes = graph.get("nodes") or []
                if not inv_target:
                    root_node = next((n for n in nodes if n.get("source") == "target_root"), None)
                    inv_target = (root_node or {}).get("target", "")

                already_pivoted = vault.get_pivoted_entities(inv_id)
                candidates = extract_pivot_candidates(
                    nodes, inv_target, already_pivoted, min_confidence=min_confidence
                )

                if not candidates:
                    _append_log(f"Niveau {level}/{max_depth} : aucune nouvelle entité inédite à pivoter (exploration saturée).")
                    break

                batch = candidates[:max_pivots]
                _append_log(
                    f"=== Niveau {level}/{max_depth} : {len(batch)} pivot(s) retenu(s) sur {len(candidates)} candidat(s) (du plus probable au moins probable) ==="
                )
                level_added = 0

                for cand in batch:
                    if state.get("stop_requested"):
                        break
                    entity = cand["entity"]
                    if vault.is_rejected_value(inv_id, entity):
                        continue
                    ptype = cand["type"]
                    prob = cand["prob_score"]
                    parent_fid = cand["parent_finding_id"]
                    state["current_entity"] = f"{entity} ({ptype} · {int(round(prob * 100))}%)"
                    _append_log(f"[N{level}] Pivot {ptype} ({int(round(prob * 100))}%) -> {entity}")

                    # Marquer immédiatement dans autopivot_history (évite doublons en cas de relance)
                    vault.record_autopivot_entity(inv_id, cand["entity_norm"], ptype, depth=level, score=prob, findings_added=0)

                    to_store = []
                    core_ent = cand.get("core_entity") or inv_target or ""
                    core_q = f'"{core_ent}"' if " " in core_ent else core_ent
                    # 1. Requêtes SearXNG centrées sur l'identité (JAMAIS un site tiers seul, anti-doublon par inv_id)
                    if ptype == "org_context" and core_ent:
                        sr = run_unified_searxng(f'{core_q} "{entity}"', preset="general", inv_id=inv_id)
                    elif ptype == "site_scoped" and core_ent:
                        sr = run_unified_searxng(f'site:{entity} {core_q}', preset="general", inv_id=inv_id)
                    elif ptype == "domain":
                        sr = run_unified_searxng(entity, preset="all_dorks", inv_id=inv_id)
                    elif ptype == "email":
                        sr = run_unified_searxng(entity, preset="leaks", inv_id=inv_id)
                    elif ptype == "username":
                        sr = run_unified_searxng(entity, preset="social", inv_id=inv_id)
                    else:
                        sr = run_unified_searxng(f'"{entity}"', preset="general", inv_id=inv_id)

                    if sr.get("ok") and sr.get("results"):
                        for r in sr["results"][:20]:
                            to_store.append({
                                "source": f"autopivot-L{level}",
                                "title": r.get("title", ""),
                                "value": r.get("url", ""),
                                "url": r.get("url", ""),
                                "snippet": r.get("content", ""),
                                "engine": r.get("engine") or "searxng",
                                "parent_finding_id": parent_fid,
                                "relation_type": "PIVOTED_FROM",
                            })

                    # 2. Enrichissement spécialisé synchrone (avec cache persistant !)
                    if ptype == "domain":
                        wc = run_webcheck_cached(entity, timeout=5.0)
                        if wc.get("ok"):
                            for wf in webcheck.webcheck_to_findings(wc, target=inv_target or entity):
                                wf["parent_finding_id"] = parent_fid
                                to_store.append(wf)
                    elif ptype == "username":
                        soc = run_socmint_sync(entity, mode="username", inv_id=inv_id)
                        if soc.get("ok"):
                            level_added += int(soc.get("stored_findings") or 0)
                            state["findings_added"] += int(soc.get("stored_findings") or 0)
                    elif ptype == "email":
                        soc = run_socmint_sync(entity, mode="email", inv_id=inv_id)
                        if soc.get("ok"):
                            level_added += int(soc.get("stored_findings") or 0)
                            state["findings_added"] += int(soc.get("stored_findings") or 0)
                        grav = enrich_email_gravatar(entity, inv_id=inv_id, target=inv_target or entity)
                        if grav:
                            level_added += len(grav)
                            state["findings_added"] += len(grav)

                    added = vault.store_findings(inv_id, inv_target or entity, to_store) if to_store else 0
                    level_added += added
                    state["findings_added"] += added
                    vault.record_autopivot_entity(inv_id, cand["entity_norm"], ptype, depth=level, score=prob, findings_added=added)
                    state["pivots"].append({
                        "level": level,
                        "entity": entity,
                        "type": ptype,
                        "prob_score": prob,
                        "findings_added": added,
                    })
                    _append_log(f"  -> +{added} nouvelle(s) découverte(s) croisée(s) pour {entity}.")

                # Reclassification + BFS + corrélations croisées à la fin de chaque niveau
                vault.reclassify_investigation(inv_id=inv_id)
                corrs = vault.get_critical_correlations(inv_id=inv_id)
                state["correlations_count"] = len(corrs)
                _append_log(
                    f"Fin niveau {level}/{max_depth} : +{level_added} découverte(s), {len(corrs)} corrélation(s) critique(s)."
                )
                log_activity(
                    "autopivot",
                    f"Dossier {inv_id} · Niveau {level}/{max_depth} -> +{level_added} découverte(s), {len(corrs)} corrélation(s)",
                )
        except Exception as exc:
            _append_log(f"Erreur auto-pivot : {exc}")
        finally:
            state["running"] = False
            state["current_entity"] = ""
            state["finished_at"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    threading.Thread(target=_worker, daemon=True).start()
    return {"ok": True, "started": True, "status": state}


def perform_investigation(
    target,
    name="",
    run_searx=True,
    run_sf=True,
    auto_archive=True,
    auto_forensics=True,
    preset="general",
    categories="general",
    sf_usecase="passive",
    autopivot_depth=2,
    inv_id=None,
    append_tokens=None,
):
    """Orchestre une investigation complète (SearXNG + Web-Check + SOCMINT + GitHub API + Forensics + SpiderFoot + Archives).

    Spec 06 (cahier UX §6.1) — Mode incrémental : si `inv_id` désigne un dossier existant de
    `investigations.json` et `append_tokens` une liste de nouveaux tags, le dossier est
    réutilisé (aucun nouveau dossier créé), seules les requêtes delta inédites sont lancées
    (cache `external_call_cache` anti-doublon), les nouvelles entrées sont marquées
    `qual:delta_new` et la reclassification met à jour S_graph / S_corr (corroboration).
    """
    target = str(target or "").strip()
    if not target:
        return {"ok": False, "error": "Veuillez saisir une cible."}
    append_tokens = [str(t).strip() for t in (append_tokens or []) if str(t).strip()]
    existing_inv = None
    incremental = False
    if inv_id:
        for it in load_investigations():
            if isinstance(it, dict) and it.get("id") == str(inv_id):
                existing_inv = it
                break
    if existing_inv:
        incremental = True
        inv_id = existing_inv["id"]
        base_target = str(existing_inv.get("target") or target).strip() or target
        if append_tokens:
            target = f"{base_target} {' '.join(append_tokens)}".strip()
        name = str(name or "").strip() or str(existing_inv.get("name") or f"OSINT - {base_target}")
    name = str(name or "").strip() or f"OSINT - {target}"
    target_spec = taxonomy.parse_target_spec(target)
    ttype = target_spec["kind"]
    sf_target = target_spec["sf_target"] or target
    q_summary = ", ".join(f"{q['type']}:{q['value']}" for q in target_spec["qualifiers"][:5])
    if incremental:
        log_activity(
            "investigate",
            f"Complément incrémental du dossier '{existing_inv.get('target')}' (inv {inv_id}) : +{len(append_tokens)} tag(s)"
            + (f" ({', '.join(append_tokens[:5])})" if append_tokens else ""),
        )
    else:
        log_activity(
            "investigate",
            f"Nouvelle investigation '{target_spec['core_entity']}' ({ttype}"
            + (f" · précisions: {q_summary}" if q_summary else "")
            + f", dork={preset}, sf={sf_usecase})",
        )

    health = get_global_health()
    vpn_ip = health["services"]["sentinel"]["public_ip"].get("ip", "Inconnue")

    if run_searx:
        if incremental and append_tokens:
            searx_res = run_delta_searxng(base_target, append_tokens, target, preset=preset, categories=categories, inv_id=inv_id)
        else:
            searx_res = run_unified_searxng(target, preset=preset, categories=categories, inv_id=inv_id)
    else:
        searx_res = None
    sf_res = sf_start_scan(name, sf_target, usecase=sf_usecase) if run_sf else None

    if not incremental:
        inv_id = uuid.uuid4().hex[:12]
    elif append_tokens:
        # Faire évoluer la cible racine du dossier pour intégrer les nouveaux tags comme qualificateurs
        vault.extend_investigation_root_target(inv_id, target)
    # Boucle d'auto-enrichissement : la requête saisie alimente aussi l'index des termes
    # (ex. « colmar 68000 » apprend 68000 -> colmar -> haut-rhin) — rattachée au dossier
    # courant pour apparaître dans « Organiser par : ».
    # Boucle nom+prénom : « guillaume anguenot » apprend que guillaume ↔ anguenot.
    vault.learn_cooccurrences_from_text(target, source="query", inv_id=str(inv_id or ""))
    vault.learn_name_pairing(target, inv_id=str(inv_id or ""))
    classified_results = []
    stored_new = 0
    if searx_res and searx_res.get("results"):
        to_store = []
        for r in searx_res["results"][:150]:
            cl = taxonomy.classify_and_tag(
                title=r.get("title", ""),
                url=r.get("url", ""),
                snippet=r.get("content", ""),
                source="searxng",
                target_spec=target_spec,
            )
            r_copy = dict(r)
            r_copy["category"] = cl["category"]
            r_copy["tags"] = cl["tags"]
            r_copy["data_type"] = cl["data_type"]
            r_copy["data_domain"] = cl["data_domain"]
            r_copy["family"] = cl["family"]
            r_copy["anchor_score"] = cl["anchor_score"]
            r_copy["confidence"] = cl["anchor_score"]
            r_copy["matched_qualifiers"] = cl["matched_qualifiers"]
            if incremental:
                r_copy["delta_new"] = True
            classified_results.append(r_copy)
            item_to_store = {
                "source": "searxng",
                "title": r.get("title", ""),
                "value": r.get("url", ""),
                "url": r.get("url", ""),
                "snippet": r.get("content", ""),
                "engine": r.get("engine") or ", ".join(r.get("engines") or []),
                "observed_at": r.get("publishedDate") or "",
            }
            if incremental:
                item_to_store["tags"] = ["qual:delta_new"]
            to_store.append(item_to_store)
        # Classement immédiat du plus probablement pertinent au moins pertinent
        classified_results.sort(
            key=lambda x: (-float(x.get("anchor_score") or 0.0), -len(x.get("matched_qualifiers") or ()))
        )
        stored_new = vault.store_findings(inv_id, target, to_store)
        if auto_archive:
            # Anti-gaspillage d'archives scellées : seules les cibles directes (S_anchor >= 0.85) sont archivées
            high_signal = [r for r in classified_results if float(r.get("anchor_score") or 0.0) >= 0.85]
            vault.archive_batch_async(high_signal[:5], inv_id=inv_id, target=target, vpn_ip=vpn_ip)
        if auto_forensics:
            docs_signal = [r for r in classified_results if float(r.get("anchor_score") or 0.0) >= 0.70]
            run_auto_forensics_async(docs_signal or classified_results, inv_id=inv_id, target=target)

    # Audit Web-Check passif automatique si la cible (ou un domaine extrait) est un domaine
    if ttype == "domain":
        vault._run_webcheck_async(target_spec["core_entity"], inv_id, target)
        log_activity("webcheck", f"Audit passif TLS/HTTP lancé en arrière-plan pour {target_spec['core_entity']}")
    elif target_spec["domains"]:
        vault._run_webcheck_async(target_spec["domains"][0], inv_id, target)

    # Enrichissements asynchrones (SOCMINT Maigret/Holehe + Gravatar + Open Data + GitHub API)
    if ttype in ("username", "email"):
        run_socmint_async(target_spec["core_entity"], inv_id)
        if ttype == "email":
            threading.Thread(
                target=enrich_email_gravatar,
                args=(target_spec["core_entity"], inv_id, target),
                daemon=True,
            ).start()
    for em in target_spec["emails"][:2]:
        if em != target_spec["core_entity"]:
            run_socmint_async(em, inv_id)
            threading.Thread(target=enrich_email_gravatar, args=(em, inv_id, target), daemon=True).start()
    for handle in target_spec["usernames"][:2]:
        if handle != target_spec["core_entity"]:
            run_socmint_async(handle, inv_id)
    if ttype == "person":
        run_person_enrichments_async(target_spec, inv_id)
    run_github_enrichment_async(target_spec["core_entity"], inv_id)
    run_deep_sources_async(target_spec, inv_id, classified_results)

    if incremental and existing_inv is not None:
        # Mode incrémental : on réutilise le dossier existant (fusion, pas de nouveau dossier)
        inv = existing_inv
        inv["name"] = name
        inv["target"] = target
        inv["target_parsed"] = {
            "core_entity": target_spec["core_entity"],
            "sf_target": sf_target,
            "kind": ttype,
            "qualifiers": target_spec["qualifiers"],
        }
        inv["searxng_queries"] = sorted(set((inv.get("searxng_queries") or []) + (searx_res.get("queries", []) if searx_res else [])))
        inv["searxng_count"] = (inv.get("searxng_count") or 0) + (searx_res.get("count", 0) if searx_res else 0)
        inv["searxng_results"] = (inv.get("searxng_results") or []) + classified_results
        inv["entities"] = searx_res.get("entities", inv.get("entities") or {}) if searx_res else inv.get("entities", {})
        inv.setdefault("appended_tokens", [])
        for tok in append_tokens:
            if tok not in inv["appended_tokens"]:
                inv["appended_tokens"].append(tok)
        items = load_investigations()
        items = [inv if (isinstance(it, dict) and it.get("id") == inv_id) else it for it in items]
        save_investigations(items[:100])
    else:
        inv = {
            "id": inv_id,
            "name": name,
            "target": target,
            "target_type": ttype,
            "target_parsed": {
                "core_entity": target_spec["core_entity"],
                "sf_target": sf_target,
                "kind": ttype,
                "qualifiers": target_spec["qualifiers"],
            },
            "created_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
            "vpn_ip": vpn_ip,
            "dork_preset": preset,
            "sf_usecase": sf_usecase if run_sf else None,
            "spiderfoot_scan_id": sf_res.get("scan_id") if (sf_res and sf_res.get("ok")) else None,
            "searxng_queries": searx_res.get("queries", []) if searx_res else [],
            "searxng_count": searx_res.get("count", 0) if searx_res else 0,
            "searxng_results": classified_results,
            "entities": searx_res.get("entities", {}) if searx_res else {},
            "notes": "",
        }

        items = load_investigations()
        items.insert(0, inv)
        save_investigations(items[:100])

    delta_info = None
    if incremental:
        # Re-scoring complet du dossier existant (S_graph, S_corr, familles, clusters) avec les nouveaux tags
        reclass = vault.reclassify_investigation(inv_id=inv_id)
        delta_info = {
            "inv_id": inv_id,
            "append_tokens": append_tokens,
            "new_findings": stored_new,
            "queries": searx_res.get("queries", []) if searx_res else [],
            "reclassified": reclass.get("reclassified", 0),
        }
        log_activity("taxonomy", f"Reclassification post-delta ({reclass.get('reclassified', 0)} découvertes) sur inv {inv_id}")

    tree_res = vault.get_vault_tree(inv_id=inv_id) if (classified_results or incremental) else {"ok": True, "inv_id": inv_id, "stats": {}, "tree": []}

    # Lancement automatique de l'Auto-Pivot récursif multi-niveaux si configuré (> 0)
    ap_depth = max(0, min(5, int(autopivot_depth or 0)))
    ap_res = None
    if ap_depth > 0 and classified_results:
        ap_res = start_autopivot(inv_id, max_depth=ap_depth, max_pivots=5, min_confidence=0.55)
        log_activity("autopivot", f"Auto-Pivot récursif automatique lancé ({ap_depth} niveaux) sur '{target_spec['core_entity']}'")

    return {
        "ok": True,
        "investigation": inv,
        "searxng": searx_res,
        "spiderfoot": sf_res,
        "correlations": vault.get_critical_correlations(inv_id=inv_id),
        "tree": tree_res,
        "autopivot": ap_res,
        "auto_archiving": bool(auto_archive and classified_results),
        "delta": delta_info,
        "incremental": incremental,
    }


def run_deep_sources_async(target_spec, inv_id, classified_results=None):
    """
    V2.1 & V2.4 — Enrichissement asynchrone Deep Web gratuit sans clé API :
      - PGP HKP (`keys.openpgp.org`) sur e-mail ou identité nominative
      - Certificate Transparency (`crt.sh`) sur domaine propre ou domaine d'e-mail pro
      - GitHub / GitLab commits & clés SSH (`.keys`) sur handles ou profils détectés
      - Wayback Machine CDX sur les top URLs directes
      - Telegram Web (`t.me/s/`) sur les variantes d'identifiants
      - Pastes publics (GitHub Gists)
    """
    def _worker():
        core = target_spec.get("core_entity", "")
        kind = target_spec.get("kind", "keyword")
        total_added = 0

        # 0. LOT 3 : pipeline Zero-Key (keyless_providers) — DoH/OTX sur domaines, InternetDB/RIPEstat/OTX sur IP
        try:
            import keyless_providers
            for dom in list(target_spec.get("domains") or [])[:2]:
                r = keyless_providers.enrich_observable("domain", dom, inv_id=inv_id, target=core, sources=["doh", "otx"])
                total_added += int(r.get("findings_added", 0))
            if target_spec.get("email_domain"):
                r = keyless_providers.enrich_observable("domain", target_spec["email_domain"], inv_id=inv_id, target=core, sources=["doh", "otx"])
                total_added += int(r.get("findings_added", 0))
            for ip_val in list(target_spec.get("ips") or [])[:2]:
                r = keyless_providers.enrich_observable("ip", ip_val, inv_id=inv_id, target=core)
                total_added += int(r.get("findings_added", 0))
        except Exception:
            pass

        # 1. PGP HKP (e-mail ou personne)
        pgp_queries = list(target_spec.get("emails") or [])
        if kind == "person" and core and core not in pgp_queries:
            pgp_queries.append(core)
        for pq in pgp_queries[:2]:
            r = deep_sources.query_pgp_keyserver(pq, inv_id=inv_id, target=core)
            total_added += int(r.get("findings_added", 0))

        # 2. Certificate Transparency (`crt.sh`) sur domaine propre ou domaine pro
        crt_domains = list(target_spec.get("domains") or [])
        if kind == "domain" and core and core not in crt_domains:
            crt_domains.insert(0, core)
        if target_spec.get("email_domain"):
            crt_domains.append(target_spec["email_domain"])
        for dom in crt_domains[:2]:
            r = deep_sources.query_crtsh_logs(dom, inv_id=inv_id, target=core)
            total_added += int(r.get("findings_added", 0))

        # 3. Git commits & SSH keys (`.keys`)
        git_handles = list(target_spec.get("usernames") or [])
        if kind == "username" and core and core not in git_handles:
            git_handles.insert(0, core)
        for item in (classified_results or [])[:25]:
            u = str(item.get("url") or "")
            m_gh = re.match(r"https?://(?:www\.)?github\.com/([a-zA-Z0-9-]{2,39})/?$", u, re.IGNORECASE)
            if m_gh and m_gh.group(1).lower() not in ("topics", "explore", "search", "features", "pricing"):
                if m_gh.group(1) not in git_handles:
                    git_handles.append(m_gh.group(1))
        for gh_u in git_handles[:2]:
            r = deep_sources.enrich_git_identity_artifacts(gh_u, platform="github", inv_id=inv_id, target=core)
            total_added += int(r.get("findings_added", 0))

        # 4. Wayback CDX sur les 2 meilleures URLs directes
        direct_urls = [
            it.get("url") for it in (classified_results or [])
            if it.get("url") and it.get("family") == "family:direct"
        ]
        for du in direct_urls[:2]:
            r = deep_sources.query_wayback_cdx(du, inv_id=inv_id, target=core)
            total_added += int(r.get("findings_added", 0))

        # 5. Telegram Web (`t.me/s/`) sur handles ou variantes nominatives
        tg_cands = list(git_handles)
        if kind == "person" and not tg_cands:
            tg_cands = [v["username"].replace(".", "_") for v in taxonomy.generate_identity_variants(target_spec, max_variants=3)]
        if tg_cands:
            r = deep_sources.query_telegram_public(tg_cands[:3], inv_id=inv_id, target=core)
            total_added += int(r.get("findings_added", 0))

        # 6. Surveillance Pastes / Gists
        if core and len(core) >= 3:
            r = deep_sources.query_paste_mirrors(git_handles[0] if git_handles else core, inv_id=inv_id, target=core)
            total_added += int(r.get("findings_added", 0))

        if total_added > 0:
            vault.reclassify_investigation(inv_id=inv_id)
            log_activity("deep_sources", f"Deep Web V2 : +{total_added} artefact(s) enrichi(s) pour '{core}' (Chrono-OSINT recalculé)")

    threading.Thread(target=_worker, daemon=True).start()


def run_zero_key_pivot(inv_id, entity_type, entity_value, max_depth=3, core_entity=""):
    """
    LOT 7 — Playbook `zero_key_auto_pivot` : BFS de pivots 100 % sans clé API
    (socmint / darkweb / keyless providers), profondeur max 3, dédup stricte
    par (entity_type, entity_norm) via l'ensemble `seen` de l'investigation.
    """
    import keyless_providers

    seen = set()
    queue = [(str(entity_type or "type:keyword"), str(entity_value or ""), 1)]
    executed = []
    total = 0
    max_depth = max(1, min(pivot_playbooks.ZERO_KEY_MAX_DEPTH, int(max_depth or 3)))
    while queue:
        et, val, depth = queue.pop(0)
        plan = pivot_playbooks.plan_zero_key_auto_pivot(et, val, depth=depth, seen=seen, core_entity=core_entity or val)
        if plan["skipped"]:
            continue
        seen.add((plan["entity_type"], plan["entity_norm"]))
        otype = plan["entity_type"].replace("type:", "")

        def _kl(src, v, _otype=otype, _val=val):
            return keyless_providers.enrich_observable(
                _otype, _val, inv_id=inv_id, target=core_entity or _val, sources=[src]
            ).get("results", [])

        def _dw(q, _val=val):
            r = darkweb.search_darkweb_service(q, inv_id=inv_id, target=_val)
            return (r or {}).get("results", [])

        def _soc(mode, v, _inv=inv_id):
            path = "/enum/username" if mode == "enum_username" else "/enum/email"
            key = "username" if mode == "enum_username" else "email"
            payload = {key: v}
            if _inv:
                payload["callback_url"] = f"http://127.0.0.1:{HUB_PORT}/api/socmint/callback?inv_id={urllib.parse.quote(_inv)}"
            r = http_json(f"{SOCMINT_URL}{path}", method="POST", data=payload, timeout=60)
            if r.get("ok") and isinstance(r.get("json"), dict):
                return r["json"].get("results", []) or []
            return []

        res = pivot_playbooks.execute_zero_key_auto_pivot(plan, keyless_fn=_kl, darkweb_fn=_dw, socmint_fn=_soc)
        total += int(res.get("findings_produced", 0))
        executed.append({
            "entity_type": plan["entity_type"], "entity_norm": plan["entity_norm"],
            "depth": depth, "actions_run": res.get("actions_run", []),
            "findings_produced": res.get("findings_produced", 0), "errors": res.get("errors", []),
        })
        if inv_id:
            for nt, nv in res.get("next_observables", [])[:10]:
                if depth + 1 <= max_depth:
                    vault.enqueue_pivot(inv_id, nt, nv, depth=depth + 1, priority_score=0.8)
                    queue.append((nt, nv, depth + 1))
    return {
        "ok": True,
        "playbook": pivot_playbooks.ZERO_KEY_AUTO_PIVOT["name"],
        "inv_id": inv_id,
        "max_depth": max_depth,
        "executed": executed,
        "pivots_run": len(executed),
        "findings_produced": total,
    }


def explain_investigation(inv_id=""):
    """
    V2.6 — Génère une synthèse structurée d'enquête prête pour agent IA (MCP `osint_explain_investigation`) :
      - preuves à plus fort ancrage (`family:direct`)
      - chronologie `created`/`updated`/`closed` + profil circadien
      - contradictions détectées (`CONFLICTS_WITH`)
      - pivots structurels extraits (e-mails, clés SSH/PGP, `rel="me"`, `external_uid`, `.onion`)
      - pistes restantes recommandées
    """
    if not inv_id:
        invs = load_investigations()
        if invs:
            inv_id = invs[0].get("id", "")

    tree_res = vault.get_vault_tree(inv_id=inv_id)
    graph_res = vault.get_graph_data(inv_id=inv_id, limit=300)
    conflicts = vault.get_conflicts(inv_id=inv_id)
    nodes = [n for n in (graph_res.get("nodes") or []) if n.get("source") != "target_root"]

    direct_proofs = sorted(
        [n for n in nodes if n.get("family") == "family:direct"],
        key=lambda x: float(x.get("confidence") or 0),
        reverse=True,
    )[:12]

    chronology = [
        {
            "id": n["id"],
            "title": n.get("title") or n.get("value") or "",
            "source": n.get("source", ""),
            "created_at_ext": n.get("created_at_ext", ""),
            "updated_at_ext": n.get("updated_at_ext", ""),
            "closed_at_ext": n.get("closed_at_ext", ""),
        }
        for n in nodes
        if n.get("created_at_ext") or n.get("updated_at_ext") or n.get("closed_at_ext")
    ]
    chronology.sort(key=lambda x: x["created_at_ext"] or x["updated_at_ext"] or x["closed_at_ext"])

    pivots = {
        "emails": sorted({n["value"] for n in nodes if n.get("data_type") == "type:email" and n.get("value")})[:20],
        "ssh_keys": sorted({n["value"] for n in nodes if n.get("data_type") == "type:ssh_key" and n.get("value")})[:10],
        "pgp_keys": sorted({n["value"] for n in nodes if n.get("data_type") == "type:pgp_key" and n.get("value")})[:10],
        "external_uids": sorted({n["external_uid"] for n in nodes if n.get("external_uid")})[:15],
        "verified_rel_me": sorted({n["url"] for n in nodes if "rel:me" in str(n.get("tags") or "") and n.get("url")})[:15],
        "onion_services": sorted({n["url"] for n in nodes if n.get("data_type") == "type:onion_service" and n.get("url")})[:15],
    }

    next_leads = []
    if not pivots["emails"]:
        next_leads.append("Lancer un enrichissement Git Commits / PGP HKP pour découvrir une adresse e-mail pivot.")
    if not pivots["onion_services"]:
        next_leads.append("Exécuter une recherche Dark Web passive (Ahmia) via POST /api/darkweb/search.")
    unresolved = [c for c in conflicts if not c.get("resolved")]
    if unresolved:
        next_leads.append(f"Arbitrer {len(unresolved)} contradiction(s) CONFLICTS_WITH (confirmer homonyme ou forcer la fusion).")
    if not chronology:
        next_leads.append("Déclencher Wayback CDX / crt.sh / GitHub API pour alimenter la frise Chrono-OSINT (created/updated/closed).")

    return {
        "ok": True,
        "inv_id": inv_id,
        "target": tree_res.get("target", ""),
        "stats": tree_res.get("stats", {}),
        "temporal_profile": graph_res.get("temporal_profile") or tree_res.get("stats", {}).get("temporal_profile", {}),
        "direct_proofs": [
            {
                "id": p["id"],
                "title": p.get("title") or p.get("value") or "",
                "url": p.get("url", ""),
                "source": p.get("source", ""),
                "confidence": p.get("confidence", 0.0),
                "data_type": p.get("data_type", ""),
            }
            for p in direct_proofs
        ],
        "chronology": chronology[:30],
        "conflicts": conflicts,
        "key_pivots": pivots,
        "next_leads": next_leads,
    }


def dispatch_mcp(payload):
    """Connecte les 7 outils MCP aux fonctions réelles du Hub."""
    def _tool_search(args):
        return vault.search_vault(
            query=str(args.get("query", "")),
            category=str(args.get("category", "all")),
            tags=str(args.get("tags", "")),
        )

    def _tool_get_tree(args):
        return vault.get_vault_tree(
            inv_id=str(args.get("inv_id", "")),
            family=str(args.get("family", "")),
            tags=str(args.get("tags", "")),
            max_depth=int(args.get("max_depth", 7) or 7),
            min_split=int(args.get("min_split", 6) or 6),
        )

    def _tool_investigate(args):
        return perform_investigation(
            target=str(args.get("target", "")),
            preset=str(args.get("dork_preset", "general")),
            sf_usecase=str(args.get("sf_usecase", "passive")),
            autopivot_depth=int(args.get("autopivot_depth", 2) or 0),
        )

    def _tool_archive(args):
        health = get_global_health()
        vpn_ip = health["services"]["sentinel"]["public_ip"].get("ip", "Inconnue")
        return vault.archive_url(
            url=str(args.get("url", "")),
            target=str(args.get("target", "")),
            vpn_ip=vpn_ip,
        )

    def _tool_correlations(args):
        inv_id = str(args.get("inv_id", ""))
        tree_res = vault.get_vault_tree(inv_id=inv_id)
        return {
            "graph": vault.get_graph_data(inv_id=inv_id),
            "correlations": vault.get_critical_correlations(inv_id=inv_id),
            "tree_stats": tree_res.get("stats", {}),
        }

    def _tool_vpn_rotate(args):
        country = str(args.get("country", "")).strip()
        res = http_json(
            f"{SENTINEL_URL}/api/autoconnect",
            method="POST",
            data={"country": country, "max_attempts": 7},
            timeout=15,
        )
        return res["json"] or {"ok": False, "error": res.get("error", "Erreur Sentinel")}

    def _tool_explain(args):
        return explain_investigation(inv_id=str(args.get("inv_id", "")))

    def _tool_parse_entropy(args):
        q = str(args.get("query", "")).strip()
        preset = str(args.get("preset", "general")).strip() or "general"
        spec = taxonomy.parse_target_spec(q)
        queries = build_osint_queries(q, preset=preset) if q else []
        plan = dict(spec.get("execution_plan") or {})
        plan["queries"] = queries
        return {
            "ok": True,
            "kind": spec["kind"],
            "is_raw_dump": spec.get("is_raw_dump", False),
            "core_entity": spec["core_entity"],
            "sf_target": spec["sf_target"],
            "resolvability": spec.get("resolvability", {}),
            "tiered_tokens": spec.get("tiered_tokens", {}),
            "execution_plan": plan,
            "qualifiers": spec["qualifiers"],
        }

    def _tool_get_portrait(args):
        inv_id = str(args.get("inv_id", "")).strip()
        if not inv_id:
            invs = load_investigations()
            if invs:
                inv_id = invs[0].get("id", "")
        return vault.build_investigation_portrait(inv_id=inv_id)

    return mcp_server.handle_mcp_request(
        payload,
        {
            "osint_search_vault": _tool_search,
            "osint_get_tree": _tool_get_tree,
            "osint_investigate": _tool_investigate,
            "osint_archive_url": _tool_archive,
            "osint_get_correlations": _tool_correlations,
            "osint_vpn_rotate": _tool_vpn_rotate,
            "osint_explain_investigation": _tool_explain,
            "osint_parse_entropy": _tool_parse_entropy,
            "osint_get_portrait": _tool_get_portrait,
        },
    )


class HubHandler(BaseHTTPRequestHandler):
    def _send_json(self, payload, status=200):
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _send_bytes(self, content, content_type, status=200, extra_headers=None):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(content)))
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(content)

    def _read_json_body(self):
        length = int(self.headers.get("Content-Length", "0"))
        if length <= 0:
            return {}
        raw = self.rfile.read(length).decode("utf-8", errors="replace")
        try:
            return json.loads(raw)
        except json.JSONDecodeError:
            return {}

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        qs = urllib.parse.parse_qs(parsed.query)

        if parsed.path == "/":
            html_bytes = INDEX_HTML_PATH.read_bytes()
            # Toujours servir la dernière UI (sinon le navigateur garde une vieille copie
            # heuristiquement et l'utilisateur ne voit « aucun changement » après un push)
            self._send_bytes(
                html_bytes,
                "text/html; charset=utf-8",
                extra_headers={"Cache-Control": "no-store, must-revalidate", "Pragma": "no-cache"},
            )
            return

        if parsed.path.startswith("/static/"):
            rel = urllib.parse.unquote(parsed.path[len("/static/"):]).lstrip("/")
            static_root = STATIC_DIR.resolve()
            try:
                target_file = (static_root / rel).resolve()
                target_file.relative_to(static_root)
            except (ValueError, OSError):
                self._send_json({"ok": False, "error": "Chemin statique interdit"}, status=403)
                return
            if not target_file.is_file():
                self._send_json({"ok": False, "error": "Ressource statique introuvable"}, status=404)
                return
            mime = _STATIC_MIME.get(target_file.suffix.lower(), "application/octet-stream")
            self._send_bytes(
                target_file.read_bytes(),
                mime,
                extra_headers={"Cache-Control": "no-store, must-revalidate", "Pragma": "no-cache"},
            )
            return

        if parsed.path == "/api/health":
            self._send_json(get_global_health())
            return

        if parsed.path == "/api/parse-target":
            q = qs.get("q", [""])[0]
            preset = qs.get("preset", ["general"])[0]
            spec = taxonomy.parse_target_spec(q)
            queries_preview = build_osint_queries(q, preset=preset) if q.strip() else []
            exec_plan = dict(spec.get("execution_plan") or {})
            exec_plan["queries"] = queries_preview
            self._send_json({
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
                    "term_expansions": learned_expansions_for_target(q),
                },
            })
            return

        # --- Spec 06 : index des termes auto-enrichi (autocomplétion + catégories du dossier) ---
        if parsed.path == "/api/terms":
            q = qs.get("q", [""])[0]
            inv_id = qs.get("inv_id", [""])[0]
            kind = qs.get("kind", [""])[0]
            if inv_id:
                res = vault.get_terms_for_inv(inv_id=inv_id)
                groups = res.get("groups") or {}
                if kind:
                    groups = {kind: groups.get(kind, [])}
                self._send_json({"ok": True, "inv_id": inv_id, "groups": groups, "total_terms": res.get("total_terms", 0)})
            else:
                self._send_json({"ok": True, "terms": vault.search_terms(q, limit=14)})
            return

        if parsed.path == "/api/activity":
            with _ACTIVITY_LOCK:
                events = list(_ACTIVITY_LOG[-40:])
            self._send_json({"ok": True, "events": events})
            return

        # --- Pont Sentinel dVPN ---
        if parsed.path == "/api/sentinel/nodes":
            free = qs.get("free", ["1"])[0]
            res = http_json(f"{SENTINEL_URL}/api/nodes?free={urllib.parse.quote(free)}", timeout=50)
            self._send_json(res["json"] or {"ok": False, "output": res.get("error", "Erreur Sentinel")})
            return

        if parsed.path == "/api/sentinel/autoconnect/status":
            res = http_json(f"{SENTINEL_URL}/api/autoconnect/status", timeout=8)
            self._send_json(res["json"] or {"running": False, "log": []})
            return

        # --- Pont SpiderFoot ---
        if parsed.path == "/api/spiderfoot/scans":
            res = http_json(f"{SPIDERFOOT_URL}/scanlist", timeout=10)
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
                self._send_json({"ok": True, "scans": scans})
            else:
                self._send_json({"ok": False, "scans": [], "error": res.get("error", "SpiderFoot indisponible")})
            return

        if parsed.path == "/api/spiderfoot/summary":
            scan_id = qs.get("id", [""])[0]
            res = http_json(f"{SPIDERFOOT_URL}/scansummary?id={urllib.parse.quote(scan_id)}&by=type", timeout=10)
            self._send_json({"ok": res["ok"], "summary": res["json"] or [], "error": res.get("error", "")})
            return

        if parsed.path == "/api/spiderfoot/live":
            scan_id = qs.get("id", [""])[0]
            limit = qs.get("limit", ["10"])[0]
            st_res = http_json(f"{SPIDERFOOT_URL}/scanstatus?id={urllib.parse.quote(scan_id)}", timeout=8)
            log_res = http_json(f"{SPIDERFOOT_URL}/scanlog?id={urllib.parse.quote(scan_id)}&limit={urllib.parse.quote(limit)}", timeout=8)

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

            self._send_json({
                "ok": st_res["ok"] or log_res["ok"],
                "scan_id": scan_id,
                "status": status_val,
                "started": started_val,
                "ended": ended_val,
                "events": events_val,
                "lines": lines,
            })
            return

        if parsed.path == "/api/spiderfoot/results":
            scan_id = qs.get("id", [""])[0]
            ev_type = qs.get("eventType", [""])[0]
            url = f"{SPIDERFOOT_URL}/scaneventresults?id={urllib.parse.quote(scan_id)}"
            if ev_type:
                url += f"&eventType={urllib.parse.quote(ev_type)}"
            res = http_json(url, timeout=15)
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
            self._send_json({"ok": res["ok"], "count": len(rows), "results": formatted, "error": res.get("error", "")})
            return

        # --- Coffre OSINT classé, Arbre Récursif, Tags, Graphe, Corrélations & Archives hors-ligne ---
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
            self._send_json(res)
            return

        if parsed.path == "/api/vault/profiles":
            inv_id = qs.get("inv_id", [""])[0]
            self._send_json(vault.get_vault_profiles(inv_id=inv_id))
            return

        if parsed.path == "/api/vault/tags":
            inv_id = qs.get("inv_id", [""])[0]
            family = qs.get("family", [""])[0]
            self._send_json(vault.get_vault_tags(inv_id=inv_id, family=family))
            return

        if parsed.path == "/api/vault/search":
            q = qs.get("q", [""])[0]
            cat = qs.get("category", ["all"])[0]
            inv_id = qs.get("inv_id", [""])[0]
            tags = qs.get("tags", [""])[0]
            res = vault.search_vault(query=q, category=cat, inv_id=inv_id, tags=tags)
            self._send_json({
                "ok": True,
                "stats": vault.get_vault_stats(),
                "categories": vault.CATEGORIES,
                "correlations": vault.get_critical_correlations(inv_id=inv_id),
                **res,
            })
            return

        if parsed.path == "/api/vault/graph":
            inv_id = qs.get("inv_id", [""])[0]
            signal_only = qs.get("signal_only", ["0"])[0] in ("1", "true", "yes")
            graph = vault.get_graph_data(inv_id=inv_id, signal_only=signal_only)
            corrs = vault.get_critical_correlations(inv_id=inv_id)
            self._send_json({"ok": True, "correlations": corrs, **graph})
            return

        if parsed.path == "/api/vault/correlations":
            inv_id = qs.get("inv_id", [""])[0]
            self._send_json({"ok": True, "correlations": vault.get_critical_correlations(inv_id=inv_id)})
            return

        if parsed.path == "/api/vault/conflicts":
            inv_id = qs.get("inv_id", [""])[0]
            self._send_json({"ok": True, "conflicts": vault.get_conflicts(inv_id=inv_id)})
            return

        if parsed.path == "/api/investigate/status":
            self._send_json({"ok": True, "status": investigate_status()})
            return

        if parsed.path == "/api/stream":
            inv_id = qs.get("inv_id", [""])[0]
            raw_last = self.headers.get("Last-Event-ID") or qs.get("last_event_id", ["0"])[0]
            http_router.handle_sse_stream(self, inv_id, last_event_id_raw=raw_last)
            return

        if parsed.path == "/api/pivot-queue":
            inv_id = qs.get("inv_id", [""])[0]
            status_f = qs.get("status", [""])[0] or None
            self._send_json({"ok": True, "items": vault.list_pivot_queue(inv_id, status=status_f)})
            return

        if parsed.path == "/api/extracted-entities":
            inv_id = qs.get("inv_id", [""])[0]
            finding_id = qs.get("finding_id", [""])[0] or None
            self._send_json({"ok": True, "items": vault.get_extracted_entities(inv_id, finding_id=finding_id)})
            return

        if parsed.path == "/api/vault/rejected":
            inv_id = qs.get("inv_id", [""])[0]
            self._send_json({"ok": True, **vault.get_rejected_items(inv_id)})
            return

        if parsed.path == "/api/vault/executed-queries":
            inv_id = qs.get("inv_id", [""])[0]
            engine = qs.get("engine", [""])[0]
            self._send_json({"ok": True, "items": vault.list_executed_queries(inv_id, engine=engine)})
            return

        if parsed.path == "/api/investigate/autopivot/status":
            inv_id = qs.get("inv_id", [""])[0]
            with _AUTOPIVOT_LOCK:
                st = _AUTOPIVOT_STATE.get(inv_id) or {"inv_id": inv_id, "running": False, "pivots": [], "findings_added": 0, "log": []}
            self._send_json({"ok": True, "status": st})
            return

        if parsed.path == "/api/settings/apikeys":
            self._send_json({"ok": True, **apikeys.get_masked_keys()})
            return

        if parsed.path == "/api/cache/stats":
            self._send_json(vault.get_call_cache_stats())
            return

        if parsed.path == "/api/archives":
            inv_id = qs.get("inv_id", [""])[0]
            res = vault.search_vault(query="", category="all", inv_id=inv_id)
            self._send_json({"ok": True, "archives": res["archives"]})
            return

        if parsed.path.startswith("/api/archives/") and parsed.path.endswith("/view"):
            parts = parsed.path.strip("/").split("/")
            arch_id = parts[2] if len(parts) >= 4 else ""
            mode = qs.get("mode", ["text"])[0]
            data = vault.get_archive_content(arch_id, mode=mode)
            if not data:
                self._send_json({"ok": False, "error": "Archive introuvable"}, status=404)
                return
            self._send_bytes(data["content"], data["content_type"])
            return

        # --- Dossiers / Investigations sauvegardées ---
        if parsed.path == "/api/investigations":
            self._send_json({"ok": True, "items": load_investigations()})
            return

        if parsed.path.startswith("/api/investigations/") and parsed.path.endswith("/portrait"):
            parts = parsed.path.strip("/").split("/")
            inv_id = parts[2] if len(parts) >= 4 else ""
            self._send_json(vault.build_investigation_portrait(inv_id=inv_id))
            return

        if parsed.path.startswith("/api/investigations/") and parsed.path.endswith("/export"):
            parts = parsed.path.strip("/").split("/")
            inv_id = parts[2] if len(parts) >= 4 else ""
            fmt = qs.get("format", ["md"])[0]
            http_router.handle_export_investigation(self, inv_id, fmt, load_investigations, vault)
            return

        self._send_json({"error": "Not found"}, status=404)

    def do_POST(self):
        parsed = urllib.parse.urlparse(self.path)
        body = self._read_json_body()

        # --- Passerelle MCP (JSON-RPC 2.0 pour Agents IA locaux) ---
        if parsed.path == "/api/mcp":
            self._send_json(dispatch_mcp(body))
            return

        # --- Lot 4 : Dispatcher unifié de micro-actions asynchrones (202 Accepted) ---
        if parsed.path == "/api/actions/dispatch":
            resp, code = dispatch_async_action(body)
            self._send_json(resp, status=code)
            return

        # --- Recherche unifiée (SearXNG + SpiderFoot + Web-Check + SOCMINT) ---
        # Une seule recherche à la fois (verrou non bloquant) : 409 + état si déjà en cours,
        # pour que l'UI affiche toujours la recherche en cours et n'en lance jamais deux.
        if parsed.path == "/api/investigate":
            target = str(body.get("target", "")).strip()
            if not target:
                self._send_json({"ok": False, "error": "Veuillez saisir une cible."}, status=400)
                return
            inv_id_req = str(body.get("inv_id", "")).strip()
            append_tokens = body.get("append_tokens")
            if not isinstance(append_tokens, list):
                append_tokens = [str(append_tokens)] if append_tokens else []
            if not _investigate_begin(target, inv_id_req):
                self._send_json({
                    "ok": False,
                    "busy": True,
                    "error": "Une recherche est déjà en cours (1 recherche max à la fois) — elle est affichée dans la page Investigation.",
                    "running": investigate_status(),
                }, status=409)
                return
            try:
                res = perform_investigation(
                    target=target,
                    name=str(body.get("name", "")).strip(),
                    run_searx=bool(body.get("run_searxng", True)),
                    run_sf=bool(body.get("run_spiderfoot", not bool(inv_id_req and append_tokens))),
                    auto_archive=bool(body.get("auto_archive", True)),
                    auto_forensics=bool(body.get("auto_forensics", True)),
                    preset=str(body.get("dork_preset", "general")),
                    categories=str(body.get("categories", "general")),
                    sf_usecase=str(body.get("sf_usecase", "passive")),
                    autopivot_depth=int(body.get("autopivot_depth", 0) if body.get("autopivot_depth") is not None else (2 if not inv_id_req else 0)),
                    inv_id=inv_id_req or None,
                    append_tokens=append_tokens,
                )
            except Exception as exc:  # la recherche ne doit jamais laisser le verrou bloqué
                res = {"ok": False, "error": f"Erreur interne pendant la recherche : {exc}"}
                _investigate_end(ok=False, error=str(exc))
                self._send_json(res, status=500)
                return
            _investigate_end(ok=bool(res.get("ok")), error=str(res.get("error", "")))
            self._send_json(res)
            return

        # --- Spec 06 : confirmation utilisateur d'un terme (fiabilisation progressive, +1 preuve) ---
        if parsed.path == "/api/terms/confirm":
            term = str(body.get("term", "")).strip()
            expansion = str(body.get("expansion", "")).strip()
            inv_id = str(body.get("inv_id", "")).strip()
            if not term:
                self._send_json({"ok": False, "error": "Paramètre 'term' requis."}, status=400)
                return
            ok = vault.learn_term(
                term,
                kind=str(body.get("kind", ""))[:40],
                label=str(body.get("label", ""))[:120],
                expansions=[expansion] if expansion else None,
                source="user_confirm",
                inv_id=inv_id,
            )
            row = vault.get_term(term)
            log_activity("terms", f"Terme confirmé par l'opérateur : '{term}' (preuve {row['evidence'] if row else 0})")
            self._send_json({"ok": ok, "term": row})
            return

        # --- Auto-Pivot récursif multi-niveaux ---
        if parsed.path == "/api/investigate/autopivot":
            inv_id = str(body.get("inv_id", "")).strip()
            if not inv_id:
                self._send_json({"ok": False, "error": "inv_id requis pour l'auto-pivot."}, status=400)
                return
            max_depth = body.get("max_depth", 2)
            max_pivots = body.get("max_pivots", 5)
            min_confidence = body.get("min_confidence", 0.55)
            self._send_json(start_autopivot(inv_id, max_depth=max_depth, max_pivots=max_pivots, min_confidence=min_confidence))
            return

        if parsed.path == "/api/investigate/autopivot/stop":
            inv_id = str(body.get("inv_id", "")).strip()
            if not inv_id:
                self._send_json({"ok": False, "error": "inv_id requis."}, status=400)
                return
            self._send_json(stop_autopivot(inv_id))
            return

        # --- LOT 7 : auto-pivot zero-key (playbook déterministe, profondeur max 3, anti-boucle) ---
        if parsed.path == "/api/pivot/zero-key":
            inv_id = str(body.get("inv_id", "")).strip()
            entity_type = str(body.get("entity_type", "type:keyword")).strip()
            entity_value = str(body.get("entity_value", "")).strip()
            if not inv_id or not entity_value:
                self._send_json({"ok": False, "error": "inv_id et entity_value requis."}, status=400)
                return
            res = run_zero_key_pivot(
                inv_id, entity_type, entity_value,
                max_depth=body.get("max_depth", 3),
                core_entity=str(body.get("target", "") or entity_value),
            )
            log_activity("pivot", f"zero_key_auto_pivot ({entity_type}={entity_value[:48]}) : {res.get('pivots_run', 0)} pivot(s), +{res.get('findings_produced', 0)} finding(s)")
            self._send_json(res)
            return

        # --- Audit passif instantané Web-Check (avec cache persistant) ---
        if parsed.path == "/api/webcheck":
            url = str(body.get("url", "")).strip()
            inv_id = str(body.get("inv_id", "")).strip() or "webcheck"
            target = str(body.get("target", "")).strip()
            force_refresh = bool(body.get("force_refresh", False))
            if not url:
                self._send_json({"ok": False, "error": "URL ou domaine requis."}, status=400)
                return
            wc = run_webcheck_cached(url, timeout=6.0, force_refresh=force_refresh)
            # LOT 3 : enrichissement keyless automatique (DoH/OTX/InternetDB/RIPEstat) en arrière-plan
            threading.Thread(target=webcheck.enrich_host_keyless, args=(url, inv_id, target or url), daemon=True).start()
            stored = 0
            if wc.get("ok"):
                wc_items = webcheck.webcheck_to_findings(wc, target=target or wc.get("host", ""))
                if wc_items:
                    stored = vault.store_findings(inv_id, target or wc.get("host", ""), wc_items)
                    if stored > 0 and inv_id and inv_id != "webcheck":
                        vault.reclassify_investigation(inv_id=inv_id)
            self._send_json({"ok": wc.get("ok", False), "webcheck": wc, "stored_findings": stored})
            return

        # --- Purge optionnelle du cache d'appels externes ---
        if parsed.path == "/api/cache/clear":
            eng = str(body.get("engine", "")).strip()
            res = vault.clear_call_cache(engine=eng)
            log_activity("cache", f"Cache d'appels vidé ({eng or 'tous moteurs'}) : {res.get('deleted', 0)} entrée(s)")
            self._send_json(res)
            return

        # --- Fusion de deux nœuds dans le graphe ---
        if parsed.path == "/api/vault/merge":
            keep_id = str(body.get("keep_id", "")).strip()
            merge_id = str(body.get("merge_id", "")).strip()
            self._send_json(vault.merge_findings(keep_id, merge_id))
            return

        # --- V2.6 : Arbitrage humain des contradictions CONFLICTS_WITH ---
        if parsed.path == "/api/vault/conflict/resolve":
            inv_id = str(body.get("inv_id", "")).strip()
            src_id = str(body.get("src_id", "")).strip()
            dst_id = str(body.get("dst_id", "")).strip()
            action = str(body.get("action", "confirm_homonym")).strip()
            res = vault.resolve_conflict(inv_id, src_id, dst_id, action=action)
            if res.get("ok"):
                log_activity("conflict", f"Arbitrage humain ({action}) sur {src_id} ↔ {dst_id}")
            self._send_json(res, status=200 if res.get("ok") else 400)
            return

        # --- Spec 06 §7.2 : Validation / Rejet d'hypothèse de sous-profil probabiliste ---
        if parsed.path == "/api/vault/profiles/confirm":
            inv_id = str(body.get("inv_id", "")).strip()
            finding_id = str(body.get("finding_id", "")).strip()
            profile_path = str(body.get("profile_path", "")).strip()
            action = str(body.get("action", "confirm")).strip()
            res = vault.confirm_profile_hypothesis(inv_id, finding_id, profile_path, action=action)
            if res.get("ok"):
                log_activity("profiles", f"Hypothèse sous-profil ({action}) : {finding_id} -> {profile_path}")
            self._send_json(res, status=200 if res.get("ok") else 400)
            return

        # --- V2.1 / V2.4 : Enrichissement manuel Deep Web gratuit ---
        if parsed.path == "/api/deep/enrich":
            source_type = str(body.get("source", "all")).strip().lower()
            query = str(body.get("query", "")).strip()
            inv_id = str(body.get("inv_id", "manual")).strip()
            target = str(body.get("target", query)).strip()
            force_refresh = bool(body.get("force_refresh", False))
            if not query:
                self._send_json({"ok": False, "error": "Paramètre 'query' requis."}, status=400)
                return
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
                run_deep_sources_async(spec, inv_id, [])
                res = {"ok": True, "async": True, "message": f"Enrichissement Deep Web lancé en arrière-plan pour '{query}'."}
            self._send_json(res)
            return

        # --- V2.2 : Recherche Dark Web (Mode Passif Ahmia par défaut + Mode Actif .onion opt-in) ---
        if parsed.path == "/api/darkweb/search":
            query = str(body.get("query", "")).strip()
            onion_url = str(body.get("onion_url", "")).strip()
            inv_id = str(body.get("inv_id", "")).strip()
            target = str(body.get("target", query or onion_url)).strip()
            allow_onion_fetch = bool(body.get("allow_onion_fetch", False))
            force_refresh = bool(body.get("force_refresh", False))
            if onion_url:
                health = get_global_health()
                vpn_ip = health["services"]["sentinel"]["public_ip"].get("ip", "Tor-over-VPN")
                res = darkweb.fetch_onion_active(
                    onion_url, inv_id=inv_id, target=target, allow_onion_fetch=allow_onion_fetch, vpn_ip=vpn_ip
                )
                log_activity("darkweb", f"Fetch .onion actif ({'OK' if res.get('ok') else 'BLOQUÉ'}) : {onion_url[:64]}")
                self._send_json(res, status=200 if res.get("ok") else 400)
                return
            if not query:
                self._send_json({"ok": False, "error": "Paramètre 'query' ou 'onion_url' requis."}, status=400)
                return
            # LOT 2 : micro-service darkweb autonome d'abord (zéro clé API), repli Ahmia local
            res = darkweb.search_darkweb_service(
                query, inv_id=inv_id, target=target, force_refresh=force_refresh,
                sse_publish=(lambda i, e, d: sse_bus.publish(i, e, d)) if inv_id else None,
            )
            if res is None:
                res = darkweb.search_ahmia_passive(
                    query, inv_id=inv_id, target=target, force_refresh=force_refresh,
                    fallback_searxng_fn=lambda q_fb: searxng_search(q_fb, categories="general"),
                )
            log_activity(
                "darkweb",
                f"Recherche Dark Web ({res.get('engine', 'ahmia')}) pour '{query}' : {len(res.get('results') or [])} résultat(s)"
                + (f" — {res['warning']}" if res.get("warning") else ""),
            )
            self._send_json(res)
            return

        # --- Recalcul / Reclassification multi-axes & clusters d'identités ---
        if parsed.path == "/api/vault/reclassify":
            inv_id = str(body.get("inv_id", "")).strip()
            res = vault.reclassify_investigation(inv_id=inv_id)
            log_activity("taxonomy", f"Reclassification multi-axes ({inv_id or 'global'}) -> {res.get('reclassified', 0)} découverte(s)")
            self._send_json(res)
            return

        # --- LOT 6 : Snapshot SingleFile (gzip + SHA-256) via renderer, forensics & Coffre ---
        if parsed.path == "/api/archive/snapshot":
            url = str(body.get("url", "")).strip()
            inv_id = str(body.get("inv_id", "")).strip() or "snapshot"
            target = str(body.get("target", "") or url).strip()
            use_tor = bool(body.get("use_tor", False))
            if not url:
                self._send_json({"ok": False, "error": "Paramètre 'url' requis."}, status=400)
                return
            snap = http_json(f"{RENDERER_URL}/snapshot", method="POST", data={"url": url, "use_tor": use_tor}, timeout=90)
            if not snap.get("ok") or not isinstance(snap.get("json"), dict) or not snap["json"].get("ok"):
                self._send_json({"ok": False, "error": "Snapshot renderer indisponible.", "detail": snap.get("json") or snap.get("error", "")}, status=502)
                return
            meta = snap["json"]
            insp = http_json(f"{FORENSICS_URL}/inspect-local", method="POST", data={"path": meta.get("path", "")}, timeout=30)
            forensics_meta = insp.get("json") if insp.get("ok") and isinstance(insp.get("json"), dict) else {}
            health = get_global_health()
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
            log_activity("snapshot", f"Snapshot SingleFile {url} -> sha256={str(meta.get('sha256'))[:16]}… (+{stored['findings_added']} au Coffre)")
            self._send_json({"ok": True, "snapshot": meta, "forensics": forensics_meta, **stored})
            return

        # --- Vérification cryptographique d'une archive (ou de toutes les archives) ---
        if parsed.path == "/api/archives/verify-all":
            inv_id = str(body.get("inv_id", "")).strip()
            res = vault.verify_all_archives(inv_id=inv_id)
            log_activity("integrity", f"Audit HMAC en lot : {res['valid']}/{res['total']} archive(s) intègre(s)")
            self._send_json(res)
            return

        if parsed.path.startswith("/api/archives/") and parsed.path.endswith("/verify"):
            parts = parsed.path.strip("/").split("/")
            arch_id = parts[2] if len(parts) >= 4 else ""
            res = vault.verify_archive(arch_id)
            log_activity("integrity", f"Vérification archive {arch_id} -> {'OK' if res.get('valid') else 'ALERTE'}")
            self._send_json(res)
            return

        # --- Lookup SOCMINT direct (Maigret / Holehe :8091) ---
        if parsed.path == "/api/socmint/lookup":
            target = str(body.get("target", "")).strip()
            mode = str(body.get("mode", "auto")).strip().lower()
            inv_id = str(body.get("inv_id", "")).strip()
            self._send_json(run_socmint_sync(target, mode=mode, inv_id=inv_id))
            return

        # --- LOT 4 : callback streaming socmint-worker (hits énumération keyless, temps réel) ---
        if parsed.path == "/api/socmint/callback":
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
            log_activity("socmint", f"Callback énumération keyless : {ingest['ingested']} hit(s) (+{ingest['stored']} au Coffre)")
            self._send_json({"ok": True, **ingest})
            return

        # --- Gestionnaire centralisé de clés API + synchro SpiderFoot ---
        if parsed.path == "/api/settings/apikeys":
            saved = apikeys.save_keys(body)
            sf_sync = apikeys.sync_keys_to_spiderfoot(SPIDERFOOT_URL, http_json)
            saved["spiderfoot_sync"] = sf_sync
            self._send_json(saved)
            return

        # --- Analyse Forensics / EXIF / OCR d'un document (:8093) ---
        if parsed.path == "/api/forensics/inspect":
            url = str(body.get("url", "")).strip()
            inv_id = str(body.get("inv_id", "")).strip()
            target = str(body.get("target", "")).strip()
            self._send_json(run_forensics_inspect(url, inv_id=inv_id, target=target))
            return

        # --- Symbiose : Import & classement automatique des résultats SpiderFoot dans le Coffre ---
        if parsed.path == "/api/vault/sync-spiderfoot":
            scan_id = str(body.get("scan_id", "")).strip()
            inv_id = str(body.get("inv_id", "")).strip() or scan_id
            target = str(body.get("target", "")).strip() or scan_id
            res = http_json(f"{SPIDERFOOT_URL}/scaneventresults?id={urllib.parse.quote(scan_id)}", timeout=20)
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
            self._send_json({"ok": True, "synced": inserted, "total_events": len(rows), "stats": vault.get_vault_stats()})
            return

        # --- Archivage hors-ligne d'une URL (ou lot d'URLs) via le tunnel VPN ---
        if parsed.path == "/api/archive":
            url = str(body.get("url", "")).strip()
            title = str(body.get("title", "")).strip()
            inv_id = str(body.get("inv_id", "")).strip()
            target = str(body.get("target", "")).strip()
            send_ab = bool(body.get("send_to_archivebox", True))
            visual_capture = bool(body.get("visual_capture", False))
            health = get_global_health()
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
            self._send_json(res)
            return

        if parsed.path == "/api/archive/batch":
            urls_items = body.get("urls") or []
            inv_id = str(body.get("inv_id", "")).strip()
            target = str(body.get("target", "")).strip()
            health = get_global_health()
            vpn_ip = health["services"]["sentinel"]["public_ip"].get("ip", "Inconnue")
            vault.archive_batch_async(urls_items, inv_id=inv_id, target=target, vpn_ip=vpn_ip)
            self._send_json({"ok": True, "queued": min(len(urls_items), 10)})
            return

        # --- Pont Sentinel dVPN ---
        if parsed.path == "/api/sentinel/autoconnect":
            res = http_json(f"{SENTINEL_URL}/api/autoconnect", method="POST", data=body, timeout=15)
            self._send_json(res["json"] or {"ok": False, "message": res.get("error", "Erreur auto-connexion")})
            return

        if parsed.path == "/api/sentinel/connect":
            res = http_json(f"{SENTINEL_URL}/api/connect", method="POST", data=body, timeout=35)
            self._send_json(res["json"] or {"ok": False, "output": res.get("error", "Erreur connexion Sentinel")})
            return

        if parsed.path == "/api/sentinel/disconnect":
            res = http_json(f"{SENTINEL_URL}/api/disconnect", method="POST", data={}, timeout=25)
            self._send_json(res["json"] or {"ok": False, "output": res.get("error", "Erreur déconnexion Sentinel")})
            return

        if parsed.path == "/api/sentinel/killswitch":
            res = http_json(f"{SENTINEL_URL}/api/killswitch", method="POST", data=body, timeout=10)
            self._send_json(res["json"] or {"ok": False, "error": res.get("error", "Erreur Kill Switch")})
            return

        # --- Pont SpiderFoot ---
        if parsed.path == "/api/spiderfoot/stop":
            scan_id = str(body.get("id", "")).strip()
            if not scan_id:
                self._send_json({"ok": False, "message": "Aucun ID de scan fourni."}, status=400)
                return
            res = http_request(
                f"{SPIDERFOOT_URL}/stopscan?id={urllib.parse.quote(scan_id)}",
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
                    msg = _clean_sf_error(raw_err)
                # Si le scan est déjà en ABORT-REQUESTED / ABORTED / FINISHED, informer clairement
                if any(k in msg.upper() for k in ("ABORT-REQUESTED", "ALREADY ABORTED", "ALREADY FINISHED")):
                    self._send_json({"ok": True, "already_stopped": True, "message": msg})
                    return
            self._send_json({"ok": res["ok"], "message": msg})
            return

        if parsed.path == "/api/spiderfoot/autoconfig-searxng":
            self._send_json(sf_auto_configure_searxng())
            return

        # --- Notes & suppression d'investigations ---
        if parsed.path == "/api/investigations/notes":
            inv_id = str(body.get("id", ""))
            notes = str(body.get("notes", ""))
            items = load_investigations()
            for item in items:
                if item.get("id") == inv_id:
                    item["notes"] = notes
                    save_investigations(items)
                    self._send_json({"ok": True})
                    return
            self._send_json({"ok": False, "error": "Dossier introuvable"}, status=404)
            return

        if parsed.path == "/api/investigations/delete":
            inv_id = str(body.get("id", ""))
            items = [i for i in load_investigations() if i.get("id") != inv_id]
            save_investigations(items)
            self._send_json({"ok": True})
            return

        self._send_json({"error": "Not found"}, status=404)

    def log_message(self, fmt, *args):
        print(f"[osint-hub] {self.address_string()} - {fmt % args}", flush=True)


if __name__ == "__main__":
    def _handle_sigterm(signum, frame):
        print("[osint-hub] Arrêt propre (SIGTERM).", flush=True)
        sys.exit(0)

    signal.signal(signal.SIGTERM, _handle_sigterm)
    signal.signal(signal.SIGINT, _handle_sigterm)

    DATA_DIR.mkdir(parents=True, exist_ok=True)
    vault.init_db()
    server = ThreadingHTTPServer(("0.0.0.0", HUB_PORT), HubHandler)
    print(f"[osint-hub] Command Center listening on 0.0.0.0:{HUB_PORT}", flush=True)
    server.serve_forever()
