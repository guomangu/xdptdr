#!/usr/bin/env python3
"""
OSINT Command Center (Hub) — Port 8090
Pont central entre Sentinel dVPN (:3845), SpiderFoot (:5001), SearXNG (:8080) et Portainer (:9000).
Bibliothèque standard Python uniquement (zéro dépendance externe).
"""

import hashlib
import ipaddress
import json
import os
import re
import secrets
import signal
import stat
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
import error_privacy
import export_service
import http_router
import investigation_service
import keyless_cache
import mcp_server
import pivot_playbooks
import raw_extractor
import sse_bus
import taxonomy
import tree_engine
import vault
import webcheck
from common import url_security
from enrichment_jobs import EnrichmentJobRegistry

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
_SEARXNG_ENGINE_CONFIG_LOCK = threading.Lock()
_SEARXNG_ENGINE_CONFIG_CACHE_TTL = 10.0
_SEARXNG_ENGINE_CONFIG_CACHE = {"url": "", "expires_at": 0.0, "engines": None}
# Capability éphémère, limitée au processus, pour les callbacks SOCMINT internes.
SOCMINT_CALLBACK_TOKEN = secrets.token_urlsafe(32)


def _socmint_callback_endpoint_is_local():
    """Only send the callback capability to the expected loopback worker."""
    try:
        parts = urllib.parse.urlsplit(SOCMINT_URL)
        host_ip = ipaddress.ip_address(parts.hostname or "")
        expected_port = int(os.environ.get("SOCMINT_PORT", "8091"))
        return (
            parts.scheme.lower() == "http"
            and parts.username is None
            and parts.password is None
            and host_ip.is_loopback
            and (parts.port or 80) == expected_port
            and parts.path in ("", "/")
            and not parts.query
            and not parts.fragment
        )
    except (ValueError, TypeError):
        return False


_SOCMINT_CALLBACK_ENABLED = _socmint_callback_endpoint_is_local()

# Une seule recherche (/api/investigate) à la fois, avec état exposé pour que l'UI
# puisse toujours ré-afficher une recherche en cours (même après rechargement de page).
_INVESTIGATE_LOCK = threading.Lock()
_INVESTIGATE_STATE = {
    "running": False,
    "target": "",
    "inv_id": "",
    "started_at": "",
    "finished_at": "",
    "ok": None,
    "error": "",
    "enrichment_job_id": "",
}
_ENRICHMENT_JOB_REGISTRY = EnrichmentJobRegistry()

# Lot 4 : Pool dédié aux micro-actions asynchrones (distinct de _INVESTIGATE_LOCK -> jamais 409 busy)
_ACTION_POOL = ThreadPoolExecutor(max_workers=4, thread_name_prefix="osint-act")
_INFLIGHT_LOCK = threading.Lock()
_INFLIGHT_ACTIONS = set()
_ORCID_OAUTH_LOCK = threading.Lock()
_ORCID_OAUTH_TOKEN = ""
_ORCID_OAUTH_EXPIRES_AT = 0.0
_ORCID_OAUTH_CLIENT_ID = ""
_SUPPORTED_ACTIONS = frozenset({
    "pivot_entity", "archive_url", "enrich_deep", "webcheck",
    "socmint", "forensics", "triage_set", "triage_reject_source",
    "confirm_term", "reject_term", "unreject_term",
})


def reset_searxng_engine_config_cache():
    """Vide le cache process-local de disponibilité SearXNG (utile aussi pour les tests)."""
    with _SEARXNG_ENGINE_CONFIG_LOCK:
        _SEARXNG_ENGINE_CONFIG_CACHE.update({"url": "", "expires_at": 0.0, "engines": None})


def _configured_searxng_engines(force_refresh=False):
    """Charge les noms et états actifs depuis le endpoint local `/config`.

    La réponse ne contient pas les clés des moteurs. Un moteur n'est considéré
    sélectionnable que si SearXNG l'a chargé et expose `enabled: true`.
    """
    now = time.monotonic()
    with _SEARXNG_ENGINE_CONFIG_LOCK:
        cache = _SEARXNG_ENGINE_CONFIG_CACHE
        if (
            not force_refresh
            and cache.get("url") == SEARXNG_URL
            and cache.get("engines") is not None
            and now < cache.get("expires_at", 0.0)
        ):
            return dict(cache["engines"]), ""

        try:
            response = http_json(
                f"{SEARXNG_URL.rstrip('/')}/config",
                headers={"X-Forwarded-For": "127.0.0.1", "X-Real-IP": "127.0.0.1"},
                timeout=5,
            )
        except Exception:
            response = None
        payload = response.get("json") if isinstance(response, dict) and response.get("ok") else None
        entries = payload.get("engines") if isinstance(payload, dict) else None
        if not isinstance(entries, list):
            # Ne pas mettre en cache une erreur de configuration : la prochaine
            # requête pourra reprendre après le démarrage/rétablissement SearXNG.
            return None, "Impossible de vérifier les moteurs actifs dans SearXNG (/config indisponible)."

        configured = {}
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            name = entry.get("name")
            if isinstance(name, str) and name.strip():
                configured[name.strip()] = entry.get("enabled") is True
        _SEARXNG_ENGINE_CONFIG_CACHE.update({
            "url": SEARXNG_URL,
            "expires_at": now + _SEARXNG_ENGINE_CONFIG_CACHE_TTL,
            "engines": configured,
        })
        return dict(configured), ""


def searxng_engine_selection_error(engine_names, force_refresh=False):
    """Retourne une erreur sans secret si un moteur demandé n'est pas actif.

    Cette prévalidation empêche SearXNG de remplacer une sélection composée
    uniquement de moteurs inactifs par les moteurs de catégorie `general`.
    """
    try:
        selected = investigation_service.validate_searxng_engines(engine_names)
    except ValueError as exc:
        return str(exc)
    if not selected:
        return None
    configured, error = _configured_searxng_engines(force_refresh=force_refresh)
    if error:
        return error
    inactive = [name for name in selected if configured.get(name) is not True]
    if inactive:
        return "Moteur(s) SearXNG absent(s) ou inactif(s): " + ", ".join(inactive)
    return None


def filter_searxng_results_for_engines(results, engine_names):
    """Garde seulement les résultats attribués à des moteurs explicitement sélectionnés.

    Les résultats sans provenance ou agrégés depuis un moteur supplémentaire sont
    rejetés, car leur attribution stricte ne peut pas être prouvée.
    """
    allowed = set(engine_names or [])
    kept, rejected = [], 0
    for item in results if isinstance(results, list) else []:
        if not isinstance(item, dict):
            rejected += 1
            continue
        names = item.get("engines") or []
        if isinstance(names, str):
            names = [name.strip() for name in names.split(",") if name.strip()]
        elif not isinstance(names, (list, tuple, set)):
            names = []
        else:
            names = list(names)
        if item.get("engine"):
            names.append(item["engine"])
        sources = {str(name).strip() for name in names if str(name).strip()}
        if not sources or not sources.issubset(allowed):
            rejected += 1
            continue
        kept.append(item)
    return kept, rejected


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
                sx = searxng_search(q, categories="general", inv_id=inv_id)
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
            pivot_failure_id = ""
            result = exec_res
            if not exec_res.get("ok") and not exec_res.get("skipped"):
                pivot_failure_id = error_privacy.log_internal_error(
                    "http", "POST", "api.investigations", "PivotPlaybookFailure"
                )
                result = {
                    key: value for key, value in exec_res.items()
                    if key != "errors"
                }
                result["errors"] = [error_privacy.GENERIC_INTERNAL_ERROR]
                result["correlation_id"] = pivot_failure_id
            if piv_id:
                vault.update_pivot_status(
                    piv_id,
                    "done" if exec_res.get("ok") else ("skipped" if exec_res.get("skipped") else "error"),
                    connectors_run=exec_res.get("connectors_run", []),
                    findings_produced=exec_res.get("findings_produced", 0),
                    error_msg=f"{error_privacy.GENERIC_INTERNAL_ERROR} Corrélation : {pivot_failure_id}" if pivot_failure_id else "",
                )
            pivot_event = {
                "queue_pending": len(vault.list_pivot_queue(inv_id, status="pending")),
                "queue_done": len(vault.list_pivot_queue(inv_id, status="done")),
                "findings_added": exec_res.get("findings_produced", 0),
                "client_seq": client_seq,
            }
            if pivot_failure_id:
                pivot_event.update({
                    "error": error_privacy.GENERIC_INTERNAL_ERROR,
                    "correlation_id": pivot_failure_id,
                })
            else:
                pivot_event.update({
                    "inv_id": inv_id,
                    "current_entity": plan["entity_raw"],
                })
            sse_bus.publish(inv_id, "pivot.progress", pivot_event)
            if exec_res.get("findings_produced", 0) > 0:
                sse_bus.publish(inv_id, "tree.invalidated", {"inv_id": inv_id, "stats": {"pivot_added": exec_res["findings_produced"]}, "client_seq": client_seq})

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
        correlation_id = error_privacy.log_internal_error(
            "http", "POST", "api.investigations", exc
        )
        sse_bus.publish(inv_id, "action.ack", {
            "job_id": job_id, "action": action, "target_id": target_id,
            "client_seq": client_seq, "state": "error",
            "error": error_privacy.GENERIC_INTERNAL_ERROR,
            "correlation_id": correlation_id,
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
        state = dict(_INVESTIGATE_STATE)

    # Keep the legacy status endpoint useful for a page reloaded while the
    # blocking investigate POST is still running. Once that POST returns, the
    # tracked workers may outlive it, so retain the opaque token until the
    # registry reports a terminal or missing job.
    job_id = state.pop("enrichment_job_id", "")
    if not job_id:
        return state
    try:
        projection = _ENRICHMENT_JOB_REGISTRY.get(job_id)
    except Exception:
        projection = None
    if not projection or projection.get("tracked_enrichment_status") not in {"pending", "running"}:
        with _INV_LOCK:
            if _INVESTIGATE_STATE.get("enrichment_job_id") == job_id:
                _INVESTIGATE_STATE["enrichment_job_id"] = ""
        return state

    with _INV_LOCK:
        # A newer single-flight investigation may have replaced this token
        # between the snapshot and registry lookup. Never return the old one.
        if _INVESTIGATE_STATE.get("enrichment_job_id") == job_id:
            state["enrichment_job_id"] = job_id
    return state


def set_investigate_enrichment_job(job_id):
    """Attach only the opaque active enrichment token to legacy status."""
    if not isinstance(job_id, str) or not job_id:
        return False
    try:
        projection = _ENRICHMENT_JOB_REGISTRY.get(job_id)
    except Exception:
        projection = None
    if not projection or projection.get("tracked_enrichment_status") not in {"pending", "running"}:
        return False
    with _INV_LOCK:
        if not _INVESTIGATE_STATE.get("running"):
            return False
        _INVESTIGATE_STATE["enrichment_job_id"] = job_id
    return True


def create_enrichment_job():
    return _ENRICHMENT_JOB_REGISTRY.create()


def enrichment_job_status(job_id):
    return _ENRICHMENT_JOB_REGISTRY.get(job_id)


def seal_enrichment_job(job_id, *, failed=False):
    return _ENRICHMENT_JOB_REGISTRY.seal(job_id, failed=failed)


def set_enrichment_job_monitors(job_id, *, spiderfoot_requested=False, autopivot_requested=False):
    return _ENRICHMENT_JOB_REGISTRY.set_monitors(
        job_id,
        spiderfoot_requested=spiderfoot_requested,
        autopivot_requested=autopivot_requested,
    )


def _track_enrichment_callback(job_id, task_name):
    """Register a real child-worker lifecycle and return an idempotent final callback."""
    if not job_id:
        return None
    registry = _ENRICHMENT_JOB_REGISTRY
    if not registry.register_and_start(job_id, task_name):
        return None
    callback_lock = threading.Lock()
    finished = False

    def finish(*, failed=False):
        nonlocal finished
        with callback_lock:
            if finished:
                return False
            finished = True
        return registry.finish(job_id, task_name, failed=failed)

    return finish


def _start_tracked_background(job_id, task_name, target, args=()):
    """Run one worker and mark its real return, never merely its thread scheduling."""
    finish = _track_enrichment_callback(job_id, task_name) if job_id else None
    if job_id and finish is None:
        return False

    def worker():
        failed = False
        try:
            result = target(*args)
            failed = isinstance(result, dict) and result.get("ok") is False
        except Exception:
            failed = True
        finally:
            if finish:
                finish(failed=failed)

    try:
        threading.Thread(target=worker, daemon=True).start()
    except Exception:
        if finish:
            finish(failed=True)
        return False
    return True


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
            "enrichment_job_id": "",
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
# Profil de démarrage de la stack (light = cœur léger ; full = + SpiderFoot/ArchiveBox/Portainer)
# Passé par compose.yml au conteneur hub : permet à l'UI de ne PAS compter comme erreur
# les services lourds volontairement arrêtés en profil light (pastille « Stack x/3 »).
STACK_PROFILE = os.environ.get("STACK_PROFILE", "light").strip().lower() or "light"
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


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_NO_REDIRECT_OPENER = urllib.request.build_opener(
    urllib.request.ProxyHandler({}),
    _NoRedirectHandler(),
)


def http_request(url, method="GET", data=None, headers=None, timeout=12, follow_redirects=True):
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
        opener = _DIRECT_OPENER if follow_redirects else _NO_REDIRECT_OPENER
        with opener.open(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return {"ok": True, "status": resp.status, "text": raw}
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace") if exc.fp else str(exc)
        return {"ok": False, "status": exc.code, "text": raw, "error": f"HTTP {exc.code}"}
    except Exception as exc:
        return {"ok": False, "status": 0, "text": "", "error": str(exc)}


def http_json(url, method="GET", data=None, headers=None, timeout=12, follow_redirects=True):
    res = http_request(url, method=method, data=data, headers=headers, timeout=timeout, follow_redirects=follow_redirects)
    if res["ok"]:
        try:
            res["json"] = json.loads(res["text"]) if res["text"] else {}
        except json.JSONDecodeError:
            res["json"] = None
    else:
        res["json"] = None
    return res


def load_investigations_result():
    """Return ``(items, ok)`` for callers that must distinguish empty from unreadable.

    A missing file is a normal empty state. An existing file that cannot be read,
    parsed, or has an invalid top-level shape is a storage error. This deliberately
    exposes no path or exception detail to the caller.
    """
    try:
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        try:
            file_stat = INVESTIGATIONS_FILE.lstat()
        except FileNotFoundError:
            return [], True

        # lstat rejects symlinks (including dangling ones) and other non-regular files.
        if not stat.S_ISREG(file_stat.st_mode):
            return [], False
        items = json.loads(INVESTIGATIONS_FILE.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError):
        return [], False

    if not isinstance(items, list) or any(not isinstance(item, dict) for item in items):
        return [], False
    return items, True


def load_investigations():
    # Keep the legacy list-returning contract for existing in-process callers.
    items, _ok = load_investigations_result()
    return items


def save_investigations(items):
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    tmp_file = INVESTIGATIONS_FILE.with_suffix(".json.tmp")
    with _INV_LOCK:
        tmp_file.write_text(
            json.dumps(items, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        os.replace(tmp_file, INVESTIGATIONS_FILE)


def _upsert_investigation(inv):
    """Insère ou remplace (même id) un dossier dans investigations.json — jamais de doublon."""
    items = load_investigations()
    for i, it in enumerate(items):
        if isinstance(it, dict) and it.get("id") == (inv or {}).get("id"):
            items[i] = inv
            save_investigations(items[:100])
            return
    items.insert(0, inv)
    save_investigations(items[:100])


def save_investigation_now(target="", inv_id="", name=""):
    """
    Sauvegarde un dossier À LA VOLÉE (bouton « Sauvegarder le dossier » pendant une
    recherche) : réutilise le dossier courant si inv_id existe, sinon en crée un
    immédiatement afin de pouvoir reprendre la recherche plus tard.
    """
    target = str(target or "").strip()
    inv_id = str(inv_id or "").strip()
    name = str(name or "").strip()
    if not target:
        st = investigate_status()
        if st.get("running"):
            target = str(st.get("target") or "")
            inv_id = inv_id or str(st.get("inv_id") or "")
    items = load_investigations()
    if inv_id:
        for it in items:
            if isinstance(it, dict) and it.get("id") == inv_id:
                it["updated_at"] = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
                it["saved_now"] = True
                if target and not it.get("target"):
                    it["target"] = target
                save_investigations(items[:100])
                return {"ok": True, "created": False, "investigation": it}
    new_id = inv_id or uuid.uuid4().hex[:12]
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    inv = {
        "id": new_id,
        "name": name or (f"OSINT - {target}" if target else "Sauvegarde de recherche en cours"),
        "target": target,
        "target_type": detect_target_type(target) if target else "keyword",
        "created_at": now,
        "updated_at": now,
        "saved_now": True,
        "searxng_queries": [],
        "searxng_count": 0,
        "searxng_results": [],
        "entities": {},
        "notes": "",
    }
    _upsert_investigation(inv)
    if target:
        try:
            vault.store_findings(new_id, target, [])  # crée le nœud racine du dossier
        except Exception:
            pass
    log_activity("investigate", f"Dossier #{new_id} sauvegardé à la volée ('{target or 'recherche en cours'}') — reprenable plus tard.")
    return {"ok": True, "created": True, "investigation": inv}


def detect_target_type(target):
    return taxonomy.parse_target_spec(target)["kind"]


def _format_qualifier_clause(qualifiers, max_items=4):
    return investigation_service.format_qualifier_clause(qualifiers, max_items=max_items)


def build_osint_queries(target, preset="general"):
    return investigation_service.build_osint_queries(target, preset=preset)


def extract_entities(results):
    return investigation_service.extract_entities(results)


def run_webcheck_cached(url, timeout=6.0, force_refresh=False, inv_id=""):
    """Exécute Web-Check avec cache persistant SQLite par hôte pour éviter les appels redondants."""
    host = taxonomy.extract_host(url) or str(url).strip().lower()
    if not force_refresh and host:
        cached = vault.get_cached_call("webcheck", host, inv_id=inv_id or None)
        if cached is not None:
            log_activity("cache", f"[CACHE] webcheck '{host}' réutilisé (appel économisé)")
            return cached
    wc = webcheck.run_webcheck(url, timeout=timeout)
    if wc.get("ok") and host:
        vault.put_cached_call("webcheck", wc, len((wc.get("tls") or {}).get("san") or []), host, inv_id=inv_id or None)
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


def searxng_search(
    query,
    categories="general",
    engines="",
    force_refresh=False,
    _allow_rotate=True,
    inv_id="",
    allow_vpn_rotate=True,
):
    global _SEARX_EMPTY_STREAK
    selected_engines = []
    if engines:
        raw_engines = (
            [part.strip() for part in engines.split(",")]
            if isinstance(engines, str)
            else list(engines) if isinstance(engines, (list, tuple)) else None
        )
        try:
            if raw_engines is None or not raw_engines:
                raise ValueError("searxng_engines doit contenir au moins un moteur lorsqu'il est explicite.")
            selected_engines = investigation_service.validate_searxng_engines(raw_engines)
        except (TypeError, ValueError) as exc:
            return {"ok": False, "query": query, "results": [], "error": str(exc)}

        selection_error = searxng_engine_selection_error(selected_engines)
        if selection_error:
            return {
                "ok": False,
                "query": query,
                "results": [],
                "error": selection_error,
                "selection_error": selection_error,
            }
        engines = investigation_service.format_searxng_engines(selected_engines)

    if not force_refresh:
        cached = vault.get_cached_call("searxng", query, categories, engines, inv_id=inv_id or None)
        if cached is not None:
            if selected_engines:
                filtered, rejected = filter_searxng_results_for_engines(
                    cached.get("results"), selected_engines,
                )
                if rejected:
                    # Les anciennes entrées peuvent contenir un fallback général
                    # sous une clé de sélection. Ne les expose pas : traite-les
                    # comme un cache miss et exécute uniquement la sélection validée.
                    cached = None
                else:
                    cached = dict(cached)
                    cached["results"] = filtered
                    cached["count"] = len(filtered)
            if cached is not None:
                log_activity("cache", f"[CACHE] searxng '{query[:60]}' -> {cached.get('count', 0)} résultat(s) (0 ms)")
                return cached

    params = {"q": query, "format": "json"}
    if categories and not engines:
        params["categories"] = categories
    if engines:
        params["engines"] = engines
    url = f"{SEARXNG_URL}/search?{urllib.parse.urlencode(params)}"
    res = http_json(
        url,
        headers={"X-Forwarded-For": "127.0.0.1", "X-Real-IP": "127.0.0.1"},
        timeout=20,
    )

    if not res["ok"] or not isinstance(res["json"], dict):
        if allow_vpn_rotate and _allow_rotate and res.get("status") in (429, 503):
            if _maybe_rotate_vpn_on_saturation(f"HTTP {res.get('status')} SearXNG"):
                return searxng_search(
                    query,
                    categories=categories,
                    engines=engines,
                    force_refresh=force_refresh,
                    _allow_rotate=False,
                    inv_id=inv_id,
                    allow_vpn_rotate=allow_vpn_rotate,
                )
        return {
            "ok": False,
            "query": query,
            "results": [],
            "error": res.get("error") or "Réponse SearXNG invalide (vérifiez le tunnel Sentinel dVPN).",
        }

    items = res["json"].get("results", [])
    selection_error = ""
    rejected_results = 0
    if selected_engines:
        items, rejected_results = filter_searxng_results_for_engines(items, selected_engines)
        if rejected_results:
            selection_error = (
                f"SearXNG a renvoyé {rejected_results} résultat(s) sans provenance autorisée; ils ont été écartés."
            )
    unresponsive = res["json"].get("unresponsive_engines", [])

    if _is_searx_saturated(res, items, unresponsive):
        if allow_vpn_rotate:
            _SEARX_EMPTY_STREAK += 1
        else:
            _SEARX_EMPTY_STREAK = 0
        if allow_vpn_rotate and _allow_rotate and _maybe_rotate_vpn_on_saturation("HTTP 429/CAPTCHA moteurs SearXNG"):
            return searxng_search(
                query,
                categories=categories,
                engines=engines,
                force_refresh=force_refresh,
                _allow_rotate=False,
                inv_id=inv_id,
                allow_vpn_rotate=allow_vpn_rotate,
            )
    elif len(items) == 0:
        if allow_vpn_rotate:
            _SEARX_EMPTY_STREAK += 1
        else:
            _SEARX_EMPTY_STREAK = 0
        if allow_vpn_rotate and _allow_rotate and _SEARX_EMPTY_STREAK >= 2:
            _SEARX_EMPTY_STREAK = 0
            if _maybe_rotate_vpn_on_saturation("2 requêtes SearXNG vides consécutives"):
                return searxng_search(
                    query,
                    categories=categories,
                    engines=engines,
                    force_refresh=force_refresh,
                    _allow_rotate=False,
                    inv_id=inv_id,
                    allow_vpn_rotate=allow_vpn_rotate,
                )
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
    if selection_error:
        result["selection_error"] = selection_error
    if cleaned or selection_error:
        vault.put_cached_call("searxng", result, len(cleaned), query, categories, engines, inv_id=inv_id or None)
    return result


def learned_expansions_for_target(target, inv_id=""):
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
            row = vault.get_term(t, inv_id=inv_id)
            if row:
                for e in row.get("expansions") or []:
                    if e and e not in t_norm and e not in out:
                        out.append(e)
    except Exception:
        pass
    return out


def expand_target_with_terms(target, inv_id=""):
    """Ajoute les expansions apprises à la cible avant génération des requêtes (élargissement OR contrôlé)."""
    try:
        exps = learned_expansions_for_target(target, inv_id=inv_id)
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


def run_unified_searxng(
    target,
    preset="general",
    categories="general",
    engines="",
    inv_id="",
    allow_vpn_rotate=True,
    searxng_engines=None,
):
    searxng_engines = investigation_service.validate_searxng_engines(
        [] if searxng_engines is None else searxng_engines
    )
    selected_engines = investigation_service.format_searxng_engines(searxng_engines) or engines
    spec = taxonomy.parse_target_spec(target)
    raw_queries = sanitize_person_queries(build_osint_queries(expand_target_with_terms(target, inv_id=inv_id), preset=preset), target)
    if inv_id:
        queries, skipped_queries = vault.filter_unexecuted_queries(inv_id, "searxng", raw_queries)
    else:
        queries, skipped_queries = raw_queries, []
    seen_urls = set()
    merged = []
    errors = []
    executed = list(queries)
    engine_status = {}
    unresponsive_engines = []

    def _record_engine(engine_name, status, detail="", result_count=0):
        name = str(engine_name or "searxng").strip() or "searxng"
        entry = engine_status.setdefault(name, {"status": "no_results", "queries": 0, "results": 0})
        entry["queries"] += 1
        entry["results"] += int(result_count or 0)
        if status in ("unresponsive", "error"):
            entry["status"] = "degraded"
        elif entry["status"] != "degraded" and status == "results":
            entry["status"] = "results"
        elif entry["status"] != "degraded" and entry["status"] != "results":
            entry["status"] = "no_results"
        if detail:
            entry.setdefault("details", [])
            if detail not in entry["details"]:
                entry["details"].append(str(detail)[:240])

    def _unresponsive_items(value):
        if isinstance(value, dict):
            return list(value.items())
        if not isinstance(value, (list, tuple)):
            return []
        normalized = []
        for item in value:
            if isinstance(item, dict):
                name = item.get("engine") or item.get("name") or item.get("engine_name")
                detail = item.get("error") or item.get("reason") or item.get("status") or "unresponsive"
            elif isinstance(item, (list, tuple)) and item:
                name = item[0]
                detail = item[1] if len(item) > 1 else "unresponsive"
            elif isinstance(item, str):
                name, separator, detail = item.partition(":")
                detail = detail.strip() if separator else "unresponsive"
            else:
                continue
            if name:
                normalized.append((str(name).strip(), str(detail).strip()))
        return normalized

    requested_engines = [item.strip() for item in str(selected_engines or "").split(",") if item.strip()]

    def _run_batch(batch):
        if not batch:
            return
        if len(batch) == 1:
            results_map = {batch[0]: None}
            try:
                results_map[batch[0]] = searxng_search(
                    batch[0],
                    categories=categories,
                    engines=selected_engines,
                    inv_id=inv_id,
                    allow_vpn_rotate=allow_vpn_rotate,
                )
            except Exception as exc:
                results_map[batch[0]] = {"ok": False, "error": str(exc), "results": []}
        else:
            results_map = {}
            with ThreadPoolExecutor(max_workers=min(4, len(batch))) as pool:
                futs = {
                    pool.submit(
                        searxng_search,
                        q,
                        categories=categories,
                        engines=selected_engines,
                        inv_id=inv_id,
                        allow_vpn_rotate=allow_vpn_rotate,
                    ): q
                    for q in batch
                }
                for fut, q in futs.items():
                    try:
                        results_map[q] = fut.result()
                    except Exception as exc:
                        results_map[q] = {"ok": False, "error": str(exc), "results": []}
        for q in batch:
            sr = results_map.get(q) or {"ok": False, "error": "erreur inconnue", "results": []}
            if not sr.get("ok"):
                errors.append(f"{q}: {sr.get('error')}")
                for engine in requested_engines or ["searxng"]:
                    _record_engine(engine, "error", sr.get("error") or "search request failed")
                continue
            if sr.get("selection_error"):
                errors.append(f"{q}: {sr['selection_error']}")
                for engine in requested_engines:
                    _record_engine(engine, "error", sr["selection_error"])
            raw_items = sr.get("results") or []
            failed_engines = _unresponsive_items(sr.get("unresponsive_engines") or [])
            unresponsive_engines.extend(failed_engines)
            observed_engines = set()
            per_engine_counts = {}
            for item in raw_items:
                if not isinstance(item, dict):
                    continue
                names = item.get("engines") or []
                if isinstance(names, str):
                    names = [name.strip() for name in names.split(",") if name.strip()]
                elif not isinstance(names, (list, tuple, set)):
                    names = []
                if item.get("engine"):
                    names = list(names) + [item.get("engine")]
                item_engines = set()
                for name in names:
                    name = str(name).strip()
                    if name:
                        observed_engines.add(name)
                        item_engines.add(name)
                for name in item_engines:
                    per_engine_counts[name] = per_engine_counts.get(name, 0) + 1
            for name in observed_engines:
                _record_engine(name, "results", result_count=per_engine_counts[name])
            for name, detail in failed_engines:
                _record_engine(name, "unresponsive", detail=detail)
            for name in requested_engines:
                if name not in observed_engines and name not in {failed for failed, _ in failed_engines}:
                    _record_engine(name, "no_results")
            if raw_items and not observed_engines and not requested_engines:
                _record_engine("searxng", "results", result_count=len(raw_items))
            if not raw_items and not failed_engines:
                if not requested_engines:
                    _record_engine("searxng", "no_results")
            if inv_id and raw_items:
                vault.record_executed_query(inv_id, "searxng", q, len(raw_items))
            for item in raw_items:
                u = item.get("url", "")
                if u and u in seen_urls:
                    continue
                if u:
                    seen_urls.add(u)
                merged.append(item)

    _run_batch(queries)

    # Repli contrôlé sans guillemets stricts : certains moteurs (ex. accents français « Solène » vs « solene »
    # ou ordre Nom/Prénom inversé) renvoient 0 résultat sur une phrase strictement entre guillemets.
    # Vérifie `raw_queries` (pas seulement `queries`) pour déclencher aussi le repli lors d'une relance
    # dont les requêtes entre guillemets avaient déjà été exécutées avec 0 résultat.
    # Les résultats sans nom complet restent visibles avec un statut d'identité
    # explicite; seul le nom complet constitue un signal de correspondance.
    fallback_used = False
    if not merged and any('"' in q for q in raw_queries):
        dob_values = investigation_service.birth_date_query_values(spec)
        if preset == "general" and spec.get("kind") == "person" and dob_values:
            # Ne jamais retirer le seul ancrage DOB d'une requête nominative.
            # Le repli ne relâche que les guillemets des requêtes déjà DOB-bound.
            fb_raw = list(dict.fromkeys(
                candidate
                for query in raw_queries
                if any(value in query for value in dob_values)
                for candidate in [query.replace('"', "").strip()]
                if candidate and candidate not in raw_queries
            ))
        else:
            # Préserver le repli historique pour tous les autres cas, notamment
            # les recherches généralistes sans DOB.
            fb_raw = []
            clean_t = str(spec.get("clean") or target or "").replace('"', "").strip()
            core_t = str(spec.get("core_entity") or "").replace('"', "").strip()
            if clean_t and clean_t not in raw_queries:
                fb_raw.append(clean_t)
            if core_t and core_t.lower() != clean_t.lower() and core_t not in raw_queries:
                fb_raw.append(core_t)
        if inv_id and fb_raw:
            fb_queries, fb_skipped = vault.filter_unexecuted_queries(inv_id, "searxng", fb_raw)
            skipped_queries.extend(fb_skipped)
        else:
            fb_queries = fb_raw
        if fb_queries:
            fallback_used = True
            executed.extend(fb_queries)
            _run_batch(fb_queries)

    merged, dropped_names = taxonomy.filter_name_collisions(merged, spec, keep_ambiguous=True)
    search_status = investigation_service.summarize_search_outcome(
        len(merged), len(executed), errors, unresponsive_engines,
    )
    identity_labels = {item.get("identity_match") for item in merged if isinstance(item, dict)}
    if spec.get("kind") in ("person", "username"):
        if "ambiguous" in identity_labels:
            identity_status = "ambiguous"
        elif "name_match" in identity_labels:
            identity_status = "candidate_match"
        elif "unanchored" in identity_labels:
            identity_status = "unanchored"
        else:
            identity_status = (
                search_status if search_status in ("not_run", "no_results", "degraded")
                else "no_results"
            )
    else:
        identity_status = "not_applicable"
    enrichment_incomplete = search_status == "degraded"
    return {
        "ok": True if not executed else (len(errors) < len(executed)),
        "queries": executed,
        "skipped_queries": skipped_queries,
        "count": len(merged),
        "results": merged,
        "entities": extract_entities(merged),
        "errors": errors,
        "dropped_name_collisions": dropped_names,
        "fallback_used": fallback_used,
        "search_status": search_status,
        "engine_status": engine_status,
        "identity_status": identity_status,
        "enrichment_incomplete": enrichment_incomplete,
        "enrichment_status": "degraded" if enrichment_incomplete else "complete",
        "incomplete_enrichments": [
            {"engine": name, "status": details["status"], "details": details.get("details", [])}
            for name, details in engine_status.items()
            if details.get("status") == "degraded"
        ],
    }


def run_delta_searxng(
    base_target,
    append_tokens,
    full_target,
    preset="general",
    categories="general",
    inv_id="",
    allow_vpn_rotate=True,
    searxng_engines=None,
):
    """
    Spec 06 (cahier UX §6.1) — Mode incrémental « Compléter la recherche » :
    ne génère que les requêtes booléennes impliquant les nouveaux `append_tokens`
    combinés au noyau (`core_entity`), et bloque toute ré-émission de requête déjà exécutée.
    """
    searxng_engines = investigation_service.validate_searxng_engines(
        [] if searxng_engines is None else searxng_engines
    )
    selected_engines = investigation_service.format_searxng_engines(searxng_engines)
    requested_engines = list(searxng_engines)
    append_tokens = [str(t).strip() for t in (append_tokens or []) if str(t).strip()]
    all_queries = sanitize_person_queries(build_osint_queries(expand_target_with_terms(full_target, inv_id=inv_id), preset=preset), full_target)
    norm_tokens = [taxonomy.normalize_text(t) for t in append_tokens]
    norm_tokens = [t for t in norm_tokens if t]
    delta_queries = [q for q in all_queries if any(tok in taxonomy.normalize_text(q) for tok in norm_tokens)]
    if not delta_queries and append_tokens:
        # Filet de sécurité : requêter explicitement le noyau + le premier nouveau tag
        spec = taxonomy.parse_target_spec(full_target)
        core = spec["core_entity"] or base_target
        core_q = f'"{core}"' if " " in core else core
        birth_clause = (
            investigation_service.format_birth_date_clause(spec)
            if preset == "general" and spec.get("kind") == "person"
            else ""
        )
        if birth_clause:
            delta_queries = [f"{core_q} {birth_clause} {append_tokens[0]}"]
        else:
            delta_queries = [f"{core_q} {append_tokens[0]}"]
    if inv_id:
        delta_queries, skipped_queries = vault.filter_unexecuted_queries(inv_id, "searxng", delta_queries)
    else:
        skipped_queries = []
    seen_urls = set()
    merged = []
    errors = []
    engine_status = {}
    unresponsive_engines = []
    for q in delta_queries:
        try:
            sr = searxng_search(
                q,
                categories=categories,
                engines=selected_engines,
                inv_id=inv_id,
                allow_vpn_rotate=allow_vpn_rotate,
            )
        except Exception as exc:
            sr = {"ok": False, "error": str(exc), "results": []}
        if not sr["ok"]:
            errors.append(f"{q}: {sr.get('error')}")
            engine_status.setdefault("searxng", {"status": "degraded", "queries": 0, "results": 0})
            engine_status["searxng"]["queries"] += 1
            continue
        if sr.get("selection_error"):
            errors.append(f"{q}: {sr['selection_error']}")
            for name in requested_engines:
                status = engine_status.setdefault(name, {"status": "degraded", "queries": 0, "results": 0})
                status["status"] = "degraded"
                status["queries"] += 1
                status.setdefault("details", []).append(str(sr["selection_error"])[:240])
        raw_items = sr.get("results") or []
        raw_unresponsive = sr.get("unresponsive_engines") or []
        if raw_unresponsive:
            unresponsive_engines.extend(raw_unresponsive if isinstance(raw_unresponsive, list) else [raw_unresponsive])
            values = raw_unresponsive.items() if isinstance(raw_unresponsive, dict) else raw_unresponsive
            for entry in values:
                if isinstance(entry, dict):
                    name = entry.get("engine") or entry.get("name") or "searxng"
                    detail = entry.get("error") or entry.get("reason") or entry.get("status") or "unresponsive"
                elif isinstance(entry, (list, tuple)) and entry:
                    name = entry[0]
                    detail = entry[1] if len(entry) > 1 else "unresponsive"
                elif isinstance(entry, str):
                    name, _, detail = entry.partition(":")
                else:
                    continue
                status = engine_status.setdefault(str(name), {"status": "degraded", "queries": 0, "results": 0})
                status["queries"] += 1
                status.setdefault("details", []).append(str(detail)[:240])
        observed_engines = set()
        for item in raw_items:
            if not isinstance(item, dict):
                continue
            names = item.get("engines") or []
            if isinstance(names, str):
                names = [name.strip() for name in names.split(",") if name.strip()]
            elif not isinstance(names, (list, tuple, set)):
                names = []
            if item.get("engine"):
                names = list(names) + [item["engine"]]
            observed_engines.update(str(name).strip() for name in names if str(name).strip())
        for name in observed_engines:
            status = engine_status.setdefault(name, {"status": "results", "queries": 0, "results": 0})
            status["queries"] += 1
            status["results"] += sum(
                1 for item in raw_items if isinstance(item, dict)
                and (item.get("engine") == name or name in (item.get("engines") or []))
            )
        if not raw_items and not raw_unresponsive:
            status = engine_status.setdefault("searxng", {"status": "no_results", "queries": 0, "results": 0})
            if status.get("status") != "degraded":
                status["status"] = "no_results"
            status["queries"] += 1
        if inv_id and raw_items:
            vault.record_executed_query(inv_id, "searxng", q, len(raw_items))
        for item in raw_items:
            u = item.get("url", "")
            if u and u in seen_urls:
                continue
            if u:
                seen_urls.add(u)
            merged.append(item)
    spec = taxonomy.parse_target_spec(full_target)
    merged, dropped_names = taxonomy.filter_name_collisions(merged, spec, keep_ambiguous=True)
    search_status = investigation_service.summarize_search_outcome(
        len(merged), len(delta_queries), errors, unresponsive_engines,
    )
    identity_labels = {item.get("identity_match") for item in merged if isinstance(item, dict)}
    if spec.get("kind") in ("person", "username"):
        if "ambiguous" in identity_labels:
            identity_status = "ambiguous"
        elif "name_match" in identity_labels:
            identity_status = "candidate_match"
        elif "unanchored" in identity_labels:
            identity_status = "unanchored"
        else:
            identity_status = search_status
    else:
        identity_status = "not_applicable"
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
        "search_status": search_status,
        "engine_status": engine_status,
        "identity_status": identity_status,
        "enrichment_incomplete": search_status == "degraded",
        "enrichment_status": "degraded" if search_status == "degraded" else "complete",
        "incomplete_enrichments": [
            {"engine": name, "status": details["status"], "details": details.get("details", [])}
            for name, details in engine_status.items()
            if details.get("status") == "degraded"
        ],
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


def _safe_probe(fn, fallback):
    """Sonde jamais bloquante : une erreur d'un service ne fait jamais échouer /api/health."""
    try:
        return fn()
    except Exception:
        return fallback


def get_global_health():
    # Chaque sonde est isolée : un service en panne (ou un timeout) ne doit jamais
    # faire échouer l'endpoint de santé entier (sinon l'UI affiche une erreur globale).
    sentinel = _safe_probe(lambda: http_json(f"{SENTINEL_URL}/api/status", timeout=5), {"ok": False})
    sf = _safe_probe(lambda: http_request(f"{SPIDERFOOT_URL}/scanlist", timeout=4), {"ok": False})
    searx = _safe_probe(lambda: http_request(f"{SEARXNG_URL}/", timeout=4), {"ok": False})
    abox = _safe_probe(lambda: http_request(f"{ARCHIVEBOX_URL}/", timeout=4), {"ok": False})
    socmint = _safe_probe(lambda: http_json(f"{SOCMINT_URL}/health", timeout=1.5), {"ok": False})
    renderer = _safe_probe(lambda: http_json(f"{RENDERER_URL}/health", timeout=1.5), {"ok": False})
    forensics = _safe_probe(lambda: http_json(f"{FORENSICS_URL}/health", timeout=1.5), {"ok": False})
    tor_st = _safe_probe(lambda: darkweb.check_tor_socks(timeout=1.0), {"up": False})
    darkweb_svc = _safe_probe(lambda: darkweb.darkweb_service_health(), {"up": False})
    netrecon = _safe_probe(lambda: http_json(f"{NETRECON_URL}/health", timeout=1.5), {"ok": False})
    try:
        vault_stats = vault.get_vault_stats()
    except Exception:
        vault_stats = {"findings": 0, "archives": 0, "relations": 0}

    sentinel_data = sentinel["json"] if sentinel["ok"] and isinstance(sentinel["json"], dict) else {}
    return {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "stack_profile": STACK_PROFILE,
        "ports": {
            "hub": HUB_PORT,
            "sentinel": PUBLIC_SENTINEL_PORT,
            "spiderfoot": PUBLIC_SPIDERFOOT_PORT,
            "searxng": PUBLIC_SEARXNG_PORT,
            "archivebox": PUBLIC_ARCHIVEBOX_PORT,
            "portainer": PUBLIC_PORTAINER_PORT,
        },
        "vault": vault_stats,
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


def compute_avatar_dhash(image_url, inv_id=""):
    """P4 — Délègue le calcul de l'empreinte perceptuelle dHash 64-bit à osint-forensics (:8093)."""
    u = str(image_url or "").strip()
    if not u.startswith(("http://", "https://")):
        return ""
    cached = vault.get_cached_call("avatar-dhash", u, inv_id=inv_id or None)
    if cached and cached.get("dhash"):
        return str(cached["dhash"])
    res = http_json(
        f"{FORENSICS_URL}/avatar-hash", method="POST", data={"url": u},
        timeout=10, follow_redirects=False,
    )
    if res["ok"] and isinstance(res["json"], dict) and res["json"].get("ok") and res["json"].get("dhash"):
        dh = str(res["json"]["dhash"]).strip().lower()
        vault.put_cached_call("avatar-dhash", {"ok": True, "dhash": dh}, 1, u, inv_id=inv_id or None)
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
    cached = vault.get_cached_call("gravatar", sha256_hash, inv_id=inv_id or None)
    if cached is not None:
        data = cached.get("profile")
    else:
        res = http_json(f"https://api.gravatar.com/v3/profiles/{sha256_hash}", timeout=8)
        if res["ok"] and isinstance(res["json"], dict) and res["json"].get("hash"):
            data = res["json"]
            vault.put_cached_call("gravatar", {"ok": True, "profile": data}, 1, sha256_hash, inv_id=inv_id or None)
        elif res.get("status") == 404:
            vault.put_cached_call("gravatar", {"ok": True, "profile": None}, 0, sha256_hash, inv_id=inv_id or None)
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
    dhash = compute_avatar_dhash(avatar_url, inv_id=inv_id) if avatar_url else ""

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


def _person_name_tokens(value):
    normalized = taxonomy.normalize_text(value)
    return [token for token in re.split(r"[^a-z0-9]+", normalized) if token]


def _target_person_tokens(target_spec):
    spec = target_spec if isinstance(target_spec, dict) else {}
    tokens = spec.get("core_tokens") or _person_name_tokens(spec.get("core_entity") or "")
    return [taxonomy.normalize_text(token) for token in tokens if taxonomy.normalize_text(token)]


def _exact_person_name_match(given_names, family_names, target_tokens):
    """Require exact token equality across given and family names; no initials/fuzzy match."""
    given = _person_name_tokens(given_names)
    family = _person_name_tokens(family_names)
    if not given or not family or len(target_tokens) < 2:
        return False
    return sorted(given + family) == sorted(_person_name_tokens(" ".join(target_tokens)))


def _person_name_filter_pairs(target_tokens):
    """The target parser preserves token order but users may enter surname first."""
    if len(target_tokens) < 2:
        return []
    first, second = target_tokens[0], " ".join(target_tokens[1:])
    pairs = [(first, second)]
    if first != second:
        pairs.append((second, first))
    return pairs[:2]


def _birth_month(value):
    text = str(value or "").strip()
    iso = re.search(r"\b((?:19|20)\d{2})-(0[1-9]|1[0-2])(?:-\d{2})?\b", text)
    if iso:
        return f"{iso.group(1)}-{iso.group(2)}"
    french = re.search(r"\b\d{1,2}/(0?[1-9]|1[0-2])/((?:19|20)\d{2})\b", text)
    if french:
        return f"{french.group(2)}-{int(french.group(1)):02d}"
    return ""


def _target_birth_month(target_spec):
    spec = target_spec if isinstance(target_spec, dict) else {}
    value = spec.get("birth_date") or next(iter(spec.get("birth_dates") or []), "")
    return _birth_month(value)


_ORG_LEGAL_FORM_RE = re.compile(
    r"\b(?:SASU?|SARL|EURL|SA|SCI|SCM|SCP|SELARL|SELAS|SELAFA|SNC|SCS|SCA|GIE|SCOP|SCIC|EIRL|EARL|GAEC|SCEA|"
    r"association(?:\s+loi\s+1901)?|fondation|mutuelle|coop[eé]rative|syndicat|"
    r"entreprise\s+individuelle|entrepreneur\s+individuel|micro-entreprise|auto-entrepreneur|"
    r"e\s*tablissement\s+public|établissement\s+public)\b",
    re.IGNORECASE,
)


def _is_organization_target(spec):
    explicit_org_kinds = {"organization", "organisation", "company", "business", "org", "entreprise", "societe", "société"}
    person_hint = any(
        str(spec.get(field) or "").strip().lower() in {"person", "individual", "human", "personne"}
        for field in ("entity_type", "target_type", "subject_type")
    )
    kind = str(spec.get("kind") or "").strip().lower()
    if person_hint or (kind == "person" and _target_birth_month(spec)):
        return False
    for field in ("kind", "entity_type", "target_type", "subject_type"):
        value = str(spec.get(field) or "").strip().lower()
        if value in explicit_org_kinds:
            return True
    explicit_company_name = str(spec.get("organization_name") or spec.get("company_name") or "").strip()
    if explicit_company_name and _ORG_LEGAL_FORM_RE.search(explicit_company_name):
        return True
    core = str(spec.get("core_entity") or "").strip()
    if _ORG_LEGAL_FORM_RE.search(core):
        return True
    raw = str(spec.get("raw") or "").strip()
    if _ORG_LEGAL_FORM_RE.match(raw):
        return True
    if core:
        normalized_raw = taxonomy.normalize_text(raw)
        normalized_core = taxonomy.normalize_text(core)
        if normalized_raw.startswith(normalized_core):
            suffix = normalized_raw[len(normalized_core):].lstrip(" ,;:-")
            if _ORG_LEGAL_FORM_RE.match(suffix):
                return True
    if spec.get("siren") or spec.get("siret"):
        return True
    return bool(re.match(r"^SIRE[NT]\s*[:#]?\s*\d{9}(?:\d{5})?\b", raw, re.IGNORECASE))


def _organization_query_name(spec, fallback):
    explicit_name = str(spec.get("organization_name") or spec.get("company_name") or "").strip()
    if explicit_name:
        return explicit_name
    raw = str(spec.get("raw") or "").strip()
    legal_form = _ORG_LEGAL_FORM_RE.search(raw)
    if legal_form:
        if legal_form.start() == 0:
            # Keep the company name after leading forms such as "SARL Exemple".
            return raw
        return raw[:legal_form.end()].strip(" ,;:-")
    return str(fallback or "").strip()


def _get_orcid_oauth_token(client_id, client_secret):
    """Fetch/cache a public-read token in process memory only; never expose provider errors."""
    global _ORCID_OAUTH_TOKEN, _ORCID_OAUTH_EXPIRES_AT, _ORCID_OAUTH_CLIENT_ID
    now = time.monotonic()
    with _ORCID_OAUTH_LOCK:
        if (
            _ORCID_OAUTH_TOKEN
            and _ORCID_OAUTH_CLIENT_ID == client_id
            and _ORCID_OAUTH_EXPIRES_AT > now + 15
        ):
            return _ORCID_OAUTH_TOKEN

        body = urllib.parse.urlencode({
            "client_id": client_id,
            "client_secret": client_secret,
            "grant_type": "client_credentials",
            "scope": "/read-public",
        }).encode("ascii")
        response = http_json(
            "https://orcid.org/oauth/token",
            method="POST",
            data=body,
            headers={
                "Accept": "application/json",
                "Content-Type": "application/x-www-form-urlencoded",
            },
            timeout=8,
            follow_redirects=False,
        )
        payload = response.get("json") if response.get("ok") else None
        if not isinstance(payload, dict):
            _ORCID_OAUTH_TOKEN = ""
            _ORCID_OAUTH_EXPIRES_AT = 0.0
            _ORCID_OAUTH_CLIENT_ID = ""
            return ""
        token = str(payload.get("access_token") or "").strip()
        token_type = str(payload.get("token_type") or "Bearer").strip().lower()
        scope = str(payload.get("scope") or "/read-public").strip()
        try:
            expires_in = float(payload.get("expires_in") or 0)
        except (TypeError, ValueError):
            expires_in = 0
        if not token or token_type != "bearer" or scope != "/read-public" or expires_in <= 15:
            _ORCID_OAUTH_TOKEN = ""
            _ORCID_OAUTH_EXPIRES_AT = 0.0
            _ORCID_OAUTH_CLIENT_ID = ""
            return ""
        _ORCID_OAUTH_TOKEN = token
        _ORCID_OAUTH_EXPIRES_AT = now + expires_in
        _ORCID_OAUTH_CLIENT_ID = client_id
        return token


def _orcid_unavailable():
    log_activity("orcid", "ORCID indisponible (configuration OAuth ou service non disponible).", level="warn")


def _finding_id_for_source(inv_id, source, url, engine):
    """Resolve the exact non-root source row required for candidate-contact provenance."""
    if not inv_id:
        return ""
    vault.init_db()
    with vault._DB_LOCK:
        conn = vault._connect()
        try:
            row = conn.execute(
                """SELECT id FROM findings
                   WHERE inv_id = ? AND source = ? AND url = ? AND engine = ?
                     AND LOWER(source) != 'target_root'
                   ORDER BY created_at DESC LIMIT 1""",
                (str(inv_id), source, url, engine),
            ).fetchone()
            return str(row["id"]) if row else ""
        finally:
            conn.close()


def _opendata_search(filters, inv_id):
    """Use a v2 cache keyed by the complete query/filter set, never the legacy generic cache."""
    engine = "opendata-gouv:v2"
    cache_key = json.dumps(filters, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    try:
        cached = vault.get_cached_call(engine, cache_key, inv_id=inv_id or None)
    except Exception:
        cached = None
    if isinstance(cached, dict) and isinstance(cached.get("results"), list):
        return [row for row in cached["results"] if isinstance(row, dict)]

    url = "https://recherche-entreprises.api.gouv.fr/search?" + urllib.parse.urlencode(filters)
    response = http_json(url, timeout=8)
    payload = response.get("json") if response.get("ok") else None
    if not isinstance(payload, dict) or not isinstance(payload.get("results"), list):
        return []
    results = [row for row in payload["results"] if isinstance(row, dict)]
    cache_results = []
    for company in results:
        safe_company = dict(company)
        directors = company.get("dirigeants")
        if isinstance(directors, list):
            safe_directors = []
            for director in directors:
                if not isinstance(director, dict):
                    continue
                safe_director = dict(director)
                birth_month = _birth_month(safe_director.get("date_de_naissance"))
                if birth_month:
                    safe_director["date_de_naissance"] = birth_month
                else:
                    safe_director.pop("date_de_naissance", None)
                safe_directors.append(safe_director)
            safe_company["dirigeants"] = safe_directors
        cache_results.append(safe_company)
    try:
        vault.put_cached_call(engine, {"ok": True, "results": cache_results}, len(cache_results), cache_key, inv_id=inv_id or None)
    except Exception:
        pass
    return results


def query_opendata_gouv_entreprises(target_spec, inv_id):
    """Find company candidates; only a name and a matching birth month confirm a mandate link."""
    spec = target_spec if isinstance(target_spec, dict) else {}
    core = str(spec.get("core_entity") or spec.get("organization_name") or spec.get("company_name") or "").strip()
    if not core:
        return 0
    kind = str(spec.get("kind") or "").strip().lower()
    person_hint = any(
        str(spec.get(field) or "").strip().lower() in {"person", "individual", "human", "personne"}
        for field in ("entity_type", "target_type", "subject_type")
    )
    explicit_person = person_hint or (kind == "person" and bool(_target_birth_month(spec)))
    explicit_org = not explicit_person and (
        _is_organization_target(spec) or bool(spec.get("organization_name") or spec.get("company_name"))
    )
    is_person = explicit_person or (kind == "person" and not explicit_org)
    if not is_person and not explicit_org and kind in {"domain", "email", "phone", "ip", "username"}:
        return 0

    query_specs = []
    target_tokens = _target_person_tokens(spec) if is_person else []
    if is_person:
        if len(target_tokens) < 2:
            return 0
        birth_month = _target_birth_month(spec)
        for given_names, family_name in _person_name_filter_pairs(target_tokens):
            filters = {
                "q": core,
                "nom_personne": family_name,
                "prenoms_personne": given_names,
                "type_personne": "dirigeant",
                "per_page": 5,
            }
            if birth_month:
                filters["date_naissance_personne_min"] = birth_month
                filters["date_naissance_personne_max"] = birth_month
            query_specs.append(filters)
    else:
        company_name = _organization_query_name(spec, core)
        query_specs.append({"q": company_name, "per_page": 5})

    results_by_siren = {}
    for filters in query_specs:
        for company in _opendata_search(filters, inv_id):
            siren = str(company.get("siren") or "").strip()
            if not siren:
                continue
            existing = results_by_siren.get(siren)
            if existing is None:
                results_by_siren[siren] = company
            elif not existing.get("dirigeants") and company.get("dirigeants"):
                results_by_siren[siren] = company

    to_store = []
    for company in results_by_siren.values():
        siren = str(company.get("siren") or "").strip()
        company_name = str(company.get("nom_complet") or company.get("nom_raison_sociale") or "").strip()
        if not company_name:
            continue
        matched_director = None
        confirmed_mandate = False
        if is_person:
            for director in company.get("dirigeants") or []:
                if not isinstance(director, dict) or not _exact_person_name_match(
                    director.get("prenoms"), director.get("nom"), target_tokens
                ):
                    continue
                director_birth_month = _birth_month(director.get("date_de_naissance"))
                target_birth_month = _target_birth_month(spec)
                if target_birth_month and director_birth_month and director_birth_month != target_birth_month:
                    # A known conflict is evidence against this candidate.
                    continue
                matched_director = director
                confirmed_mandate = bool(target_birth_month and director_birth_month == target_birth_month)
                break
            if matched_director is None:
                continue

        seat = company.get("siege") if isinstance(company.get("siege"), dict) else {}
        commune = str(seat.get("libelle_commune") or "").strip()
        postal_code = str(seat.get("code_postal") or "").strip()
        activity = str(company.get("activite_principale") or "").strip()
        director_text = ""
        if matched_director:
            director_name = " ".join(str(matched_director.get(k) or "").strip() for k in ("prenoms", "nom")).strip()
            role = str(matched_director.get("qualite") or "Mandataire").strip()
            director_text = f"Mandataire déclaré : {director_name} ({role})"
        snippets = [x for x in (
            director_text,
            f"SIREN : {siren}",
            f"NAF : {activity}" if activity else "",
            f"Siège : {postal_code} {commune}".strip() if postal_code or commune else "",
        ) if x]
        tags = ["src:opendata_gov", "domain:corporate_legal", "type:web_page"]
        if confirmed_mandate:
            tags.append("qual:corroborated")
        else:
            tags.append("qual:candidate")
        title_prefix = "Mandat déclaré" if confirmed_mandate else "Société candidate (mandataire à vérifier)" if is_person else "Entreprise candidate"
        to_store.append({
            "source": "opendata-gouv-v2",
            "title": f"{title_prefix} : {company_name}" + (f" ({siren})" if siren else ""),
            "value": siren,
            "url": f"https://annuaire-entreprises.data.gouv.fr/entreprise/{siren}",
            "snippet": " | ".join(snippets)[:950],
            "engine": "api.gouv.fr-v2",
            "category": "web",
            "tags": tags,
            "confidence": 0.92 if confirmed_mandate else 0.58,
            "relation_type": "AFFILIATED_WITH" if confirmed_mandate else "RELATED_SOURCE",
        })

    if not to_store:
        return 0
    stored = vault.store_findings(inv_id, spec.get("raw") or core, to_store)
    if stored > 0:
        log_activity("opendata", f"API Entreprises : {stored} résultat(s) candidat(s) traité(s).")
    return int(stored or 0)


def query_orcid_public(target_spec, inv_id):
    """Search authenticated ORCID public data; keep profile and contacts as unconfirmed candidates."""
    spec = target_spec if isinstance(target_spec, dict) else {}
    if str(spec.get("kind") or "").strip().lower() != "person" or _is_organization_target(spec):
        return 0
    core = str(spec.get("core_entity") or "").strip()
    target_tokens = _target_person_tokens(spec)
    if not core or len(target_tokens) < 2:
        return 0

    client_id = str(os.environ.get("ORCID_CLIENT_ID") or "").strip()
    client_secret = str(os.environ.get("ORCID_CLIENT_SECRET") or "").strip()
    if not client_id or not client_secret:
        _orcid_unavailable()
        return 0

    token = _get_orcid_oauth_token(client_id, client_secret)
    if not token:
        _orcid_unavailable()
        return 0

    cache_filter = {
        "target_kind": "person",
        "query": core,
        "name_tokens": sorted(target_tokens),
    }
    cache_key = json.dumps(cache_filter, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    cache_engine = "orcid:authenticated-v2"
    try:
        cached = vault.get_cached_call(cache_engine, cache_key, inv_id=inv_id or None)
    except Exception:
        cached = None
    cached_hit = isinstance(cached, dict) and isinstance(cached.get("results"), list)
    if cached_hit:
        results = [row for row in cached["results"] if isinstance(row, dict)]
    else:
        query = urllib.parse.urlencode({"q": core, "rows": 5})
        response = http_json(
            f"https://pub.orcid.org/v3.0/expanded-search/?{query}",
            headers={"Accept": "application/json", "Authorization": f"Bearer {token}"},
            timeout=8,
            follow_redirects=False,
        )
        payload = response.get("json") if response.get("ok") else None
        if not isinstance(payload, dict) or not isinstance(payload.get("expanded-result"), list):
            _orcid_unavailable()
            return 0
        results = [row for row in payload["expanded-result"][:5] if isinstance(row, dict)]

    profiles = []
    seen_orcids = set()
    for result in results[:5]:
        oid = str(result.get("orcid-id") or "").strip()
        if not re.fullmatch(r"\d{4}-\d{4}-\d{4}-\d{3}[\dX]", oid, flags=re.IGNORECASE) or oid in seen_orcids:
            continue
        given_names = str(result.get("given-names") or "").strip()
        family_names = str(result.get("family-names") or "").strip()
        if not _exact_person_name_match(given_names, family_names, target_tokens):
            continue
        seen_orcids.add(oid)
        profile_url = f"https://orcid.org/{oid}"
        email_values = result.get("email") or result.get("emails") or []
        if isinstance(email_values, str):
            email_values = [email_values]
        profiles.append({
            "oid": oid,
            "given_names": given_names,
            "family_names": family_names,
            "profile_url": profile_url,
            "emails": [
                str(value).strip().lower()
                for value in email_values
                if isinstance(value, str) and taxonomy.EMAIL_RE.fullmatch(value.strip())
            ][:10],
        })

    profile_findings = [{
        "source": "orcid-authenticated",
        "title": f"Profil ORCID candidat : {p['given_names']} {p['family_names']}",
        "value": p["oid"],
        "url": p["profile_url"],
        "snippet": f"Profil ORCID public; concordance exacte des champs prénom et nom. ORCID : {p['oid']}.",
        "engine": "orcid-authenticated-v2",
        "category": "web",
        "tags": ["src:orcid", "type:person_name", "qual:candidate"],
        "confidence": 0.58,
        "relation_type": "RELATED_SOURCE",
    } for p in profiles]

    stored_profiles = 0
    if profile_findings:
        stored_profiles = vault.store_findings(inv_id, spec.get("raw") or core, profile_findings)

    contact_candidates = []
    total_emails = 0
    for profile in profiles:
        if not profile["emails"]:
            continue
        profile_emails = list(dict.fromkeys(profile["emails"]))
        total_emails += len(profile_emails)
        finding_id = _finding_id_for_source(
            inv_id, "orcid-authenticated", profile["profile_url"], "orcid-authenticated-v2"
        )
        if not finding_id:
            continue
        for email in profile_emails:
            contact_candidates.append({
                "entity_type": "type:email",
                "value_raw": email,
                "value_norm": email,
                "source_url": profile["profile_url"],
                "finding_id": finding_id,
                "engine": "orcid-authenticated-v2",
                "source": "orcid-authenticated",
                "title": "E-mail candidat issu d’un profil ORCID",
                "snippet_ctx": "Contact public à vérifier indépendamment du profil et de son identité.",
                "identity_match": "candidate_match",
            })
    candidates_stored = vault.store_identity_contact_candidates(inv_id, contact_candidates) if contact_candidates else []

    if not cached_hit:
        # Cache the profile metadata without emails; contact values live only in the review table.
        safe_results = []
        for result in results[:5]:
            if not isinstance(result, dict):
                continue
            safe_results.append({
                key: result[key]
                for key in ("orcid-id", "given-names", "family-names")
                if key in result
            })
        if len(candidates_stored) == total_emails:
            try:
                vault.put_cached_call(
                    cache_engine, {"ok": True, "results": safe_results}, len(safe_results),
                    cache_key, inv_id=inv_id or None,
                )
            except Exception:
                pass

    if profiles and stored_profiles:
        log_activity("orcid", f"ORCID : {stored_profiles} profil(s) candidat(s), {len(candidates_stored)} contact(s) à vérifier.")
    return int(stored_profiles or 0)


def run_person_enrichments_async(target_spec, inv_id, run_socmint=True, enrichment_job_id=None):
    """Lance en parallèle les connecteurs Open Data (Entreprises gouv.fr + ORCID) et les variantes dérivées SOCMINT."""
    def _worker():
        failures = 0
        tasks = [
            lambda: query_opendata_gouv_entreprises(target_spec, inv_id),
            lambda: query_orcid_public(target_spec, inv_id),
        ]
        if run_socmint:
            try:
                variants = taxonomy.generate_identity_variants(target_spec, max_variants=2)
                for v in variants:
                    uname = v["username"]

                    def _enrich_variant(u=uname):
                        result = run_socmint_sync(
                            u, mode="username", inv_id=inv_id,
                            extra_tags=["qual:derived_variant"],
                        ) or {}
                        if isinstance(result, dict) and result.get("ok") is False:
                            raise RuntimeError("SOCMINT variant enrichment failed")
                        return int(result.get("stored_findings") or 0) if isinstance(result, dict) else 0

                    tasks.append(_enrich_variant)
            except Exception:
                failures += 1
        added = 0
        with ThreadPoolExecutor(max_workers=min(4, len(tasks))) as pool:
            futs = [pool.submit(fn) for fn in tasks]
            for fut in futs:
                try:
                    added += int(fut.result() or 0)
                except Exception:
                    failures += 1
        if added > 0:
            try:
                vault.reclassify_investigation(inv_id=inv_id)
            except Exception:
                failures += 1
        return {"ok": failures == 0}

    return _start_tracked_background(enrichment_job_id, "person_enrich", _worker)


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
            cached = vault.get_cached_call("socmint-maigret", clean_u, inv_id=inv_id or None)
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
            vault.put_cached_call("socmint-maigret", {"ok": True, "results": hits}, len(hits), clean_u, inv_id=inv_id or None)

        to_store = []
        base_extra = list(extra_tags or [])
        for h in hits:
            site = h.get("site", "Social")
            url = h.get("url", "")
            meta = h.get("metadata") or {}
            og_img = str(meta.get("og_image") or h.get("og_image") or "").strip()
            dhash = compute_avatar_dhash(og_img, inv_id=inv_id) if og_img else ""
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
        cached = vault.get_cached_call("socmint-holehe", target, inv_id=inv_id or None)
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
        vault.put_cached_call("socmint-holehe", {"ok": True, "results": hits}, len(hits), target, inv_id=inv_id or None)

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


def run_socmint_async(target, inv_id, enrichment_job_id=None):
    """Appelle socmint-worker (:8091) en arrière-plan si cible = pseudo ou e-mail (fallback silencieux)."""
    ttype = detect_target_type(target)
    if ttype not in ("username", "email"):
        return False

    def _worker():
        return run_socmint_sync(target, mode=ttype, inv_id=inv_id)

    return _start_tracked_background(enrichment_job_id, "socmint", _worker)


def run_auto_forensics_async(classified_results, inv_id, target, enrichment_job_id=None):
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
        return False

    def _worker():
        failed = False
        for u in doc_urls:
            try:
                res = run_forensics_inspect(u, inv_id=inv_id, target=target)
                if res.get("ok"):
                    log_activity("forensics", f"Auto-analyse document {u[:60]} -> +{res.get('stored_findings', 0)} entités")
                else:
                    failed = True
            except Exception:
                failed = True
        return {"ok": not failed}

    return _start_tracked_background(enrichment_job_id, "forensics", _worker)


def run_github_enrichment_async(target, inv_id, enrichment_job_id=None):
    """Enrichit via l'API publique GitHub (avec token si configuré dans api_keys.json)."""
    token = apikeys.get_raw_key("github")
    if not token:
        return False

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
                return {"ok": False}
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
            return {"ok": False}
        return {"ok": True}

    return _start_tracked_background(enrichment_job_id, "github", _worker)


def run_forensics_inspect(url, inv_id="", target="", force_refresh=False):
    """Appelle le micro-conteneur doc-forensics (:8093) avec cache persistant et indexe dans le coffre."""
    url = (url or "").strip()
    if not url.startswith(("http://", "https://")):
        return {"ok": False, "error": "URL de document invalide."}

    data = None
    from_cache = False
    if not force_refresh:
        cached = vault.get_cached_call("forensics", url, inv_id=inv_id or None)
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
        vault.put_cached_call("forensics", data, len((data.get("metadata") or {})), url, inv_id=inv_id or None)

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


def serialize_autopivot_state(st, inv_id=""):
    """Retourne un snapshot 100 % sérialisable JSON de l'état auto-pivot (sans primitives threading)."""
    if not isinstance(st, dict):
        return {"inv_id": inv_id, "running": False, "pivots": [], "findings_added": 0, "log": []}
    out = {}
    for k, v in st.items():
        if k == "pause_gate" or isinstance(v, threading.Event):
            continue
        out[k] = list(v) if isinstance(v, list) else v
    return out


def stop_autopivot(inv_id):
    """Demande l'arrêt gracieux d'un auto-pivot récursif en cours."""
    with _AUTOPIVOT_LOCK:
        st = _AUTOPIVOT_STATE.get(inv_id)
        if not st or not st.get("running"):
            return {"ok": True, "already_stopped": True, "status": serialize_autopivot_state(st, inv_id)}
        st["stop_requested"] = True
        gate = st.get("pause_gate")
        if gate is not None:
            gate.set()  # réveille un worker en pause pour qu'il constate l'arrêt
        st["log"].append("⏹️ Arrêt gracieux demandé par l'opérateur...")
        return {"ok": True, "stopping": True, "status": serialize_autopivot_state(st, inv_id)}


def pause_autopivot(inv_id):
    """Met l'auto-pivot en pause (reprend exactement où il s'était arrêté)."""
    with _AUTOPIVOT_LOCK:
        st = _AUTOPIVOT_STATE.get(inv_id)
        if not st or not st.get("running"):
            return {"ok": True, "already_stopped": True, "status": serialize_autopivot_state(st, inv_id)}
        st["paused"] = True
        st["log"].append("⏸️ Pause demandée — l'auto-pivot reprendra au prochain niveau/pivot.")
        return {"ok": True, "paused": True, "status": serialize_autopivot_state(st, inv_id)}


def resume_autopivot(inv_id):
    """Reprend un auto-pivot en pause (les pivots déjà faits ne sont jamais refaits)."""
    with _AUTOPIVOT_LOCK:
        st = _AUTOPIVOT_STATE.get(inv_id)
        if not st or not st.get("running"):
            return {"ok": False, "error": "Aucun auto-pivot en cours.", "status": serialize_autopivot_state(st, inv_id)}
        st["paused"] = False
        gate = st.get("pause_gate")
        if gate is not None:
            gate.set()
        st["log"].append("▶️ Reprise de l'auto-pivot.")
        return {"ok": True, "paused": False, "status": serialize_autopivot_state(st, inv_id)}


def start_autopivot(inv_id, max_depth=2, max_pivots=5, min_confidence=0.55, wait_for_enrichments=False, wait_timeout=12.0):
    """
    Lance un auto-pivot récursif multi-niveaux (1..5 niveaux) en arrière-plan :
    - Classe tous les pivots candidats du plus probable au moins probable
    - Ne refait jamais les pivots déjà enregistrés dans `autopivot_history`
    - Croise SearXNG + SOCMINT (Maigret/Holehe) + Web-Check à chaque niveau
    - Reclassifie et propage le graphe BFS entre chaque niveau pour alimenter le niveau suivant.
    - Si `wait_for_enrichments=True` (ex. SearXNG initial vide ou désactivé), attend brièvement
      les enrichissements asynchrones (Deep Web, Dark Web, SOCMINT, Open Data) avant d'abandonner.
    """
    max_depth = max(1, min(5, int(max_depth or 2)))
    max_pivots = max(1, min(10, int(max_pivots or 5)))
    min_confidence = max(0.0, min(1.0, float(min_confidence if min_confidence is not None else 0.55)))
    wait_timeout = max(0.0, min(30.0, float(wait_timeout if wait_timeout is not None else 12.0)))

    with _AUTOPIVOT_LOCK:
        st = _AUTOPIVOT_STATE.get(inv_id)
        if st and st.get("running"):
            return {"ok": True, "already_running": True, "status": serialize_autopivot_state(st, inv_id)}

        state = {
            "inv_id": inv_id,
            "running": True,
            "stop_requested": False,
            "paused": False,
            "pause_gate": threading.Event(),
            "current_level": 0,
            "max_depth": max_depth,
            "max_pivots_per_level": max_pivots,
            "current_entity": "",
            "stop_reason": "",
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
                # Pause opérateur : on attend sans consommer de requêtes externes
                while state.get("paused") and not state.get("stop_requested"):
                    gate = state.get("pause_gate")
                    if gate is not None:
                        gate.wait(timeout=1.0)
                        gate.clear()
                    else:
                        time.sleep(1.0)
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

                # Si aucun candidat au niveau 1 et que des enrichissements asynchrones (Deep Web,
                # Dark Web, SOCMINT, Open Data) viennent d'être lancés, attendre brièvement leur arrivée.
                if not candidates and level == 1 and wait_for_enrichments and wait_timeout > 0:
                    state["current_entity"] = "Attente des enrichissements asynchrones (Deep/Dark Web, SOCMINT)..."
                    _append_log(f"Niveau 1/{max_depth} : attente des enrichissements asynchrones (max {int(wait_timeout)}s)...")
                    deadline = time.monotonic() + wait_timeout
                    while time.monotonic() < deadline and not state.get("stop_requested"):
                        while state.get("paused") and not state.get("stop_requested"):
                            gate = state.get("pause_gate")
                            if gate is not None:
                                gate.wait(timeout=0.5)
                                gate.clear()
                            else:
                                time.sleep(0.5)
                        if state.get("stop_requested"):
                            break
                        time.sleep(min(0.5, max(0.05, deadline - time.monotonic())))
                        graph = vault.get_graph_data(inv_id=inv_id, limit=500)
                        nodes = graph.get("nodes") or []
                        if not inv_target:
                            root_node = next((n for n in nodes if n.get("source") == "target_root"), None)
                            inv_target = (root_node or {}).get("target", "")
                        already_pivoted = vault.get_pivoted_entities(inv_id)
                        candidates = extract_pivot_candidates(
                            nodes, inv_target, already_pivoted, min_confidence=min_confidence
                        )
                        if candidates:
                            _append_log(f"Niveau 1/{max_depth} : {len(candidates)} candidat(s) détecté(s) après enrichissement.")
                            break

                if state.get("stop_requested"):
                    state["stop_reason"] = "stopped"
                    _append_log("⏹️ Auto-Pivot interrompu proprement.")
                    break

                if not candidates:
                    state["stop_reason"] = "no_candidates" if level == 1 else "saturated"
                    _append_log(
                        f"Niveau {level}/{max_depth} : aucune nouvelle entité pivotable (confiance >= {int(round(min_confidence * 100))}% hors bruit)."
                    )
                    break

                batch = candidates[:max_pivots]
                _append_log(
                    f"=== Niveau {level}/{max_depth} : {len(batch)} pivot(s) retenu(s) sur {len(candidates)} candidat(s) (du plus probable au moins probable) ==="
                )
                level_added = 0

                for cand in batch:
                    while state.get("paused") and not state.get("stop_requested"):
                        gate = state.get("pause_gate")
                        if gate is not None:
                            gate.wait(timeout=1.0)
                            gate.clear()
                        else:
                            time.sleep(1.0)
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
                        wc = run_webcheck_cached(entity, timeout=5.0, inv_id=inv_id)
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
    return {"ok": True, "started": True, "status": serialize_autopivot_state(state, inv_id)}


def sanitize_target_tokens(base_target, append_tokens=None, inv_id=""):
    """
    Déduplique et assainit une cible OSINT + `append_tokens` :
    - supprime les préfixes répétés (`--`, `---`, `------`)
    - empêche toute croissance exponentielle / duplication de la cible
    - n'ajoute JAMAIS un terme ou domaine présent dans `rejected_items` (inv_id)
    Retourne `(clean_target, clean_append_tokens)`.
    """
    raw_base = str(base_target or "").strip()
    seen = {}       # norm_key -> [clean_token, is_excluded]
    order = []

    def _add(tok, is_excl=False):
        clean = str(tok or "").strip().lstrip("-+~").strip()
        if not clean or (len(clean) > 180 and len(clean.split()) > 12):
            return None
        nk = vault.normalize_rejection_key(clean)
        if not nk:
            return None
        if inv_id and vault.is_rejected_value(inv_id, clean):
            is_excl = True
        if nk in seen:
            if is_excl:
                seen[nk][1] = True
            return None
        seen[nk] = [clean, bool(is_excl)]
        order.append(nk)
        return (clean, nk, bool(is_excl))

    for part in raw_base.split():
        p = part.strip()
        if not p:
            continue
        is_excl = p.startswith("-")
        _add(p, is_excl=is_excl)

    norm_base_pos = " ".join(nk for nk in order if not seen[nk][1])
    clean_append = []
    for tok in (append_tokens or []):
        t = str(tok or "").strip()
        if not t or t.startswith("-"):
            continue
        if len(t) > 180 and len(t.split()) > 12:
            continue
        clean = t.lstrip("-+~").strip()
        nk = vault.normalize_rejection_key(clean)
        if not nk:
            continue
        if inv_id and vault.is_rejected_value(inv_id, clean):
            continue
        if nk in seen:
            continue
        if f" {nk} " in f" {norm_base_pos} ":
            continue
        added = _add(clean, is_excl=False)
        if added and not added[2]:
            clean_append.append(clean)
            norm_base_pos = f"{norm_base_pos} {nk}".strip()

    pos_parts = [seen[nk][0] for nk in order if not seen[nk][1]][:32]
    excl_parts = [f"-{seen[nk][0]}" for nk in order if seen[nk][1]][:24]
    clean_target = " ".join(pos_parts + excl_parts).strip()
    return clean_target or raw_base[:240], clean_append


def perform_investigation(
    target,
    name="",
    run_searx=True,
    run_sf=True,
    run_socmint=True,
    auto_archive=True,
    auto_forensics=True,
    preset="general",
    categories="general",
    sf_usecase="passive",
    autopivot_depth=2,
    inv_id=None,
    append_tokens=None,
    run_external_enrichments=True,
    searxng_engines=None,
    enrichment_job_id=None,
):
    """Orchestre une investigation complète ou limite ses enrichissements automatiques à SearXNG.

    Spec 06 (cahier UX §6.1) — Mode incrémental : si `inv_id` désigne un dossier existant de
    `investigations.json` et `append_tokens` une liste de nouveaux tags, le dossier est
    réutilisé (aucun nouveau dossier créé), seules les requêtes delta inédites sont lancées
    (cache `external_call_cache` anti-doublon), les nouvelles entrées sont marquées
    `qual:delta_new` et la reclassification met à jour S_graph / S_corr (corroboration).
    `run_external_enrichments=False` garde SearXNG activable et neutralise les autres
    démarrages automatiques externes, dont la rotation Sentinel et les sondes de santé.
    """
    target = str(target or "").strip()
    if not target:
        return {"ok": False, "error": "Veuillez saisir une cible."}
    try:
        searxng_engines = investigation_service.validate_searxng_engines(
            [] if searxng_engines is None else searxng_engines
        )
    except ValueError as exc:
        return {"ok": False, "error": str(exc)}
    if run_searx and searxng_engines:
        engine_error = searxng_engine_selection_error(searxng_engines)
        if engine_error:
            return {"ok": False, "error": engine_error, "search_status": "degraded"}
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
        base_clean, _ = sanitize_target_tokens(base_target, None, inv_id=inv_id)
        target, append_tokens = sanitize_target_tokens(base_clean, append_tokens, inv_id=inv_id)
        base_target = base_clean
        name = str(name or "").strip() or str(existing_inv.get("name") or f"OSINT - {base_target[:80]}")
    else:
        target, _ = sanitize_target_tokens(target, None, inv_id="")
    name = str(name or "").strip() or f"OSINT - {target[:80]}"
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

    if run_external_enrichments:
        health = get_global_health()
        vpn_ip = health["services"]["sentinel"]["public_ip"].get("ip", "Inconnue")
    else:
        # Le mode limité ne sonde pas non plus les services locaux de santé.
        vpn_ip = "Inconnue"

    # Tolérance aux erreurs : chaque étape est isolée, une erreur n'abandonne plus
    # toute la recherche (les résultats partiels + le dossier restent sauvegardés).
    step_errors = []
    pending_enrichments = []

    # Dossier persisté AVANT SearXNG/SpiderFoot : inv_id est disponible pour
    # l'historique executed_queries et un crash réseau ne perd jamais le dossier.
    if not incremental:
        inv_id = uuid.uuid4().hex[:12]
        _upsert_investigation({
            "id": inv_id,
            "name": name,
            "target": target,
            "target_type": ttype,
            "created_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
            "vpn_ip": vpn_ip,
            "dork_preset": preset,
            "sf_usecase": sf_usecase if run_external_enrichments and run_sf else None,
            "searxng_queries": [],
            "searxng_count": 0,
            "searxng_results": [],
            "entities": {},
            "notes": "",
            "saved_early": True,
        })
    elif append_tokens:
        # Faire évoluer la cible racine du dossier pour intégrer les nouveaux tags comme qualificateurs
        try:
            vault.extend_investigation_root_target(inv_id, target)
        except Exception as exc:
            step_errors.append(f"root_target: {exc}")

    # Exécution PARALLÈLE et tolérante aux erreurs de SearXNG + SpiderFoot :
    # si l'un échoue ou termine vite, l'autre poursuit sans blocage.
    def _exec_searx():
        if not run_searx:
            return None
        if incremental and append_tokens:
            return run_delta_searxng(
                base_target,
                append_tokens,
                target,
                preset=preset,
                categories=categories,
                inv_id=inv_id,
                allow_vpn_rotate=run_external_enrichments,
                searxng_engines=searxng_engines,
            )
        return run_unified_searxng(
            target,
            preset=preset,
            categories=categories,
            inv_id=inv_id,
            allow_vpn_rotate=run_external_enrichments,
            searxng_engines=searxng_engines,
        )

    def _exec_sf():
        if not run_external_enrichments or not run_sf:
            return None
        return sf_start_scan(name, sf_target, usecase=sf_usecase)

    searx_res = None
    sf_res = None
    with ThreadPoolExecutor(max_workers=2) as pool:
        fut_searx = pool.submit(_exec_searx) if run_searx else None
        fut_sf = pool.submit(_exec_sf) if run_external_enrichments and run_sf else None
        if fut_searx is not None:
            try:
                searx_res = fut_searx.result()
            except Exception as exc:
                step_errors.append(f"searxng: {exc}")
                log_activity("searxng", f"Erreur SearXNG isolée (poursuite sans) : {exc}", level="error")
                searx_res = None
        if fut_sf is not None:
            try:
                sf_res = fut_sf.result()
                if isinstance(sf_res, dict) and sf_res.get("ok") and sf_res.get("scan_id"):
                    pending_enrichments.append("spiderfoot")
                    if enrichment_job_id:
                        set_enrichment_job_monitors(enrichment_job_id, spiderfoot_requested=True)
                if isinstance(sf_res, dict) and not sf_res.get("ok"):
                    sf_err = str(sf_res.get("error") or "service indisponible (profil 'full' requis)")
                    step_errors.append(f"spiderfoot: {sf_err}")
                    log_activity("spiderfoot", f"SpiderFoot non démarré (isolé) : {sf_err}", level="warn")
            except Exception as exc:
                step_errors.append(f"spiderfoot: {exc}")
                log_activity("spiderfoot", f"Erreur SpiderFoot isolée (poursuite sans) : {exc}", level="error")
                sf_res = {"ok": False, "error": str(exc)}
    # Boucle d'auto-enrichissement : la requête saisie alimente aussi l'index des termes
    # (ex. « colmar 68000 » apprend 68000 -> colmar -> haut-rhin) — rattachée au dossier
    # courant pour apparaître dans « Organiser par : ».
    # Boucle nom+prénom : « guillaume anguenot » apprend que guillaume ↔ anguenot.
    vault.learn_cooccurrences_from_text(target, source="query", inv_id=str(inv_id or ""))
    vault.learn_name_pairing(target, inv_id=str(inv_id or ""))
    classified_results = []
    stored_new = 0
    stored_source_keys = set()
    if searx_res and searx_res.get("results"):
        to_store = []
        for r in searx_res["results"][:150]:
            try:
                cl = taxonomy.classify_and_tag(
                    title=r.get("title", ""),
                    url=r.get("url", ""),
                    snippet=r.get("content", ""),
                    source="searxng",
                    target_spec=target_spec,
                )
            except Exception as exc:
                step_errors.append(f"classify: {exc}")
                continue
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
            result_engines = r.get("engines") or []
            if isinstance(result_engines, str):
                result_engines = [result_engines]
            result_engine = str(r.get("engine") or ", ".join(str(value) for value in result_engines))
            result_url = str(r.get("url") or "")
            item_to_store = {
                "source": "searxng",
                "title": r.get("title", ""),
                "value": result_url,
                "url": result_url,
                "snippet": r.get("content", ""),
                "engine": result_engine,
                "observed_at": r.get("publishedDate") or "",
            }
            if incremental:
                item_to_store["tags"] = ["qual:delta_new"]
            to_store.append(item_to_store)
            if result_url and result_engine:
                stored_source_keys.add((result_url, result_engine))
        # Classement immédiat du plus probablement pertinent au moins pertinent
        classified_results.sort(
            key=lambda x: (-float(x.get("anchor_score") or 0.0), -len(x.get("matched_qualifiers") or ()))
        )
        try:
            stored_new = vault.store_findings(inv_id, target, to_store)
        except Exception as exc:
            step_errors.append(f"store_findings: {exc}")
            log_activity("vault", f"Erreur stockage isolée (poursuite) : {exc}", level="error")
        if stored_source_keys and searx_res:
            contact_entities = (searx_res.get("entities") or {}).get("contacts") or []
            source_contacts = [
                contact
                for contact in contact_entities
                if isinstance(contact, dict)
                and contact.get("source_url")
                and contact.get("engine")
                and (str(contact["source_url"]), str(contact["engine"])) in stored_source_keys
            ]
            # Les faits historiques extraits restent réservés aux correspondances
            # lexicales complètes; les autres contacts restent des candidats de revue.
            contact_facts = [dict(contact) for contact in source_contacts if contact.get("identity_match") == "name_match"]
            if contact_facts:
                try:
                    contact_write = vault.store_identity_contact_facts(inv_id, contact_facts)
                    skipped_contacts = int(contact_write.get("skipped") or 0)
                    if skipped_contacts:
                        step_errors.append(f"contact_store: {skipped_contacts} contact(s) without a matching source finding")
                except Exception as exc:
                    step_errors.append(f"contact_store: {exc}")
            if source_contacts:
                candidate_inputs = [
                    {
                        "entity_type": contact.get("entity_type"),
                        "value_raw": contact.get("value_raw"),
                        "value_norm": contact.get("value_norm"),
                        "source_url": contact.get("source_url"),
                        "engine": contact.get("engine"),
                        "source": contact.get("source") or "searxng",
                        "identity_match": contact.get("identity_match") or "unclassified",
                        "title": contact.get("title") or "",
                        "snippet_ctx": contact.get("snippet_ctx") or "",
                    }
                    for contact in source_contacts
                    if contact.get("entity_type") in ("type:email", "type:phone")
                    and contact.get("value_raw")
                    and contact.get("value_norm")
                ]
                if candidate_inputs:
                    try:
                        stored_candidates = vault.store_identity_contact_candidates(inv_id, candidate_inputs)
                        if not isinstance(stored_candidates, list):
                            stored_candidates = []
                        by_contact_key = {
                            (
                                str(candidate.get("entity_type") or ""),
                                str(candidate.get("value_norm") or ""),
                                str(candidate.get("source_url") or ""),
                                str(candidate.get("engine") or ""),
                            ): candidate
                            for candidate in stored_candidates
                            if isinstance(candidate, dict) and candidate.get("candidate_id") is not None
                        }
                        for contact in source_contacts:
                            candidate = by_contact_key.get((
                                str(contact.get("entity_type") or ""),
                                str(contact.get("value_norm") or ""),
                                str(contact.get("source_url") or ""),
                                str(contact.get("engine") or ""),
                            ))
                            if candidate:
                                contact["candidate_id"] = candidate["candidate_id"]
                                if candidate.get("review_status"):
                                    contact["review_status"] = candidate["review_status"]
                    except Exception as exc:
                        step_errors.append(f"contact_candidate_store: {exc}")
        if run_external_enrichments and auto_archive:
            # Anti-gaspillage d'archives scellées : seules les cibles directes (S_anchor >= 0.85) sont archivées
            try:
                high_signal = [r for r in classified_results if float(r.get("anchor_score") or 0.0) >= 0.85]
                if high_signal:
                    on_complete = _track_enrichment_callback(enrichment_job_id, "archive")
                    try:
                        started = vault.archive_batch_async(
                            high_signal[:5], inv_id=inv_id, target=target, vpn_ip=vpn_ip,
                            on_complete=on_complete,
                        )
                        if started is not False:
                            pending_enrichments.append("archive")
                        elif on_complete:
                            on_complete(failed=True)
                    except Exception:
                        if on_complete:
                            on_complete(failed=True)
                        raise
            except Exception as exc:
                step_errors.append(f"archive: {exc}")
        if run_external_enrichments and auto_forensics:
            try:
                docs_signal = [r for r in classified_results if float(r.get("anchor_score") or 0.0) >= 0.70]
                started = run_auto_forensics_async(
                    docs_signal or classified_results, inv_id=inv_id, target=target,
                    enrichment_job_id=enrichment_job_id,
                )
                if started:
                    pending_enrichments.append("forensics")
            except Exception as exc:
                step_errors.append(f"forensics: {exc}")

    # Audit Web-Check passif automatique si la cible (ou un domaine extrait) est un domaine
    if run_external_enrichments:
        try:
            if ttype == "domain":
                on_complete = _track_enrichment_callback(enrichment_job_id, "webcheck")
                try:
                    started = vault._run_webcheck_async(
                        target_spec["core_entity"], inv_id, target, on_complete=on_complete,
                    )
                    if started is not False:
                        pending_enrichments.append("webcheck")
                    elif on_complete:
                        on_complete(failed=True)
                except Exception:
                    if on_complete:
                        on_complete(failed=True)
                    raise
                log_activity("webcheck", f"Audit passif TLS/HTTP lancé en arrière-plan pour {target_spec['core_entity']}")
            elif target_spec["domains"]:
                on_complete = _track_enrichment_callback(enrichment_job_id, "webcheck")
                try:
                    started = vault._run_webcheck_async(
                        target_spec["domains"][0], inv_id, target, on_complete=on_complete,
                    )
                    if started is not False:
                        pending_enrichments.append("webcheck")
                    elif on_complete:
                        on_complete(failed=True)
                except Exception:
                    if on_complete:
                        on_complete(failed=True)
                    raise
        except Exception as exc:
            step_errors.append(f"webcheck: {exc}")

    # Enrichissements asynchrones isolés un par un (une panne ne bloque jamais les autres)
    def _run_isolated(label, fn):
        try:
            started = fn()
            if started is not False:
                pending_enrichments.append(label)
        except Exception as exc:
            step_errors.append(f"{label}: {exc}")

    if run_external_enrichments and run_socmint and ttype in ("username", "email"):
        _run_isolated("socmint", lambda: run_socmint_async(
            target_spec["core_entity"], inv_id, enrichment_job_id=enrichment_job_id,
        ))
    if run_external_enrichments and ttype == "email":
        _run_isolated("gravatar", lambda: _start_tracked_background(
            enrichment_job_id, "gravatar", enrich_email_gravatar,
            args=(target_spec["core_entity"], inv_id, target),
        ))
    emails_to_enrich = target_spec["emails"][:2] if run_external_enrichments else []
    for em in emails_to_enrich:
        if em != target_spec["core_entity"]:
            if run_socmint:
                _run_isolated("socmint", lambda e=em: run_socmint_async(
                    e, inv_id, enrichment_job_id=enrichment_job_id,
                ))
            _run_isolated("gravatar", lambda e=em: _start_tracked_background(
                enrichment_job_id, "gravatar", enrich_email_gravatar,
                args=(e, inv_id, target),
            ))
    if run_external_enrichments and run_socmint:
        for handle in target_spec["usernames"][:2]:
            if handle != target_spec["core_entity"]:
                _run_isolated("socmint", lambda h=handle: run_socmint_async(
                    h, inv_id, enrichment_job_id=enrichment_job_id,
                ))
    if run_external_enrichments and ttype == "person":
        _run_isolated("person_enrich", lambda: run_person_enrichments_async(
            target_spec, inv_id, run_socmint=run_socmint, enrichment_job_id=enrichment_job_id,
        ))
    if run_external_enrichments:
        _run_isolated("github", lambda: run_github_enrichment_async(
            target_spec["core_entity"], inv_id, enrichment_job_id=enrichment_job_id,
        ))
        _run_isolated("deep_sources", lambda: run_deep_sources_async(
            target_spec, inv_id, classified_results, enrichment_job_id=enrichment_job_id,
        ))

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
        inv.pop("saved_early", None)
        inv["updated_at"] = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        _upsert_investigation(inv)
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
            "sf_usecase": sf_usecase if run_external_enrichments and run_sf else None,
            "spiderfoot_scan_id": sf_res.get("scan_id") if (sf_res and sf_res.get("ok")) else None,
            "searxng_queries": searx_res.get("queries", []) if searx_res else [],
            "searxng_count": searx_res.get("count", 0) if searx_res else 0,
            "searxng_results": classified_results,
            "entities": searx_res.get("entities", {}) if searx_res else {},
            "notes": "",
        }

        inv.pop("saved_early", None)
        inv["updated_at"] = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        _upsert_investigation(inv)

    delta_info = None
    if incremental:
        # Re-scoring complet du dossier existant (S_graph, S_corr, familles, clusters) avec les nouveaux tags
        try:
            reclass = vault.reclassify_investigation(inv_id=inv_id)
            delta_info = {
                "inv_id": inv_id,
                "append_tokens": append_tokens,
                "new_findings": stored_new,
                "queries": searx_res.get("queries", []) if searx_res else [],
                "reclassified": reclass.get("reclassified", 0),
            }
            log_activity("taxonomy", f"Reclassification post-delta ({reclass.get('reclassified', 0)} découvertes) sur inv {inv_id}")
        except Exception as exc:
            step_errors.append(f"reclassify: {exc}")

    try:
        tree_res = vault.get_vault_tree(inv_id=inv_id) if (classified_results or incremental) else {"ok": True, "inv_id": inv_id, "stats": {}, "tree": []}
    except Exception as exc:
        step_errors.append(f"tree: {exc}")
        tree_res = {"ok": True, "inv_id": inv_id, "stats": {}, "tree": []}

    # Lancement automatique de l'Auto-Pivot récursif multi-niveaux si configuré (> 0),
    # même si SearXNG initial est vide ou désactivé (attente brève des enrichissements async).
    ap_depth = max(0, min(5, int(autopivot_depth or 0))) if run_external_enrichments else 0
    ap_res = None
    if ap_depth > 0:
        try:
            ap_res = start_autopivot(
                inv_id,
                max_depth=ap_depth,
                max_pivots=5,
                min_confidence=0.55,
                wait_for_enrichments=(not bool(classified_results)),
            )
            if ap_res.get("started") or ap_res.get("already_running"):
                pending_enrichments.append("autopivot")
                if enrichment_job_id:
                    set_enrichment_job_monitors(
                        enrichment_job_id,
                        spiderfoot_requested=bool(sf_res and sf_res.get("ok") and sf_res.get("scan_id")),
                        autopivot_requested=True,
                    )
            log_activity("autopivot", f"Auto-Pivot récursif automatique lancé ({ap_depth} niveaux) sur '{target_spec['core_entity']}'")
        except Exception as exc:
            step_errors.append(f"autopivot: {exc}")

    enrichment_job_projection = None
    if enrichment_job_id:
        set_enrichment_job_monitors(
            enrichment_job_id,
            spiderfoot_requested=bool(sf_res and sf_res.get("ok") and sf_res.get("scan_id")),
            autopivot_requested=bool(ap_res and (ap_res.get("started") or ap_res.get("already_running"))),
        )
        enrichment_job_projection = enrichment_job_status(enrichment_job_id)

    try:
        correlations = vault.get_critical_correlations(inv_id=inv_id)
    except Exception as exc:
        step_errors.append(f"correlations: {exc}")
        correlations = []

    enrichment_summary = investigation_service.summarize_enrichment_status(
        pending_enrichments=pending_enrichments,
        errors=step_errors,
        upstream_incomplete=(
            searx_res.get("incomplete_enrichments") or [] if isinstance(searx_res, dict) else []
        ),
        upstream_degraded=(
            bool(searx_res.get("enrichment_incomplete")) if isinstance(searx_res, dict) else False
        ),
    )

    searxng_status = (
        searx_res.get("search_status", "not_run") if isinstance(searx_res, dict)
        else ("degraded" if run_searx else "not_run")
    )
    automatic_tasks_suppressed = []
    if not run_external_enrichments:
        automatic_tasks_suppressed = [
            "spiderfoot",
            "socmint",
            "auto_archive",
            "forensics",
            "webcheck",
            "gravatar_dhash",
            "person_enrich",
            "github",
            "deep_sources",
            "keyless_sources",
            "auto_pivot",
            "sentinel_vpn_rotation",
            "service_health_probes",
        ]

    response = {
        "ok": True,
        "investigation": inv,
        "searxng": searx_res,
        "search_status": searxng_status,
        "enrichment_controls": {
            "searxng": {
                "requested": bool(run_searx),
                "status": searxng_status,
                "engines": list(searxng_engines),
            },
            "external_enrichments": {
                "requested": bool(run_external_enrichments),
                "status": "enabled" if run_external_enrichments else "ignored",
            },
            "automatic_tasks_suppressed": automatic_tasks_suppressed,
        },
        "engine_status": searx_res.get("engine_status", {}) if isinstance(searx_res, dict) else {},
        "identity_status": (
            searx_res.get("identity_status", "not_run") if isinstance(searx_res, dict)
            else ("degraded" if run_searx and ttype in ("person", "username") else "not_run")
        ),
        **enrichment_summary,
        "spiderfoot": sf_res,
        "correlations": correlations,
        "tree": tree_res,
        "autopivot": ap_res,
        "auto_archiving": bool(run_external_enrichments and auto_archive and classified_results),
        "delta": delta_info,
        "incremental": incremental,
        "errors": step_errors,
    }
    if enrichment_job_projection:
        response.update(enrichment_job_projection)
    return response


def run_deep_sources_async(target_spec, inv_id, classified_results=None, enrichment_job_id=None):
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
        # Garde-fou global : une source deep web en panne n'interrompt jamais le worker
        try:
            _worker_inner()
        except Exception as exc:
            try:
                log_activity("deep_sources", "Erreur deep web isolée.", level="error")
            except Exception:
                pass
            return {"ok": False}
        return {"ok": True}

    def _worker_inner():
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

    return _start_tracked_background(enrichment_job_id, "deep_sources", _worker)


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
        try:
            plan = pivot_playbooks.plan_zero_key_auto_pivot(et, val, depth=depth, seen=seen, core_entity=core_entity or val)
        except Exception as exc:
            executed.append({"entity_type": et, "entity_norm": val, "depth": depth, "error": str(exc)})
            continue
        if plan["skipped"]:
            continue
        seen.add((plan["entity_type"], plan["entity_norm"]))
        otype = plan["entity_type"].replace("type:", "")

        def _kl(src, v, _otype=otype, _val=val):
            try:
                return keyless_providers.enrich_observable(
                    _otype, _val, inv_id=inv_id, target=core_entity or _val, sources=[src]
                ).get("results", []) or []
            except Exception:
                return []

        def _dw(q, _val=val):
            # Un moteur darkweb en panne ne doit JAMAIS tuer le pivot en cours
            try:
                r = darkweb.search_darkweb_service(q, inv_id=inv_id, target=_val)
                return (r or {}).get("results", []) or []
            except Exception as exc:
                log_activity("darkweb", f"Erreur darkweb isolée pendant le pivot '{q}' : {exc}", level="error")
                return []

        def _soc(mode, v, _inv=inv_id):
            try:
                path = "/enum/username" if mode == "enum_username" else "/enum/email"
                key = "username" if mode == "enum_username" else "email"
                payload = {key: v}
                if _inv and _SOCMINT_CALLBACK_ENABLED:
                    payload["callback_url"] = f"http://127.0.0.1:{HUB_PORT}/api/socmint/callback?inv_id={urllib.parse.quote(_inv)}"
                    payload["callback_token"] = SOCMINT_CALLBACK_TOKEN
                r = http_json(f"{SOCMINT_URL}{path}", method="POST", data=payload, timeout=60, follow_redirects=False)
                if r.get("ok") and isinstance(r.get("json"), dict):
                    return r["json"].get("results", []) or []
            except Exception:
                pass
            return []

        try:
            res = pivot_playbooks.execute_zero_key_auto_pivot(plan, keyless_fn=_kl, darkweb_fn=_dw, socmint_fn=_soc)
        except Exception as exc:
            executed.append({"entity_type": et, "entity_norm": val, "depth": depth, "error": str(exc)})
            continue
        total += int(res.get("findings_produced", 0))
        executed.append({
            "entity_type": plan["entity_type"], "entity_norm": plan["entity_norm"],
            "depth": depth, "actions_run": res.get("actions_run", []),
            "findings_produced": res.get("findings_produced", 0), "errors": res.get("errors", []),
        })
        if inv_id:
            try:
                for nt, nv in res.get("next_observables", [])[:10]:
                    if depth + 1 <= max_depth:
                        vault.enqueue_pivot(inv_id, nt, nv, depth=depth + 1, priority_score=0.8)
                        queue.append((nt, nv, depth + 1))
            except Exception as exc:
                executed.append({"entity_type": et, "entity_norm": val, "depth": depth, "error": f"enqueue: {exc}"})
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


def dispatch_mcp(payload, actor="mcp_agent"):
    """Connecte les outils MCP aux fonctions réelles du Hub."""

    def _is_validated(f) -> bool:
        # Spec V2 §10.2 : seules les preuves validées sont propagées par défaut
        return str((f or {}).get("triage_status") or (f or {}).get("triage_state") or "").strip().lower() in ("validated",)

    def _validated_only(args) -> bool:
        # défaut True (spec V2 §10.2) ; include_unvalidated=true pour tout voir (usage interne)
        if args.get("include_unvalidated"):
            return False
        return bool(args.get("validated_only", True))

    def _filter_tree_validated(nodes):
        out = []
        for nd in nodes or []:
            if not isinstance(nd, dict):
                continue
            kept_children = _filter_tree_validated(nd.get("children"))
            leaves = [lf for lf in (nd.get("leaves") or []) if _is_validated(lf)]
            if leaves or kept_children:
                nd = dict(nd)
                nd["leaves"] = leaves
                nd["children"] = kept_children
                out.append(nd)
        return out

    def _tool_search(args):
        res = vault.search_vault(
            query=str(args.get("query", "")),
            category=str(args.get("category", "all")),
            tags=str(args.get("tags", "")),
        )
        if _validated_only(args) and isinstance(res, dict):
            total = len(res.get("findings", []) or [])
            res = dict(res)
            res["findings"] = [f for f in res.get("findings", []) if _is_validated(f)]
            res["total_findings"] = total
            res["validated_only"] = True
        return res

    def _tool_get_tree(args):
        res = vault.get_vault_tree(
            inv_id=str(args.get("inv_id", "")),
            family=str(args.get("family", "")),
            tags=str(args.get("tags", "")),
            max_depth=int(args.get("max_depth", 7) or 7),
            min_split=int(args.get("min_split", 6) or 6),
        )
        if _validated_only(args) and isinstance(res, dict):
            res = dict(res)
            res["tree"] = _filter_tree_validated(res.get("tree"))
            prof = res.get("profiles")
            if isinstance(prof, dict) and prof.get("root"):
                kept = _filter_tree_validated([prof["root"]])
                if kept:
                    prof = dict(prof)
                    prof["root"] = kept[0]
                    res["profiles"] = prof
            res["validated_only"] = True
        return res

    def _tool_investigate(args):
        run_searx = args.get("run_searxng", True)
        run_external_enrichments = args.get("run_external_enrichments", True)
        try:
            searxng_engines = investigation_service.validate_searxng_engines(
                args["searxng_engines"] if "searxng_engines" in args else []
            )
        except ValueError as exc:
            return {"ok": False, "error": str(exc)}
        if not isinstance(run_searx, bool):
            return {"ok": False, "error": "run_searxng doit être un booléen."}
        if not isinstance(run_external_enrichments, bool):
            return {
                "ok": False,
                "error": "run_external_enrichments doit être un booléen.",
            }
        if run_searx and searxng_engines:
            engine_error = searxng_engine_selection_error(searxng_engines)
            if engine_error:
                return {"ok": False, "error": engine_error}
        return perform_investigation(
            target=str(args.get("target", "")),
            preset=str(args.get("dork_preset", "general")),
            sf_usecase=str(args.get("sf_usecase", "passive")),
            autopivot_depth=int(args.get("autopivot_depth", 2) or 0),
            run_searx=run_searx,
            run_external_enrichments=run_external_enrichments,
            searxng_engines=searxng_engines,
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

    # Plan d'amélioration §1.5 : la passerelle délègue le plan de contrôle à la
    # couche de services unifiée (aucune logique métier dupliquée ici).
    import control_service
    handlers = {
        "osint_search_vault": _tool_search,
        "osint_get_tree": _tool_get_tree,
        "osint_investigate": _tool_investigate,
        "osint_archive_url": _tool_archive,
        "osint_get_correlations": _tool_correlations,
        "osint_vpn_rotate": _tool_vpn_rotate,
        "osint_explain_investigation": _tool_explain,
        "osint_parse_entropy": _tool_parse_entropy,
        "osint_get_portrait": _tool_get_portrait,
    }
    handlers.update(control_service.mcp_tool_handlers(actor=str(actor or "mcp_agent")))
    return mcp_server.handle_mcp_request(payload, handlers, resources=control_service.mcp_resources())


def initialize_runtime_storage():
    """Initialize private Hub stores and migrate keyless cache before serving requests."""
    apikeys._secure_data_dir()
    vault.init_db()
    keyless_cache.get_cache()


class HubHandler(BaseHTTPRequestHandler):
    def _send_json(self, payload, status=200):
        body = json.dumps(payload, ensure_ascii=False, default=str).encode("utf-8")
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
        try:
            length = http_router.validate_post_request(self, allow_socmint_callback=True)
        except http_router.RequestBodyError as exc:
            self._send_json({"ok": False, "error": str(exc)}, status=exc.status)
            return None
        if length == 0:
            return {}
        raw_bytes = self.rfile.read(length)
        if len(raw_bytes) != length:
            self._send_json({"ok": False, "error": "Corps JSON incomplet."}, status=400)
            return None
        try:
            body = json.loads(raw_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._send_json({"ok": False, "error": "JSON invalide."}, status=400)
            return None
        if not isinstance(body, dict):
            self._send_json({"ok": False, "error": "Le corps JSON doit être un objet."}, status=400)
            return None
        return body

    def do_GET(self):
        # Délègue à http_router.dispatch_get via handle_get_safe (garde-fou : JSON 500 garanti)
        http_router.handle_get_safe(self)

    def do_POST(self):
        # Délègue à http_router.dispatch_post via handle_post_safe (garde-fou : JSON 500 garanti)
        http_router.handle_post_safe(self)

    def _send_method_not_allowed(self):
        body = b'{"ok":false,"error":"Method Not Allowed"}'
        self.send_response(405)
        self.send_header("Allow", "GET, POST")
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_HEAD(self):
        self._send_method_not_allowed()

    def do_OPTIONS(self):
        self._send_method_not_allowed()

    def do_PUT(self):
        self._send_method_not_allowed()

    def do_PATCH(self):
        self._send_method_not_allowed()

    def do_DELETE(self):
        self._send_method_not_allowed()

    def log_message(self, fmt, *args):
        method = "OTHER"
        status = "unknown"
        if args:
            request_line = args[0]
            if isinstance(request_line, str) and request_line:
                candidate = request_line.split(" ", 1)[0].upper()
                if candidate in {"GET", "POST", "HEAD", "OPTIONS", "PUT", "PATCH", "DELETE"}:
                    method = candidate
            if len(args) > 1:
                try:
                    status_code = int(args[1])
                    if 100 <= status_code <= 599:
                        status = str(status_code)
                except (TypeError, ValueError):
                    pass
        print(f"[osint-hub] HTTP method={method} status={status}", flush=True)


def _start_archivebox_filter_proxy():
    """Bind and start the local egress filter before exposing the Hub port."""
    bind_host = os.environ.get("ARCHIVEBOX_PROXY_HOST", "127.0.0.1").strip()
    raw_bind_port = os.environ.get("ARCHIVEBOX_PROXY_PORT", "8096").strip()
    if not bind_host:
        raise ValueError("ARCHIVEBOX_PROXY_HOST ne peut pas être vide.")
    if not raw_bind_port.isascii() or not raw_bind_port.isdecimal():
        raise ValueError("ARCHIVEBOX_PROXY_PORT doit être un entier entre 1 et 65535.")
    bind_port = int(raw_bind_port)
    if not 1 <= bind_port <= 65535:
        raise ValueError("ARCHIVEBOX_PROXY_PORT doit être un entier entre 1 et 65535.")

    proxy = url_security.FilteringProxy(bind_host=bind_host, bind_port=bind_port)
    try:
        return proxy.start()
    except BaseException:
        proxy.close()
        raise


def _run_hub_server(*, http_server_factory=ThreadingHTTPServer):
    """Start the egress filter first, then serve the Hub until a signal arrives."""
    proxy = _start_archivebox_filter_proxy()
    server = None
    shutdown_thread = None
    original_handlers = {}
    shutdown_requested = threading.Event()
    try:
        initialize_runtime_storage()
        server = http_server_factory(("0.0.0.0", HUB_PORT), HubHandler)

        def _handle_shutdown(signum, frame):
            nonlocal shutdown_thread
            if shutdown_requested.is_set():
                return
            shutdown_requested.set()
            signal_name = "SIGTERM" if signum == signal.SIGTERM else "SIGINT"
            print(f"[osint-hub] Arrêt propre ({signal_name}).", flush=True)
            # BaseServer.shutdown() waits for serve_forever() to exit, so it
            # must run outside that loop's thread (the main thread here).
            shutdown_thread = threading.Thread(
                target=server.shutdown,
                name="hub-http-shutdown",
                daemon=True,
            )
            shutdown_thread.start()

        for signum in (signal.SIGTERM, signal.SIGINT):
            original_handlers[signum] = signal.signal(signum, _handle_shutdown)

        print(f"[osint-hub] Filtering proxy listening on {proxy.url}", flush=True)
        print(f"[osint-hub] Command Center listening on 0.0.0.0:{HUB_PORT}", flush=True)
        server.serve_forever()
    finally:
        try:
            for signum, handler in original_handlers.items():
                signal.signal(signum, handler)
        finally:
            try:
                if server is not None:
                    server.server_close()
            finally:
                try:
                    if shutdown_thread is not None:
                        shutdown_thread.join()
                finally:
                    proxy.close()


if __name__ == "__main__":
    _run_hub_server()
