#!/usr/bin/env python3
"""
Couche de services unifiée du plan de contrôle — plan d'amélioration §1.2/§1.3.

Point d'entrée unique partagé par l'API REST `/api/v1/control/*`
(`routes/control_api_routes.py`) et la passerelle MCP (`app.dispatch_mcp`) :
aucune logique métier dupliquée entre les deux façades.

- Cycle de vie des enquêtes (liste/création/activation/export avec métriques)
- Orchestration des jobs connecteurs (jobs asynchrones suivis en SSE, budget)
- Coffre/arbre/pivots (état LLM, ajout d'entité, pivot, corrélation)
- Pilotage UI via `ui_controller.UIController`
- Gouvernance OPSEC via `opsec_router` + `tor_control`

100 % bibliothèque standard Python 3.11. `app` n'est importé que dans les
fonctions (évite tout import circulaire au démarrage).
"""

import hashlib
import json
import re
import threading
import time
import uuid

import agent_audit
import apikeys
import connector_result
import export_service
import error_privacy
import keyless_cache
import opsec_router
import pivot_engine
import sse_bus
import ui_controller
import vault
from connectors import registry as connectors_registry


# ---------------------------------------------------------------------------
# Verrous de sécurité : actions destructives -> human_confirmed ou pending_approval
# ---------------------------------------------------------------------------
_PENDING_LOCK = threading.Lock()
_PENDING_APPROVALS = []
_AUDIT_SAFE_ERROR_KINDS = frozenset({
    "internal_error", "storage_unavailable", "tracking_unavailable", "investigation_failed",
    "purge_incomplete", "purge_result_invalid", "renderer_unavailable", "connector_failed",
})


def _audit_value_shape(value):
    """Summarize input/result shape without retaining keys or user-provided values."""
    if isinstance(value, dict):
        return {"shape": "object", "field_count": len(value)}
    if isinstance(value, (list, tuple)):
        return {"shape": "array", "item_count": len(value)}
    if isinstance(value, str):
        return {"shape": "string", "length": len(value)}
    if value is None:
        return {"shape": "null"}
    if isinstance(value, bool):
        return {"shape": "boolean"}
    if isinstance(value, (int, float)):
        return {"shape": "number"}
    return {"shape": "other"}


def _safe_audit_actor(actor):
    """Keep the authenticated agent label while removing control characters."""
    value = str(actor or "agent")
    value = "".join(char for char in value if ord(char) >= 0x20 and ord(char) != 0x7F)
    return value[:80] or "agent"


def _audit_result_summary(result, ok):
    summary = {"outcome": "success" if ok else "failure", **_audit_value_shape(result)}
    if isinstance(result, dict):
        error_kind = result.get("error_kind")
        if isinstance(error_kind, str) and error_kind in _AUDIT_SAFE_ERROR_KINDS:
            summary["error_kind"] = error_kind
        correlation_id = result.get("correlation_id")
        if isinstance(correlation_id, str) and re.fullmatch(r"[a-f0-9]{16}", correlation_id):
            summary["correlation_id"] = correlation_id
    return summary


def _safe_purge_summary(purge):
    purge = purge if isinstance(purge, dict) else {}
    safe_counts = {}
    counts = purge.get("deleted_rows")
    if isinstance(counts, dict):
        for key, value in counts.items():
            if not isinstance(key, str) or not re.fullmatch(r"[A-Za-z0-9_:.-]{1,80}", key):
                continue
            try:
                safe_counts[key] = max(0, int(value))
            except (TypeError, ValueError):
                continue
    reasons = {
        "archivebox_external_retained", "keyless_cache_purge_failed",
        "local_dossier_cleanup_failed", "renderer_snapshot_shared_retained",
    }
    partial = purge.get("partial_reasons")
    return {
        "complete": False,
        "partial": True,
        "retryable": bool(purge.get("retryable")),
        "deleted_rows": safe_counts,
        "deleted_files": _safe_nonnegative_int(purge.get("deleted_files")),
        "retained_external_archives": _safe_nonnegative_int(purge.get("retained_external_archives")),
        "retained_shared_snapshots": _safe_nonnegative_int(purge.get("retained_shared_snapshots")),
        "partial_reasons": [reason for reason in partial if isinstance(reason, str) and reason in reasons]
        if isinstance(partial, list) else [],
    }


def _safe_nonnegative_int(value):
    try:
        return max(0, int(value or 0))
    except (TypeError, ValueError):
        return 0


def require_human_confirmation(action: str, detail: dict = None) -> dict:
    """Verrou de sécurité §1.5 : action sensible sans `human_confirmed=True`."""
    entry = {
        "id": "pend_" + uuid.uuid4().hex[:10],
        "action": str(action)[:120],
        "detail": detail if isinstance(detail, dict) else {},
        "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "status": "pending_approval",
    }
    with _PENDING_LOCK:
        _PENDING_APPROVALS.append(entry)
        _PENDING_APPROVALS[:] = _PENDING_APPROVALS[-50:]
    try:
        sse_bus.publish("_global", "control.ui.notify", {
            "action": "notify",
            "payload": {
                "level": "warning",
                "title": f"Approbation humaine requise : {entry['action']}",
                "message": "Action de l'agent IA en attente de confirmation (human_confirmed=true).",
            },
        })
    except Exception:
        pass
    return {"ok": False, "pending_approval": True, "approval": entry}


def list_pending_approvals() -> dict:
    with _PENDING_LOCK:
        return {"ok": True, "pending": list(_PENDING_APPROVALS)}


def resolve_pending_approval(approval_id: str, approved: bool) -> dict:
    with _PENDING_LOCK:
        for entry in _PENDING_APPROVALS:
            if entry["id"] == approval_id:
                entry["status"] = "approved" if approved else "rejected"
                return {"ok": True, "approval": entry}
    return {"ok": False, "error": "Approbation introuvable."}


# ---------------------------------------------------------------------------
# A. Cycle de vie des enquêtes
# ---------------------------------------------------------------------------
def _app():
    import app
    return app


def _inv_metrics(inv: dict) -> dict:
    inv_id = str(inv.get("id", ""))
    try:
        res = vault.search_vault(query="", inv_id=inv_id, limit=1)
        findings = vault.get_vault_stats()
        tree = vault.get_vault_tree(inv_id=inv_id)
        stats = tree.get("stats", {})
        payload = json.dumps({"id": inv_id, "target": inv.get("target", ""), "stats": stats}, ensure_ascii=False, sort_keys=True)
        integrity = "sha256:" + hashlib.sha256(payload.encode("utf-8")).hexdigest()[:32]
        return {
            "entities": int(stats.get("total_findings", 0) or 0),
            "confidence_global": stats.get("reliability", {}).get("reliability_pct") if isinstance(stats.get("reliability"), dict) else None,
            "integrity_hash": integrity,
            "findings_total": findings.get("findings", 0),
        }
    except Exception as exc:
        correlation_id = error_privacy.log_internal_error("control", "GET", "api.control", exc)
        return {
            "entities": 0,
            "confidence_global": None,
            "integrity_hash": "",
            "error": error_privacy.GENERIC_INTERNAL_ERROR,
            "error_kind": "internal_error",
            "correlation_id": correlation_id,
        }


def list_investigations() -> dict:
    A = _app()
    items = A.load_investigations()
    ui = ui_controller.get_ui_controller().get_state()["ui"]
    active = ui.get("active_inv_id") or (items[0].get("id", "") if items else "")
    out = []
    for inv in items:
        out.append({
            "id": inv.get("id", ""),
            "title": inv.get("title", "") or inv.get("target", ""),
            "target": inv.get("target", ""),
            "tags": inv.get("tags", []),
            "opsec_profile": inv.get("opsec_profile", "hybrid"),
            "created_at": inv.get("created_at", ""),
            "active": inv.get("id", "") == active,
            "metrics": _inv_metrics(inv),
        })
    return {"ok": True, "investigations": out, "active_id": active, "count": len(out)}


def create_investigation(body: dict) -> dict:
    A = _app()
    title = str(body.get("title", "")).strip()
    target = str(body.get("target", "")).strip()
    if not target:
        return {"ok": False, "error": "Champ 'target' requis."}
    tags = body.get("tags") if isinstance(body.get("tags"), list) else []
    tags = [str(t)[:80] for t in tags][:32]
    inv = {
        "id": "inv_" + time.strftime("%Y%m%d_%H%M%S") + "_" + uuid.uuid4().hex[:4],
        "title": title or target,
        "target": target,
        "tags": tags,
        "opsec_profile": str(body.get("opsec_profile", "hybrid") or "hybrid"),
        "created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "notes": "",
    }
    items = A.load_investigations()
    items.insert(0, inv)
    A.save_investigations(items)
    activate_investigation(inv["id"])
    A.log_activity("control", "Dossier créé via API de contrôle.")
    return {"ok": True, "investigation": inv, **list_investigations()}


def activate_investigation(inv_id: str) -> dict:
    A = _app()
    items = A.load_investigations()
    found = next((i for i in items if i.get("id") == inv_id), None)
    if not found:
        return {"ok": False, "error": "Dossier introuvable.", "id": inv_id}
    ui = ui_controller.get_ui_controller()
    ui.update_state(active_inv_id=inv_id, active_view="dossiers")
    ui.apply_command({"action": "navigate_view", "payload": {"view": "dossiers"}}, inv_id=inv_id)
    try:
        sse_bus.publish(inv_id, "investigation.activated", {"inv_id": inv_id, "target": found.get("target", "")})
    except Exception:
        pass
    return {"ok": True, "active_id": inv_id, "target": found.get("target", "")}


def export_investigation(inv_id: str, fmt: str = "json") -> dict:
    A = _app()
    items = A.load_investigations()
    found = next((i for i in items if i.get("id") == inv_id), None)
    if not found:
        return {"ok": False, "error": "Dossier introuvable.", "id": inv_id}
    fmt = str(fmt or "json").lower()
    if fmt not in ("json", "html_bundle", "forensic_archive", "md"):
        return {"ok": False, "error": f"Format non supporté : {fmt}"}
    out_dir = A.DATA_DIR / "dossiers" / inv_id
    out_dir.mkdir(parents=True, exist_ok=True)
    if fmt in ("json", "forensic_archive"):
        raw = export_service.build_sealed_json_export(found, vault)
        path = out_dir / f"export_{int(time.time())}.json"
        path.write_bytes(raw)
    else:
        md = export_service.build_markdown_report(found, vault).encode("utf-8")
        path = out_dir / f"export_{int(time.time())}.md"
        path.write_bytes(md)
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    A.log_activity("control", f"Export dossier terminé (format {fmt}).")
    return {"ok": True, "inv_id": inv_id, "format": fmt, "path": str(path), "sha256": digest, "size_bytes": path.stat().st_size}


def delete_investigation(inv_id: str, human_confirmed: bool = False) -> dict:
    A = _app()
    if not human_confirmed:
        return require_human_confirmation("delete_investigation", {"inv_id": inv_id})
    items = A.load_investigations()
    if not any(i.get("id") == inv_id for i in items):
        return {"ok": False, "error": "Dossier introuvable.", "inv_id": inv_id}
    try:
        purge = vault.purge_investigation_data(inv_id)
    except Exception as exc:
        correlation_id = error_privacy.log_internal_error("control", "OTHER", "api.control", exc)
        return {
            "ok": False,
            "error": error_privacy.GENERIC_INTERNAL_ERROR,
            "error_kind": "purge_incomplete",
            "correlation_id": correlation_id,
        }
    if not isinstance(purge, dict):
        correlation_id = error_privacy.log_internal_error("control", "OTHER", "api.control", "PurgeResultInvalid")
        return {
            "ok": False,
            "error": error_privacy.GENERIC_INTERNAL_ERROR,
            "error_kind": "purge_result_invalid",
            "correlation_id": correlation_id,
        }
    if not purge.get("ok"):
        correlation_id = error_privacy.log_internal_error("control", "OTHER", "api.control", "PurgeIncomplete")
        return {
            "ok": False,
            "error": "La purge est incomplète; le dossier est conservé pour une nouvelle tentative.",
            "error_kind": "purge_incomplete",
            "correlation_id": correlation_id,
            "purge": _safe_purge_summary(purge),
        }
    A.save_investigations([i for i in items if i.get("id") != inv_id])
    return {
        "ok": True,
        "deleted": inv_id,
        **delete_purge_summary(purge),
        "purge": purge,
        "errors": list(purge.get("errors") or []),
    }


def delete_purge_summary(purge: dict) -> dict:
    """Expose partial retention counts so callers cannot report a full deletion."""
    allowed_reasons = {
        "archivebox_external_retained", "keyless_cache_purge_failed",
        "local_dossier_cleanup_failed", "renderer_snapshot_shared_retained",
    }
    raw_reasons = purge.get("partial_reasons")
    reasons = [reason for reason in raw_reasons if isinstance(reason, str) and reason in allowed_reasons] \
        if isinstance(raw_reasons, list) else []
    try:
        retained_external = max(0, int(purge.get("retained_external_archives", 0) or 0))
    except (TypeError, ValueError):
        retained_external = 0
    try:
        retained_snapshots = max(0, int(purge.get("retained_shared_snapshots", 0) or 0))
    except (TypeError, ValueError):
        retained_snapshots = 0
    complete = bool(purge.get("complete", not bool(reasons))) and not reasons and not retained_external and not retained_snapshots
    warnings = []
    if retained_external:
        warnings.append(f"{retained_external} archive(s) externes ArchiveBox restent conservées.")
    if retained_snapshots:
        warnings.append(f"{retained_snapshots} snapshot(s) partagé(s) restent conservés car leur attribution n’est pas vérifiable.")
    if not complete and not warnings:
        detail = ", ".join(str(reason) for reason in reasons if reason)
        warnings.append("La purge locale reste partielle" + (f" ({detail})" if detail else "."))
    return {
        "complete": complete,
        "partial": not complete,
        "retained_external_archives": retained_external,
        "retained_shared_snapshots": retained_snapshots,
        "partial_reasons": reasons,
        **({"warning": " ".join(warnings)} if warnings else {}),
    }


# ---------------------------------------------------------------------------
# B. Catalogue des connecteurs & jobs orchestrés
# ---------------------------------------------------------------------------
def _connector_catalog() -> list:
    out = []
    for desc in connectors_registry.list_connectors():
        entry = dict(desc)
        conn = next((c for c in connectors_registry.discover_connectors() if c.name == desc.get("name")), None)
        entry["capabilities"] = {
            "input_types": list(getattr(conn, "supported_types", ()) or desc.get("supported_types", [])),
            "output_types": list(getattr(conn, "output_types", ()) or []),
        }
        entry["network_policy"] = getattr(conn, "opsec_route", "sentinel_dvpn") if conn else "sentinel_dvpn"
        entry["health"] = conn.health() if conn is not None else {"status": "unknown"}
        out.append(entry)
    out.sort(key=lambda d: (d.get("effective_priority", 99), d.get("name", "")))
    return out


def list_connectors() -> dict:
    return {"ok": True, "connectors": _connector_catalog(), "count": len(_connector_catalog())}


_JOBS = {}
_JOBS_LOCK = threading.Lock()


def run_job(body: dict) -> dict:
    """
    Lance une collecte unifiée/ciblée (§1.3.B). Retourne immédiatement un
    `job_id` si `async: true`, suivi en temps réel via SSE (`job.progress`,
    `connector.*`). Respecte `max_budget` (requêtes externes) et
    `recursive_depth` (pivots bornés par `pivot_engine`).
    """
    if not isinstance(body, dict):
        return {"ok": False, "error": "Corps JSON requis."}
    inv_id = str(body.get("investigation_id", "") or body.get("inv_id", "")).strip()
    query = str(body.get("query", "")).strip()
    entity_type = str(body.get("entity_type", "") or "auto").strip()
    if not query:
        return {"ok": False, "error": "Champ 'query' requis."}
    connectors = body.get("connectors") if isinstance(body.get("connectors"), list) else []
    connectors = [str(c)[:60] for c in connectors][:16]
    recursive_depth = max(0, min(5, int(body.get("recursive_depth", 0) or 0)))
    max_budget = max(1, min(200, int(body.get("max_budget", 15) or 15)))
    do_async = bool(body.get("async", True))

    if not entity_type or entity_type == "auto":
        import keyless_providers
        entity_type = keyless_providers.detect_observable(query)

    job_id = "job_" + uuid.uuid4().hex[:12]
    job = {
        "job_id": job_id,
        "inv_id": inv_id,
        "query": query,
        "entity_type": entity_type,
        "connectors": connectors,
        "recursive_depth": recursive_depth,
        "max_budget": max_budget,
        "status": "queued",
        "started_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "finished_at": "",
        "budget_used": 0,
        "results": [],
        "errors": [],
        "cancel_requested": False,
        "cancel_requested_at": "",
        "active_operation": "",
        "cancelled": False,
    }
    with _JOBS_LOCK:
        _JOBS[job_id] = job
        if len(_JOBS) > 128:
            for k in list(_JOBS)[:64]:
                if _JOBS[k].get("status") in ("done", "cancelled", "error"):
                    del _JOBS[k]

    if do_async:
        threading.Thread(target=_run_job, args=(job_id,), daemon=True).start()
        return {"ok": True, "job_id": job_id, "status": "accepted", "async": True}
    _run_job(job_id)
    with _JOBS_LOCK:
        return {"ok": True, "job_id": job_id, **_JOBS[job_id]}


def _publish_job(job_id: str, event: str, data: dict) -> None:
    with _JOBS_LOCK:
        job = _JOBS.get(job_id) or {}
    try:
        sse_bus.publish(str(job.get("inv_id") or "_global"), event, {"job_id": job_id, **data})
    except Exception:
        pass


def _publish_job_locked(job_id: str, job: dict, event: str, data: dict) -> None:
    """Publish a state-transition event while its job state is locked."""
    try:
        sse_bus.publish(
            str(job.get("inv_id") or "_global"),
            event,
            {"job_id": job_id, **data},
        )
    except Exception:
        pass


def _job_cancel_requested(job_id: str) -> bool:
    with _JOBS_LOCK:
        job = _JOBS.get(job_id)
        return bool(job and (job.get("status") == "cancel_requested" or job.get("cancel_requested")))


def _finish_cancelled_job(job_id: str, updates: dict = None) -> bool:
    """Mark cancellation terminal only after the worker leaves its operations."""
    with _JOBS_LOCK:
        job = _JOBS.get(job_id)
        if not job or job.get("status") != "cancel_requested":
            return False
        if updates:
            job.update(updates)
        job["status"] = "cancelled"
        job["cancelled"] = True
        job["active_operation"] = ""
        job["finished_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        _publish_job_locked(job_id, job, "job.cancelled", {
            "status": "cancelled",
            "finished_at": job["finished_at"],
            "results_count": job.get("results_count", 0),
            "stored": job.get("stored", 0),
            "ingested": job.get("ingested", 0),
        })
        return True


def _finish_job_error(job_id: str, safe_error: str, correlation_id: str) -> bool:
    with _JOBS_LOCK:
        job = _JOBS.get(job_id)
        if not job or job.get("status") in ("done", "cancelled", "error"):
            return False
        job["status"] = "error"
        job["cancelled"] = False
        job["active_operation"] = ""
        if safe_error and safe_error not in job["errors"]:
            job["errors"].append(safe_error)
        job["finished_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        job["correlation_id"] = correlation_id
        _publish_job_locked(job_id, job, "job.failed", {
            "error": error_privacy.GENERIC_INTERNAL_ERROR,
            "correlation_id": correlation_id,
        })
        return True


def _run_job(job_id: str) -> None:
    cancel_before_start = False
    with _JOBS_LOCK:
        job = _JOBS.get(job_id)
        if job is None:
            return
        if job.get("status") in ("done", "cancelled", "error"):
            return
        if job.get("status") == "cancel_requested" or job.get("cancel_requested"):
            cancel_before_start = True
        else:
            job["status"] = "running"
            _publish_job_locked(job_id, job, "job.started", {
                "query": job["query"],
                "entity_type": job["entity_type"],
                "connectors": job["connectors"],
            })
    if cancel_before_start:
        _finish_cancelled_job(job_id)
        return

    try:
        budget_used = 0
        all_results = []
        per_connector = {}
        wanted = job["connectors"]
        if _job_cancel_requested(job_id):
            _finish_cancelled_job(job_id)
            return
        conns = connectors_registry.discover_connectors()
        if wanted:
            conns = [c for c in conns if c.name in wanted]
        else:
            conns = connectors_registry.get_connectors_for(job["entity_type"], keyless_only=False)
        cancellation_error = None
        for conn in conns:
            with _JOBS_LOCK:
                current = _JOBS.get(job_id)
                if not current or current.get("status") == "cancel_requested" or current.get("cancel_requested"):
                    break
                if current["budget_used"] >= job["max_budget"]:
                    break
            route = opsec_router.route_for(job["query"], connector=conn.name)
            # The locked state check and event define the start boundary. A
            # cancellation accepted after this point lets this operation finish.
            with _JOBS_LOCK:
                current = _JOBS.get(job_id)
                if not current or current.get("status") == "cancel_requested" or current.get("cancel_requested"):
                    break
                if current["budget_used"] >= job["max_budget"]:
                    break
                current["active_operation"] = conn.name
                _publish_job_locked(job_id, current, "connector.started", {
                    "connector": conn.name,
                    "query": job["query"],
                    "opsec_route": route["route"],
                    "level": route["level"],
                })
            started = time.time()
            connector_error_id = ""
            connector_failed = False
            try:
                results = connectors_registry.run_connector_sync(conn, job["entity_type"], job["query"], {"inv_id": job["inv_id"], "opsec": route})
            except Exception as exc:
                connector_failed = True
                results = []
                correlation_id = error_privacy.log_internal_error(
                    "control", "POST", "api.control", exc
                )
                safe_error = f"Échec d’un connecteur. Corrélation : {correlation_id}"
                with _JOBS_LOCK:
                    current = _JOBS.get(job_id)
                    if current:
                        current["errors"].append(safe_error)
                _publish_job(job_id, "connector.failed", {
                    "connector": conn.name,
                    "error": "Échec d’un connecteur.",
                    "correlation_id": correlation_id,
                })
                with _JOBS_LOCK:
                    current = _JOBS.get(job_id) or {}
                    if current.get("status") == "cancel_requested" or current.get("cancel_requested"):
                        connector_error_id = correlation_id
            latency_ms = int((time.time() - started) * 1000)
            all_results.extend(results)
            for r in results:
                _publish_job(job_id, "connector.entity_found", {"connector": conn.name, "entity": r.get("value") or r.get("observable_type"), "confidence": r.get("confidence")})
            per_connector[conn.name] = {"count": len(results), "latency_ms": latency_ms}
            with _JOBS_LOCK:
                current = _JOBS.get(job_id)
                if current:
                    current["budget_used"] += 1 + len(results)
                    current["active_operation"] = ""
            budget_used += 1 + len(results)
            if connector_error_id:
                cancellation_error = connector_error_id
                break
            if not connector_failed:
                _publish_job(job_id, "connector.completed", {"connector": conn.name, "count": len(results), "latency_ms": latency_ms})

        ingest = connector_result.ingest_connector_results(
            all_results, inv_id=job["inv_id"], target=job["query"],
            sse_publish=(lambda i, e, d: sse_bus.publish(i, e, d)) if job["inv_id"] else None,
            sse_event="connector.hit",
        )

        pivots = {"run": 0, "skipped": 0}

        def begin_pivot_operation(etype, value, depth, entropy):
            with _JOBS_LOCK:
                current = _JOBS.get(job_id)
                if not current or current.get("status") != "running":
                    return False
                current["active_operation"] = "pivot"
                try:
                    sse_bus.publish(str(current.get("inv_id") or "_global"), "pivot.progress", {
                        "job_id": job_id,
                        "entity": str(value)[:120],
                        "depth": depth,
                        "running": True,
                        "entropy": entropy,
                    })
                except Exception:
                    pass
                return True

        def finish_pivot_operation(_etype, _value, _depth):
            with _JOBS_LOCK:
                current = _JOBS.get(job_id)
                if current and current.get("active_operation") == "pivot":
                    current["active_operation"] = ""

        if not cancellation_error and job["recursive_depth"] > 0 and job["inv_id"] and not _job_cancel_requested(job_id):
            pivots = pivot_engine.expand_recursive(
                job["inv_id"], job["entity_type"], job["query"],
                max_depth=job["recursive_depth"], max_budget=max(1, job["max_budget"] - budget_used),
                sse_publish=lambda i, e, d: sse_bus.publish(i, e, d),
                cancel_check=lambda: _job_cancel_requested(job_id),
                begin_operation_fn=begin_pivot_operation,
                finish_operation_fn=finish_pivot_operation,
            )
            if pivots.get("operation_error"):
                cancellation_error = str(pivots.get("correlation_id") or "")

        result_summary = {
            "per_connector": per_connector,
            "results_count": len(all_results),
            "stored": ingest.get("stored", 0),
            "ingested": ingest.get("ingested", 0),
            "pivots": pivots,
        }
        if cancellation_error:
            safe_error = f"{error_privacy.GENERIC_INTERNAL_ERROR} Corrélation : {cancellation_error}"
            with _JOBS_LOCK:
                current = _JOBS.get(job_id)
                if current:
                    current.update(result_summary)
            _finish_job_error(job_id, safe_error, cancellation_error)
            return

        with _JOBS_LOCK:
            job = _JOBS.get(job_id)
            if not job or job.get("status") in ("done", "cancelled", "error"):
                return
            job.update(result_summary)
            if job.get("status") == "cancel_requested" or job.get("cancel_requested"):
                job["status"] = "cancelled"
                job["cancelled"] = True
                job["finished_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
                _publish_job_locked(job_id, job, "job.cancelled", {
                    "status": "cancelled",
                    "finished_at": job["finished_at"],
                    "results_count": job["results_count"],
                    "stored": job["stored"],
                    "ingested": job["ingested"],
                })
                cancelled = True
            else:
                job["status"] = "done"
                job["finished_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
                _publish_job_locked(job_id, job, "job.completed", {
                    "results_count": len(all_results),
                    "stored": ingest.get("stored", 0),
                    "pivots": pivots,
                })
                cancelled = False
        if cancelled:
            return
        if job["inv_id"]:
            try:
                vault.reclassify_investigation(inv_id=job["inv_id"])
                sse_bus.publish(job["inv_id"], "tree.invalidated", {"inv_id": job["inv_id"], "stats": {"job": job_id}})
            except Exception:
                pass
    except Exception as exc:
        correlation_id = error_privacy.log_internal_error("control", "POST", "api.control", exc)
        safe_error = f"{error_privacy.GENERIC_INTERNAL_ERROR} Corrélation : {correlation_id}"
        _finish_job_error(job_id, safe_error, correlation_id)


def job_status(job_id: str) -> dict:
    with _JOBS_LOCK:
        job = _JOBS.get(job_id)
        if job is None:
            return {"ok": False, "error": "Job introuvable.", "job_id": job_id}
        return {"ok": True, "job": dict(job)}


def cancel_job(job_id: str) -> dict:
    with _JOBS_LOCK:
        job = _JOBS.get(job_id)
        if job is None:
            return {"ok": False, "error": "Job introuvable.", "job_id": job_id}
        if job["status"] in ("done", "cancelled", "error"):
            return {"ok": True, "job_id": job_id, "status": job["status"], "already_finished": True}
        if job["status"] == "cancel_requested" or job.get("cancel_requested"):
            return {"ok": True, "job_id": job_id, "status": "cancel_requested", "already_requested": True}
        job["cancel_requested"] = True
        job["cancel_requested_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        job["status"] = "cancel_requested"
        # Publish before releasing the state lock so the worker cannot emit its
        # terminal event first. This event never claims the work has stopped.
        _publish_job_locked(job_id, job, "job.cancel_requested", {
            "status": "cancel_requested",
            "cancel_requested_at": job["cancel_requested_at"],
            "active_operation": job.get("active_operation", ""),
        })
        return {"ok": True, "job_id": job_id, "status": "cancel_requested", "already_requested": False}


# ---------------------------------------------------------------------------
# C. Coffre, arbre & pivots
# ---------------------------------------------------------------------------
def vault_state(inv_id: str) -> dict:
    """État structuré complet du coffre, consommable directement par un LLM (§1.3.C)."""
    tree = vault.get_vault_tree(inv_id=inv_id)
    graph = vault.get_graph_data(inv_id=inv_id)
    correlations = vault.get_critical_correlations(inv_id=inv_id)
    stats = vault.get_vault_stats()
    payload = json.dumps({"nodes": graph.get("nodes", []), "edges": graph.get("edges", [])}, ensure_ascii=False, sort_keys=True)
    return {
        "ok": True,
        "inv_id": inv_id,
        "target": tree.get("target", ""),
        "stats": tree.get("stats", {}),
        "vault_stats": stats,
        "tree": tree.get("tree", []),
        "nodes": graph.get("nodes", []),
        "edges": graph.get("edges", []),
        "timeline": graph.get("timeline", []),
        "correlations": correlations,
        "entropy_score": tree.get("stats", {}).get("reliability", {}),
        "integrity_hash": "sha256:" + hashlib.sha256(payload.encode("utf-8")).hexdigest(),
    }


def add_vault_entity(inv_id: str, entity: dict) -> dict:
    """Ajoute/fusionne une entité-preuve avec attribution explicite (§1.3.C)."""
    if not isinstance(entity, dict):
        return {"ok": False, "error": "Entité invalide."}
    value = str(entity.get("value", "")).strip()
    if not value:
        return {"ok": False, "error": "Champ 'value' requis."}
    etype = str(entity.get("type", "keyword") or "keyword")
    try:
        confidence = max(0.0, min(1.0, float(entity.get("confidence", 0.7))))
    except (TypeError, ValueError):
        confidence = 0.7
    source = str(entity.get("source", "ai_agent") or "ai_agent")[:40]
    reasoning = str(entity.get("reasoning", ""))[:2000]
    audit_type_allowlist = frozenset({
        "address", "analytics_id", "asn", "avatar", "bio_text", "company", "crypto_address",
        "date", "domain", "email", "hash", "iban", "ip", "ip_v4", "ip_v6", "keyword",
        "name", "named_entity", "onion", "organization", "person", "person_name", "phone",
        "pgp_key", "siren", "siret", "social_profile", "ssh_key", "tls_cert", "url", "username",
    })
    normalized_audit_type = etype.strip().lower().removeprefix("type:").replace("-", "_")
    safe_audit_type = normalized_audit_type if normalized_audit_type in audit_type_allowlist else "other"
    A = _app()
    items = A.load_investigations()
    inv = next((i for i in items if i.get("id") == inv_id), None)
    target = (inv or {}).get("target", "") or value
    item = {
        "source": source,
        "title": f"[{source}] {etype}: {value}"[:220],
        "value": value,
        "url": str(entity.get("url", "") or ""),
        "snippet": reasoning,
        "engine": source,
        "category": str(entity.get("category", "web") or "web"),
        "tags": [f"src:{source}", "qual:ai_agent", f"type:{etype}"],
        "confidence": confidence,
    }
    stored = vault.store_findings(inv_id, target, [item])
    try:
        vault.reclassify_investigation(inv_id=inv_id)
    except Exception:
        pass
    try:
        sse_bus.publish(inv_id, "finding.upserted", {"inv_id": inv_id, "finding": item, "source": source})
        sse_bus.publish(inv_id, "tree.invalidated", {"inv_id": inv_id, "stats": {"ai_entity": value[:80]}})
    except Exception:
        pass
    agent_audit.log_call(
        actor="agent",
        tool="add_vault_evidence",
        params={"shape": "object", "field_count": len(entity), "entity_type": safe_audit_type},
        result={"outcome": "success", "stored": _safe_nonnegative_int(stored)},
        scope="analyst",
    )
    return {"ok": True, "stored": stored, "inv_id": inv_id, "entity": {"type": etype, "value": value, "confidence": confidence, "source": source}}


def pivot_on_node(inv_id: str, node_id: str, connectors: list = None) -> dict:
    """Exécute un playbook de pivot sur un nœud du coffre (§1.3.C)."""
    res = vault.search_vault(query="", inv_id=inv_id, limit=500)
    node = next((f for f in res.get("findings", []) if str(f.get("id")) == str(node_id)), None)
    if node is None:
        graph = vault.get_graph_data(inv_id=inv_id)
        node = next((n for n in graph.get("nodes", []) if str(n.get("id")) == str(node_id)), None)
    if node is None:
        return {"ok": False, "error": "Nœud introuvable.", "node_id": node_id}
    etype = str(node.get("data_type") or node.get("type") or "type:keyword")
    raw = str(node.get("value") or node.get("url") or node.get("title") or "")
    import pivot_playbooks
    plan = pivot_playbooks.plan_pivot_playbook(etype, raw, core_entity=str(node.get("target") or ""))
    out = pivot_engine.run_bounded_playbook(
        inv_id, plan, connectors=connectors,
        sse_publish=lambda i, e, d: sse_bus.publish(i, e, d),
    )
    return {"ok": True, "node_id": node_id, "plan": {k: plan.get(k) for k in ("entity_type", "entity_norm", "connectors", "skipped", "skip_reason")}, "execution": out}


def correlate(inv_id: str) -> dict:
    """Force une passe de corrélation + recalcul taxonomie/arbre (§1.3.C)."""
    res = vault.reclassify_investigation(inv_id=inv_id)
    corr = vault.get_critical_correlations(inv_id=inv_id)
    tree = vault.get_vault_tree(inv_id=inv_id)
    try:
        sse_bus.publish(inv_id or "_global", "tree.invalidated", {"inv_id": inv_id, "stats": {"correlate": True}})
    except Exception:
        pass
    return {"ok": True, "inv_id": inv_id, "reclassified": res.get("reclassified", 0), "correlations": corr, "stats": tree.get("stats", {})}


# ---------------------------------------------------------------------------
# D. Pilotage UI (UIController -> SSE control.*)
# ---------------------------------------------------------------------------
def ui_state() -> dict:
    return ui_controller.get_ui_controller().get_state()


def ui_command(command: dict, inv_id: str = "") -> dict:
    return ui_controller.get_ui_controller().apply_command(command, inv_id=inv_id)


def ui_ack(event_id, inv_id: str = "") -> dict:
    return ui_controller.get_ui_controller().ack(event_id, inv_id=inv_id)


# ---------------------------------------------------------------------------
# E. Santé système & OPSEC
# ---------------------------------------------------------------------------
CONTAINER_NAMES = ("hub", "sentinel", "tor", "spiderfoot", "darkweb", "socmint", "netrecon", "forensics", "renderer")


def system_health() -> dict:
    """Agrège l'état des 9 conteneurs, IP de sortie Sentinel, circuit Tor, cache keyless (§1.3.E)."""
    A = _app()
    health = A.get_global_health()
    services = health.get("services", {}) if isinstance(health, dict) else {}
    tor = {
        "socks5_available": opsec_router.tor_available(),
        "control_available": opsec_router.tor_control_available(),
    }
    try:
        mgr = __import__("tor_control").get_tor_manager()
        tor["renew_count"] = mgr.renew_count
        tor["cooldown_sec"] = mgr.cooldown
    except Exception:
        pass
    try:
        cache_stats = keyless_cache.get_cache().stats()
    except Exception:
        cache_stats = {}
    containers = []
    port_map = {
        "hub": 8090, "sentinel": 3845, "tor": 9050, "spiderfoot": 5001,
        "darkweb": 8094, "socmint": 8091, "netrecon": 8095, "forensics": 8093, "renderer": 8092,
    }
    for name in CONTAINER_NAMES:
        svc = services.get(name, {}) if isinstance(services, dict) else {}
        containers.append({
            "name": name,
            "port": port_map.get(name),
            "up": bool(svc.get("up", svc.get("ok", False))) if isinstance(svc, dict) else False,
            "detail": svc if isinstance(svc, dict) else {},
        })
    sentinel_ip = None
    if isinstance(services.get("sentinel"), dict):
        sentinel_ip = services["sentinel"].get("public_ip", {}).get("ip") if isinstance(services["sentinel"].get("public_ip"), dict) else None
    return {
        "ok": True,
        "containers": containers,
        "sentinel_exit_ip": sentinel_ip,
        "tor": tor,
        "keyless_cache": cache_stats,
        "keyless_cache_hit_rate": (cache_stats or {}).get("hit_rate", None),
        "vault": vault.get_vault_stats(),
        "opsec_policy": opsec_router.get_policy(),
        "ui": ui_controller.get_ui_controller().get_state()["ui"],
    }


def opsec_rotate_tor() -> dict:
    """SIGNAL NEWNYM + vérification du changement d'IP de sortie (§1.3.E)."""
    A = _app()
    before = None
    try:
        health = A.get_global_health()
        sentinel = (health.get("services", {}) or {}).get("sentinel", {})
        pip = sentinel.get("public_ip", {})
        before = pip.get("ip") if isinstance(pip, dict) else None
    except Exception:
        pass
    res = opsec_router.rotate_tor_circuit(wait=False)
    after = before
    try:
        health = A.get_global_health()
        sentinel = (health.get("services", {}) or {}).get("sentinel", {})
        pip = sentinel.get("public_ip", {})
        after = pip.get("ip") if isinstance(pip, dict) else None
    except Exception:
        pass
    out = {"ok": bool(res.get("ok")), "ip_before": before, "ip_after": after, "ip_changed": bool(before and after and before != after), **res}
    try:
        sse_bus.publish("_global", "opsec.alert", {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "action": "rotate_tor", **out})
    except Exception:
        pass
    return out


def opsec_set_policy(mode: str, connector: str = "", human_confirmed: bool = False) -> dict:
    """Définit le mode réseau global/par connecteur ; `clearnet` exige human_confirmed (§1.5)."""
    mode = str(mode or "").strip().lower()
    if mode == "clearnet" and not human_confirmed:
        return require_human_confirmation("opsec_policy_clearnet", {"mode": mode, "connector": connector})
    if mode == "clearnet":
        import opsec_router as _opr
        with _opr._lock:
            if connector:
                _opr._connector_policies[str(connector)] = "clearnet"
            else:
                _opr._global_policy = "clearnet"
        return {"ok": True, "policy": "clearnet", "connector": connector or "*", "human_confirmed": True}
    return opsec_router.set_policy(mode, connector=connector)


# ---------------------------------------------------------------------------
# F. Audit des appels agent (enveloppe partagée REST/MCP)
# ---------------------------------------------------------------------------
def audited_call(actor: str, scope: str, tool: str, fn, params: dict = None):
    """Exécute `fn` en journalisant l'appel dans agent_audit.jsonl (append-only)."""
    started = time.time()
    try:
        result = fn()
    except Exception as exc:
        correlation_id = error_privacy.log_internal_error("control", "OTHER", "api.control", exc)
        result = {
            "ok": False,
            "error": error_privacy.GENERIC_INTERNAL_ERROR,
            "error_kind": "internal_error",
            "correlation_id": correlation_id,
        }
        ok = False
    else:
        ok = not (isinstance(result, dict) and result.get("ok") is False)

    audit_entry = agent_audit.log_call(
        actor=_safe_audit_actor(actor),
        tool=tool,
        params=_audit_value_shape(params or {}),
        result=_audit_result_summary(result, ok),
        duration_ms=(time.time() - started) * 1000.0,
        scope=scope,
        ok=ok,
    )
    if isinstance(result, dict):
        result.setdefault("audit_id", audit_entry.get("ts", ""))
    return result


def authorize(headers, required_scope: str) -> dict:
    """Autorise la requête avec un token X-Agent-Token provisionné et son scope."""
    token = ""
    try:
        token = str(headers.get("X-Agent-Token", "") or headers.get("x-agent-token", "") or "")
    except AttributeError:
        token = ""
    return apikeys.authorize_token(token, required_scope=required_scope)


# ---------------------------------------------------------------------------
# G. Façade MCP : aucun logique métier ici, délégation à la couche de services (§1.5)
# ---------------------------------------------------------------------------
def _seal_and_export(args: dict) -> dict:
    inv_id = str(args.get("inv_id", "")).strip()
    fmt = str(args.get("format", "json") or "json")
    if not inv_id:
        return {"ok": False, "error": "inv_id requis."}
    out = export_investigation(inv_id, fmt)
    if not out.get("ok"):
        return out
    try:
        import evidence_sealer
        verif = evidence_sealer.build_verifiable_export(inv_id, "json" if fmt in ("json", "forensic_archive") else "md")
        out["verifiable_export"] = {k: verif.get(k) for k in ("ok", "path", "sha256", "custody")}
    except Exception as exc:
        correlation_id = error_privacy.log_internal_error("control", "OTHER", "api.control", exc)
        out["verifiable_export"] = {
            "ok": False,
            "error": error_privacy.GENERIC_INTERNAL_ERROR,
            "error_kind": "internal_error",
            "correlation_id": correlation_id,
        }
    return out


def mcp_tool_handlers(actor: str = "mcp_agent") -> dict:
    """Outils MCP du plan de contrôle, délégués à la couche de services + audités."""
    def wrap(scope, tool, fn):
        def _h(args):
            args = args if isinstance(args, dict) else {}
            return audited_call(actor, scope, tool, lambda: fn(args), params=args)
        return _h

    return {
        "list_connectors": wrap("read_only", "list_connectors", lambda a: list_connectors()),
        "run_investigation_job": wrap("analyst", "run_investigation_job", lambda a: run_job({
            "investigation_id": str(a.get("investigation_id", "") or a.get("inv_id", "")),
            "query": str(a.get("query", "")),
            "entity_type": str(a.get("entity_type", "auto") or "auto"),
            "connectors": a.get("connectors") if isinstance(a.get("connectors"), list) else [],
            "recursive_depth": a.get("recursive_depth", 2),
            "max_budget": a.get("max_budget", 15),
            "async": bool(a.get("async", True)),
        })),
        "pivot_on_entity": wrap("analyst", "pivot_on_entity", lambda a: pivot_on_node(
            str(a.get("inv_id", "")), str(a.get("node_id", "")),
            connectors=a.get("connectors") if isinstance(a.get("connectors"), list) else None,
        )),
        "add_vault_evidence": wrap("analyst", "add_vault_evidence", lambda a: add_vault_entity(
            str(a.get("inv_id", "")), a.get("entity") if isinstance(a.get("entity"), dict) else {},
        )),
        "control_ui_view": wrap("ui_pilot", "control_ui_view", lambda a: ui_command(
            {"action": str(a.get("action", "")), "payload": a.get("payload") if isinstance(a.get("payload"), dict) else {}},
            inv_id=str(a.get("inv_id", "")),
        )),
        "highlight_graph_node": wrap("ui_pilot", "highlight_graph_node", lambda a: ui_command(
            {"action": "focus_node", "payload": {
                "view": "graph",
                "node_id": str(a.get("node_id", "")),
                "zoom": a.get("zoom", 1.4),
                "open_inspector": bool(a.get("open_inspector", True)),
                "banner": a.get("banner") if isinstance(a.get("banner"), dict) else {},
            }},
            inv_id=str(a.get("inv_id", "")),
        )),
        "rotate_tor_circuit": wrap("admin_opsec", "rotate_tor_circuit", lambda a: opsec_rotate_tor()),
        "seal_and_export_dossier": wrap("analyst", "seal_and_export_dossier", _seal_and_export),
    }


def mcp_resources() -> dict:
    """MCP Resources `xdptdr://…` (§1.5), déléguées à la couche de services."""
    def _active_inv_id() -> str:
        return ui_controller.get_ui_controller().get_state()["ui"].get("active_inv_id", "")

    return {
        "xdptdr://ui/state": lambda: ui_state(),
        "xdptdr://investigations/active": lambda: list_investigations(),
        "xdptdr://vault/active/graph": lambda: vault_state(_active_inv_id()),
        "xdptdr://system/health": lambda: system_health(),
    }
