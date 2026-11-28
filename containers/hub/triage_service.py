#!/usr/bin/env python3
"""
Service de triage binaire strict (spec V2 §1.1/§2.1) — `triage_service.py`.

Machine à états minimaliste : `pending` | `validated` | `rejected`.
- Centralise le filtrage de la file de revue et les actions post-validation
  (autorisation des rebonds + archivage forensique de la source via le
  renderer singlefile / evidence_sealer).
- Publie les événements SSE `triage.item_queued` et `triage.item_resolved`
  sur `sse_bus.py` pour synchroniser arbre (04-vault-tree.js), graphe
  (06-graph-timeline.js) et compteurs sans rechargement.
100 % bibliothèque standard Python 3.11.
"""

import threading
import time

import sse_bus
import vault
import vault_correlator
import warning_matcher

TRIAGE_STATES = ("pending", "validated", "rejected")

# Compatibilité avec l'historique `triage_state` (untriaged/validated/rejected)
_LEGACY_MAP = {"pending": "untriaged", "validated": "validated", "rejected": "rejected"}

_QUEUE_LOCK = threading.Lock()
_POST_VALIDATION_TASKS = []


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def normalize_status(status: str) -> str:
    s = str(status or "").strip().lower()
    if s in ("untriaged", "pending", "new", ""):
        return "pending"
    if s in ("validated", "valid", "ok", "confirmed"):
        return "validated"
    if s in ("rejected", "refused", "refuse", "ko"):
        return "rejected"
    return "pending"


def enqueue_item(inv_id: str, finding: dict) -> dict:
    """
    Appelé avant insertion/découverte d'un nouveau nœud en `pending` :
    enrichissement warning_matcher + corrélation d'artefacts, puis événement
    SSE `triage.item_queued` pour affichage instantané de la carte.
    """
    inv_id = str(inv_id or "")
    finding = warning_matcher.enrich_item(finding if isinstance(finding, dict) else {})
    corr = []
    try:
        corr = vault_correlator.find_artifact_correlations(inv_id, finding) if inv_id else []
    except Exception:
        corr = []
    if corr:
        finding["correlations"] = corr
    try:
        sse_bus.publish(inv_id or "_global", "triage.item_queued", {
            "inv_id": inv_id,
            "finding": finding,
            "shared_infrastructure": bool(finding.get("shared_infrastructure")),
            "warning_reason": finding.get("warning_reason", ""),
            "correlations": corr,
            "ts": _now(),
        })
    except Exception:
        pass
    return finding


def queue(inv_id: str = "", status: str = "pending", limit: int = 200) -> dict:
    """File de revue binaire : findings en attente (ou autre statut) d'un dossier."""
    status = normalize_status(status)
    res = vault.search_vault(query="", inv_id=inv_id, limit=max(1, min(1000, int(limit))))
    items = []
    for f in res.get("findings", []):
        st = normalize_status(f.get("triage_status") or f.get("triage_state") or "pending")
        if st == status:
            items.append({
                "id": f.get("id"),
                "title": f.get("title"),
                "value": f.get("value"),
                "url": f.get("url"),
                "source": f.get("source"),
                "confidence": f.get("confidence"),
                "shared_infrastructure": bool(f.get("shared_infrastructure")),
                "warning_reason": f.get("warning_reason", ""),
                "correlations": f.get("correlations", []),
                "triage_status": st,
                "tags": f.get("tags", []),
            })
    return {"ok": True, "inv_id": inv_id, "status": status, "count": len(items), "items": items}


def set_triage(inv_id: str, finding_id: str, status: str, actor: str = "human") -> dict:
    """
    Applique la décision binaire `pending`/`validated`/`rejected` sur un nœud :
    - `pending`   : en file de revue, aucun rebond automatique autorisé
    - `validated` : verrouillé, débloque les playbooks de pivot + archivage
                    forensique de la source (async, renderer singlefile)
    - `rejected`  : masqué + liste d'exclusion locale de l'enquête
    Publie `triage.item_resolved`.
    """
    inv_id = str(inv_id or "")
    finding_id = str(finding_id or "")
    status = normalize_status(status)
    if status not in TRIAGE_STATES:
        return {"ok": False, "error": f"Statut invalide : {status!r}", "states": list(TRIAGE_STATES)}
    if not finding_id:
        return {"ok": False, "error": "finding_id requis."}
    res = vault.set_finding_triage(inv_id, finding_id, _LEGACY_MAP[status], promote_pivots=(status == "validated"))
    if not res.get("ok"):
        return res
    # miroirs le statut V2 sur la ligne
    try:
        vault.set_triage_status(inv_id, finding_id, status)
    except Exception:
        pass
    finding = None
    try:
        sr = vault.search_vault(query="", inv_id=inv_id, limit=500)
        finding = next((f for f in sr.get("findings", []) if str(f.get("id")) == finding_id), None)
    except Exception:
        pass
    post_actions = {"pivot_authorized": status == "validated", "forensic_archive": False, "network_pipeline": False}
    if status == "validated" and finding and finding.get("url"):
        post_actions["forensic_archive"] = True
        threading.Thread(target=_archive_source_async, args=(inv_id, finding), daemon=True).start()
    if status == "validated" and finding and "domain" in str(finding.get("data_type") or "").lower():
        post_actions["network_pipeline"] = True
        threading.Thread(target=_network_pipeline_async, args=(inv_id, finding), daemon=True).start()
    if status == "rejected" and finding:
        try:
            vault.add_rejected_item(inv_id, "finding", str(finding.get("value") or finding.get("url") or finding_id))
        except Exception:
            pass
    try:
        sse_bus.publish(inv_id or "_global", "triage.item_resolved", {
            "inv_id": inv_id,
            "finding_id": finding_id,
            "status": status,
            "actor": actor,
            "post_actions": post_actions,
            "ts": _now(),
        })
    except Exception:
        pass
    return {"ok": True, "inv_id": inv_id, "finding_id": finding_id, "status": status, "post_actions": post_actions, **res}


def set_relation_triage(inv_id: str, relation_id: int, status: str) -> dict:
    inv_id = str(inv_id or "")
    status = normalize_status(status)
    if status not in TRIAGE_STATES:
        return {"ok": False, "error": f"Statut invalide : {status!r}"}
    res = vault.set_relation_triage_status(inv_id, int(relation_id), status)
    try:
        sse_bus.publish(inv_id or "_global", "triage.item_resolved", {
            "inv_id": inv_id, "relation_id": int(relation_id), "status": status, "ts": _now(),
        })
    except Exception:
        pass
    return res


def _network_pipeline_async(inv_id: str, finding: dict) -> None:
    """Pipeline passif réseau déterministe déclenché sur un domaine validé (spec V2 §5)."""
    value = str((finding or {}).get("value") or "")
    if not value:
        return
    try:
        from connectors.keyless_net import passive_network_pipeline
        import connector_result
        out = passive_network_pipeline(value, inv_id=inv_id, target=str(finding.get("target") or value))
        results = out.get("results", []) if isinstance(out, dict) else []
        if inv_id and results:
            connector_result.ingest_connector_results(results, inv_id=inv_id, target=str(finding.get("target") or value))
            sse_bus.publish(inv_id, "triage.pipeline_done", {"inv_id": inv_id, "domain": value, "steps": out.get("steps", {}), "count": out.get("count", 0)})
    except Exception:
        pass


def _archive_source_async(inv_id: str, finding: dict) -> None:
    """Archivage forensique post-validation (renderer singlefile + sceau HMAC)."""
    url = str((finding or {}).get("url") or "")
    if not url:
        return
    with _QUEUE_LOCK:
        _POST_VALIDATION_TASKS.append({"inv_id": inv_id, "url": url, "ts": _now()})
        _POST_VALIDATION_TASKS[:] = _POST_VALIDATION_TASKS[-50:]
    try:
        import evidence_sealer
        evidence_sealer.seal_page_evidence(inv_id, url, target=str(finding.get("target") or url), vpn_ip="Sentinel")
    except Exception:
        pass


def stats(inv_id: str = "") -> dict:
    """Compteurs de la file de revue par statut (pour la barre UI)."""
    out = {s: 0 for s in TRIAGE_STATES}
    res = vault.search_vault(query="", inv_id=inv_id, limit=1000)
    for f in res.get("findings", []):
        st = normalize_status(f.get("triage_status") or f.get("triage_state") or "pending")
        out[st] = out.get(st, 0) + 1
    return {"ok": True, "inv_id": inv_id, "counts": out, "total": sum(out.values())}
