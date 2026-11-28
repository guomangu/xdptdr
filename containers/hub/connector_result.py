#!/usr/bin/env python3
"""
Contrat `ConnectorResult` côté hub + ingestion native dans le Coffre.
Tous les micro-services (darkweb, socmint, netrecon) et les connecteurs
internes (keyless_providers.py, connectors/) produisent des enregistrements
conformes à ce schéma JSON ; `ingest_connector_results` les convertit en
findings SQLite (vault.store_findings) et peut publier des événements SSE.
100 % bibliothèque standard Python 3.11.
"""

import re
import time

import vault

OBSERVABLE_TYPES = ("onion", "domain", "ip", "url", "email", "username", "hash", "pgp_key", "asn", "siren")
SNIPPET_MAX_LEN = 500

_CATEGORY_BY_TYPE = {
    "onion": ("web", ["darkweb", "onion-v3", "type:onion_service", "domain:darkweb"]),
    "domain": ("infra", ["type:domain", "domain:infra"]),
    "ip": ("infra", ["type:ip", "domain:infra"]),
    "url": ("web", ["type:url", "domain:web_presence"]),
    "email": ("contact", ["type:email", "domain:contact"]),
    "username": ("identity", ["type:username", "domain:identity"]),
    "hash": ("leak", ["type:hash", "domain:leak"]),
    "pgp_key": ("leak", ["type:pgp_key", "domain:leak"]),
    "asn": ("infra", ["type:asn", "domain:infra"]),
    "siren": ("identity", ["type:siren", "domain:legal"]),
}


def utc_now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def normalize_connector_result(d) -> dict:
    """Valide/complète un ConnectorResult reçu d'un micro-service (défensif)."""
    if not isinstance(d, dict):
        return None
    otype = str(d.get("observable_type") or "").strip().lower()
    value = str(d.get("value") or "").strip()
    if otype not in OBSERVABLE_TYPES or not value:
        return None
    prov = d.get("provenance") if isinstance(d.get("provenance"), dict) else {}
    try:
        confidence = max(0.0, min(1.0, float(d.get("confidence", 0.85))))
    except (TypeError, ValueError):
        confidence = 0.85
    snippet = re.sub(r"\s+", " ", str(d.get("snippet") or "")).strip()[:SNIPPET_MAX_LEN]
    entities = d.get("extracted_entities")
    if not isinstance(entities, dict):
        entities = {"onions": [], "emails": [], "domains": [], "ips": [], "pgp_fingerprints": [], "crypto_addresses": []}
    return {
        "connector": str(d.get("connector") or "unknown"),
        "requires_api_key": bool(d.get("requires_api_key", False)),
        "query": str(d.get("query") or ""),
        "observable_type": otype,
        "value": value,
        "title": (str(d["title"]).strip()[:200] if d.get("title") else None),
        "snippet": snippet,
        "confidence": confidence,
        "provenance": {
            "source_name": str(prov.get("source_name") or d.get("connector") or "unknown"),
            "source_url": str(prov.get("source_url") or ""),
            "via_tor": bool(prov.get("via_tor", False)),
            "collected_at": str(prov.get("collected_at") or utc_now_iso()),
        },
        "extracted_entities": entities,
    }


def connector_result_to_finding(r: dict) -> dict:
    """Convertit un ConnectorResult normalisé en item `vault.store_findings`."""
    otype = r["observable_type"]
    category, tags = _CATEGORY_BY_TYPE.get(otype, ("web", ["type:url"]))
    connector = r["connector"]
    tags = list(tags) + [f"src:{connector}", "qual:connector_result"]
    if r["provenance"].get("via_tor"):
        tags.append("qual:via_tor")
    url = r["value"] if otype in ("url", "onion") else r["provenance"].get("source_url", "")
    title = r.get("title") or f"[{connector}] {r['value']}"
    return {
        "source": f"connector:{connector}",
        "title": f"[{connector}] {title}"[:220],
        "value": r["value"],
        "url": url,
        "snippet": r.get("snippet") or "",
        "engine": connector,
        "category": category,
        "tags": tags,
        "confidence": r.get("confidence", 0.85),
        "relation_type": "CORROBORATES",
    }


def ingest_connector_results(results, inv_id: str = "", target: str = "", store_fn=None, sse_publish=None, sse_event: str = "connector.hit") -> dict:
    """
    Ingère une liste de ConnectorResult : normalisation défensive, stockage
    Coffre (vault.store_findings par défaut) et publication SSE optionnelle
    (événement `sse_event`, ex. "darkweb_hit", par résultat).
    Retourne {ok, stored, ingested, invalid}.
    """
    store = store_fn or vault.store_findings
    ingested = []
    invalid = 0
    for raw in results or []:
        r = normalize_connector_result(raw)
        if r is None:
            invalid += 1
            continue
        ingested.append(r)
        if callable(sse_publish) and inv_id:
            try:
                sse_publish(inv_id, sse_event, {
                    "connector": r["connector"],
                    "observable_type": r["observable_type"],
                    "value": r["value"],
                    "title": r.get("title"),
                    "confidence": r.get("confidence"),
                    "provenance": r.get("provenance"),
                })
            except Exception:
                pass
    stored = 0
    if ingested and inv_id:
        items = [connector_result_to_finding(r) for r in ingested]
        try:
            stored = int(store(inv_id, target or (ingested[0]["query"] or "connector"), items) or 0)
        except Exception:
            stored = 0
    return {"ok": True, "stored": stored, "ingested": len(ingested), "invalid": invalid}
