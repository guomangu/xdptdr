#!/usr/bin/env python3
"""
LOT 2 — Contrat JSON standardisé `ConnectorResult` (100 % stdlib).
Tous les connecteurs (darkweb, socmint, netrecon, keyless_providers du hub)
produisent des enregistrements conformes à ce schéma pour être ingérés
nativement par raw_extractor.py, tree_engine.py, vault_correlator.py et
sse_bus.py côté hub.
"""

import re
import time

OBSERVABLE_TYPES = ("onion", "domain", "ip", "url", "email", "username", "hash", "pgp_key")

SNIPPET_MAX_LEN = 500

_ONION_V3_RE = re.compile(r"^[a-z2-7]{56}\.onion$", re.IGNORECASE)
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_IPV4_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")


def utc_now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def detect_observable_type(value: str) -> str:
    v = str(value or "").strip().lower()
    if _ONION_V3_RE.match(v) or v.endswith(".onion"):
        return "onion"
    if _EMAIL_RE.match(v):
        return "email"
    if _IPV4_RE.match(v):
        return "ip"
    if v.startswith(("http://", "https://")):
        return "url"
    if re.match(r"^[a-f0-9]{32}$|^[a-f0-9]{40}$|^[a-f0-9]{64}$|^[a-f0-9]{128}$", v):
        return "hash"
    if re.match(r"^[A-F0-9]{16,40}$", v):
        return "pgp_key"
    if re.match(r"^[a-z0-9.-]+\.[a-z]{2,}$", v) and " " not in v:
        return "domain"
    if re.match(r"^[a-zA-Z0-9._-]{2,64}$", v):
        return "username"
    return "url" if v.startswith("http") else "domain"


def empty_extracted_entities() -> dict:
    return {
        "onions": [],
        "emails": [],
        "domains": [],
        "ips": [],
        "pgp_fingerprints": [],
        "crypto_addresses": [],
    }


def make_connector_result(
    connector: str,
    observable_type: str,
    value: str,
    query: str = "",
    title=None,
    snippet: str = "",
    confidence: float = 0.85,
    source_name: str = "",
    source_url: str = "",
    via_tor: bool = False,
    collected_at: str = None,
    extracted_entities: dict = None,
    requires_api_key: bool = False,
) -> dict:
    """Construit un enregistrement `ConnectorResult` conforme au schéma (snippet tronqué à 500 car.)."""
    otype = str(observable_type or "").strip().lower()
    if otype not in OBSERVABLE_TYPES:
        otype = detect_observable_type(value)
    snip = re.sub(r"\s+", " ", str(snippet or "")).strip()[:SNIPPET_MAX_LEN]
    return {
        "connector": str(connector or "unknown"),
        "requires_api_key": bool(requires_api_key),
        "query": str(query or ""),
        "observable_type": otype,
        "value": str(value or "").strip(),
        "title": (str(title).strip()[:200] if title else None),
        "snippet": snip,
        "confidence": max(0.0, min(1.0, float(confidence))),
        "provenance": {
            "source_name": str(source_name or connector),
            "source_url": str(source_url or ""),
            "via_tor": bool(via_tor),
            "collected_at": collected_at or utc_now_iso(),
        },
        "extracted_entities": extracted_entities or empty_extracted_entities(),
    }


def validate_connector_result(d) -> tuple:
    """Retourne (ok, errors). Vérifie les champs obligatoires du contrat."""
    errors = []
    if not isinstance(d, dict):
        return False, ["not_a_dict"]
    if not str(d.get("connector") or "").strip():
        errors.append("connector")
    if str(d.get("observable_type") or "") not in OBSERVABLE_TYPES:
        errors.append("observable_type")
    if not str(d.get("value") or "").strip():
        errors.append("value")
    prov = d.get("provenance")
    if not isinstance(prov, dict) or not prov.get("source_name"):
        errors.append("provenance.source_name")
    if not isinstance(d.get("confidence"), (int, float)):
        errors.append("confidence")
    if "requires_api_key" not in d:
        errors.append("requires_api_key")
    return (len(errors) == 0), errors


def normalize_results(results) -> list:
    """Filtre les entrées invalides et déduplique par (connector, observable_type, value)."""
    out = []
    seen = set()
    for r in results or []:
        ok, _ = validate_connector_result(r)
        if not ok:
            continue
        key = (r["connector"], r["observable_type"], str(r["value"]).strip().lower())
        if key in seen:
            continue
        seen.add(key)
        out.append(r)
    return out
