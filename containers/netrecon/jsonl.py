#!/usr/bin/env python3
"""
LOT 8 — Parsing du flux JSONL produit par `httpx -json` et normalisation
en `ConnectorResult` (100 % stdlib, importable sans dépendances).
"""

import json
import re
import time

EMAIL_RE = re.compile(r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b")
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
ONION_V3_RE = re.compile(r"\b[a-z2-7]{56}\.onion\b", re.IGNORECASE)


def parse_httpx_line(line: str):
    """Parse une ligne JSONL `httpx -json`. Retourne un dict ou None."""
    s = str(line or "").strip()
    if not s:
        return None
    try:
        obj = json.loads(s)
    except ValueError:
        return None
    return obj if isinstance(obj, dict) else None


def parse_httpx_jsonl(text: str) -> list:
    """Parse un flux JSONL complet (une ligne = un hôte vivant)."""
    out = []
    for line in str(text or "").splitlines():
        obj = parse_httpx_line(line)
        if obj:
            out.append(obj)
    return out


def extract_entities(text: str) -> dict:
    out = {"onions": [], "emails": [], "domains": [], "ips": [], "pgp_fingerprints": [], "crypto_addresses": []}
    if not text:
        return out
    txt = str(text)
    for m in EMAIL_RE.finditer(txt):
        e = m.group(0).lower()
        if e not in out["emails"]:
            out["emails"].append(e)
    for m in IPV4_RE.finditer(txt):
        ip = m.group(0)
        if all(0 <= int(p) <= 255 for p in ip.split(".")) and ip not in out["ips"]:
            out["ips"].append(ip)
    for m in ONION_V3_RE.finditer(txt):
        v = m.group(0).lower()
        if v not in out["onions"]:
            out["onions"].append(v)
    return out


def to_connector_result(obj: dict, domain: str = "") -> dict:
    """
    Normalise un objet JSON `httpx` en `ConnectorResult` :
    observable_type=url (value=url), titre/technos/statut en extrait,
    entités extraites du titre + technologies.
    """
    url = str(obj.get("url") or obj.get("host") or "").strip()
    if not url:
        return None
    host = str(obj.get("host") or "").strip()
    title = str(obj.get("title") or "").strip()[:200]
    tech = obj.get("tech") or []
    if isinstance(tech, str):
        tech = [tech]
    status = obj.get("status_code") or obj.get("status-code") or 0
    body_sample = str(obj.get("body") or "")[:4000]
    blob = " ".join([title, " ".join(str(t) for t in tech), str(obj.get("webserver") or ""), host, body_sample])
    snippet = f"HTTP {status} host={host} tech={','.join(str(t) for t in tech[:8])} title={title}"[:500]
    try:
        confidence = 0.9 if int(status) and 200 <= int(status) < 400 else 0.6
    except (TypeError, ValueError):
        confidence = 0.6
    return {
        "connector": "netrecon_httpx",
        "requires_api_key": False,
        "query": domain,
        "observable_type": "url",
        "value": url,
        "title": title or url,
        "snippet": snippet,
        "confidence": confidence,
        "provenance": {
            "source_name": "subfinder+httpx (ProjectDiscovery, sources passives)",
            "source_url": url,
            "via_tor": False,
            "collected_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        },
        "extracted_entities": extract_entities(blob),
    }


def normalize_jsonl_results(text: str, domain: str = "", limit: int = 200) -> list:
    """Flux JSONL httpx -> liste de ConnectorResult dédupliquée (par value)."""
    seen = set()
    out = []
    for obj in parse_httpx_jsonl(text):
        r = to_connector_result(obj, domain=domain)
        if not r:
            continue
        key = r["value"].lower().rstrip("/")
        if key in seen:
            continue
        seen.add(key)
        out.append(r)
        if len(out) >= limit:
            break
    return out
