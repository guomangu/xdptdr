#!/usr/bin/env python3
"""
LOT 3 — Collecteurs Clearnet OSINT « Zero-Key » (100 % stdlib Python 3.11).

6 sources publiques 100 % gratuites et sans clé API, toutes mises en cache
via `keyless_cache.py` (SQLite WAL + TTL par source) :
  1. Shodan InternetDB   https://internetdb.shodan.io/{ip}
  2. Certificate CT      https://crt.sh/?q=%25.{domain}&output=json
  3. Wayback CDX         https://web.archive.org/cdx/search/cdx?url=*.{domain}/*&output=json
  4. RIPEstat            https://stat.ripe.net/data/network-info/data.json?resource={ip}
                         + abuse-contact-finder
  5. DNS-over-HTTPS      https://cloudflare-dns.com/dns-query (A/AAAA/MX/TXT/NS, JSON)
  6. AlienVault OTX      endpoints publics indicateurs (clé X-OTX-API-KEY optionnelle
                         d'enrichissement secondaire via env OTX_API_KEY — jamais bloquante)

Sur HTTP 403/429 : backoff exponentiel (`keyless_cache.RateLimitQueue`) +
rotation automatique du circuit Tor (`tor_control.TorCircuitManager`).
Tous les résultats sont des `ConnectorResult` ingérés via `connector_result.py`.
"""

import asyncio
import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request

import connector_result
import keyless_cache
import tor_control
import vault

DEFAULT_TIMEOUT = 8.0
DEFAULT_UA = "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0"
OTX_API_KEY = os.environ.get("OTX_API_KEY", "")  # optionnel, jamais requis

PROVIDERS = ("internetdb", "crtsh", "wayback", "ripestat", "doh", "otx")

_IPV4_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_DOMAIN_RE = re.compile(r"^(?:[a-z0-9-]+\.)+[a-z]{2,}$", re.IGNORECASE)

_GENERIC_MAIL_DOMAINS = {
    "gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "hotmail.fr", "live.com",
    "live.fr", "yahoo.com", "yahoo.fr", "proton.me", "protonmail.com", "icloud.com", "me.com",
    "orange.fr", "wanadoo.fr", "free.fr", "sfr.fr", "laposte.net", "gmx.com", "gmx.fr",
    "yandex.com", "mail.com", "aol.com",
}


def detect_observable(value: str) -> str:
    v = str(value or "").strip().lower()
    if v.startswith(("http://", "https://")):
        return "url"
    if _EMAIL_RE.match(v):
        return "email"
    if _IPV4_RE.match(v):
        return "ip"
    if re.match(r"^[a-z2-7]{56}\.onion$", v):
        return "onion"
    if _DOMAIN_RE.match(v):
        return "domain"
    if re.match(r"^[a-f0-9]{32,128}$", v):
        return "hash"
    return "username"


def _root_domain(host_or_url: str) -> str:
    h = str(host_or_url or "").strip().lower()
    if "://" in h:
        h = urllib.parse.urlparse(h).hostname or ""
    h = h.split(":")[0].strip(".")
    parts = [p for p in h.split(".") if p]
    return ".".join(parts[-2:]) if len(parts) >= 2 else h


def _http_get(url, headers=None, timeout=DEFAULT_TIMEOUT, max_bytes=350_000):
    """GET stdlib sans proxy local (routage via sentinel-dvpn)."""
    hdrs = {"User-Agent": DEFAULT_UA, "Accept": "*/*"}
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(url, headers=hdrs, method="GET")
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=timeout) as resp:
            return {
                "ok": True, "status": resp.status, "url": resp.geturl(),
                "text": resp.read(max_bytes).decode("utf-8", errors="replace"),
            }
    except urllib.error.HTTPError as exc:
        body = ""
        try:
            body = exc.read(32_000).decode("utf-8", errors="replace") if exc.fp else ""
        except Exception:
            pass
        return {"ok": False, "status": exc.code, "error": f"HTTP {exc.code}", "text": body}
    except Exception as exc:
        return {"ok": False, "status": 0, "error": str(exc), "text": ""}


def _handle_rate_limit_sync(status, source: str, key: str):
    """403/429 -> backoff + rotation NEWNYM Tor (best effort, jamais bloquant)."""
    try:
        code = int(status)
    except (TypeError, ValueError):
        return None
    queue = keyless_cache.get_rate_limit_queue(tor_control.get_tor_manager())
    if code not in (403, 429):
        queue.reset(source, key)
        return None
    delay = queue.next_delay(source, key)
    renewed = False
    try:
        renewed = asyncio.run(tor_control.get_tor_manager().renew_circuit(wait=False))
    except Exception:
        renewed = False
    return {"rate_limited": True, "delay": delay, "circuit_renewed": renewed}


def _fetch_cached(source, key, url, headers=None, cache=None, http_get=None, force_refresh=False, ttl=None):
    """GET JSON avec cache keyless (TTL par source) + gestion 403/429."""
    c = cache or keyless_cache.get_cache()
    http = http_get or _http_get
    key_n = str(key or "").strip().lower()
    if not force_refresh:
        hit = c.get(source, key_n)
        if hit is not None:
            return {"ok": True, "status": 200, "json": hit, "cached": True}
    resp = http(url, headers=headers)
    status = resp.get("status", 0)
    if status in (403, 429):
        _handle_rate_limit_sync(status, source, key_n)
    payload = None
    if resp.get("ok"):
        try:
            payload = json.loads(resp.get("text") or "null")
        except ValueError:
            payload = None
    if payload is not None:
        c.set(source, key_n, payload, ttl=ttl)
    return {"ok": bool(resp.get("ok")) and payload is not None, "status": status, "json": payload, "cached": False, "error": resp.get("error", "")}


def _result(connector, observable_type, value, query, title, snippet, confidence, source_name, source_url, via_tor=False, entities=None):
    return connector_result.normalize_connector_result({
        "connector": connector,
        "requires_api_key": False,
        "query": str(query or ""),
        "observable_type": observable_type,
        "value": str(value),
        "title": title,
        "snippet": str(snippet or "")[:500],
        "confidence": confidence,
        "provenance": {
            "source_name": source_name,
            "source_url": source_url,
            "via_tor": via_tor,
            "collected_at": connector_result.utc_now_iso(),
        },
        "extracted_entities": entities or {"onions": [], "emails": [], "domains": [], "ips": [], "pgp_fingerprints": [], "crypto_addresses": []},
    })


# ------------------------------------------------------------------------------
# 1. Shodan InternetDB
# ------------------------------------------------------------------------------
def query_internetdb(ip, http_get=None, cache=None, force_refresh=False):
    ip = str(ip or "").strip()
    if not _IPV4_RE.match(ip):
        return []
    url = f"https://internetdb.shodan.io/{urllib.parse.quote(ip)}"
    r = _fetch_cached("internetdb", ip, url, cache=cache, http_get=http_get, force_refresh=force_refresh)
    if not r["ok"] or not isinstance(r["json"], dict):
        return []
    d = r["json"]
    vulns = d.get("vulns") or []
    ports = d.get("ports") or []
    hostnames = d.get("hostnames") or []
    snippet = f"ports={ports} tags={d.get('tags') or []} cpes={d.get('cpes') or []} vulns={vulns[:10]}"
    out = [_result("keyless_internetdb", "ip", ip, ip, f"InternetDB {ip}", snippet, 0.9, "Shodan InternetDB", url)]
    for hn in hostnames[:10]:
        out.append(_result("keyless_internetdb", "domain", hn.lower(), ip, f"Hostname {hn}", f"IP {ip} résout aussi vers {hn}", 0.85, "Shodan InternetDB", url))
    return [x for x in out if x]


# ------------------------------------------------------------------------------
# 2. crt.sh (Certificate Transparency)
# ------------------------------------------------------------------------------
def query_crtsh(domain, http_get=None, cache=None, force_refresh=False, limit=25):
    dom = _root_domain(domain)
    if not dom:
        return []
    url = f"https://crt.sh/?q=%25.{urllib.parse.quote(dom)}&output=json"
    r = _fetch_cached("crtsh", dom, url, cache=cache, http_get=http_get, force_refresh=force_refresh, ttl=keyless_cache.DEFAULT_TTLS["crtsh"])
    if not r["ok"] or not isinstance(r["json"], list):
        return []
    subs, seen = [], set()
    for entry in r["json"][:200]:
        if not isinstance(entry, dict):
            continue
        for name in str(entry.get("name_value") or "").split("\n"):
            n = name.strip().lower().lstrip("*.")
            if n and n not in seen and _DOMAIN_RE.match(n):
                seen.add(n)
                subs.append(_result(
                    "keyless_crtsh", "domain", n, dom,
                    f"Sous-domaine CT : {n}",
                    f"not_before={entry.get('not_before','')} not_after={entry.get('not_after','')} issuer={str(entry.get('issuer_name',''))[:80]}",
                    0.85, "crt.sh", url,
                ))
        if len(subs) >= limit:
            break
    return [x for x in subs if x]


# ------------------------------------------------------------------------------
# 3. Wayback Machine CDX
# ------------------------------------------------------------------------------
def query_wayback(domain_or_url, http_get=None, cache=None, force_refresh=False, limit=50):
    dom = _root_domain(domain_or_url)
    if not dom:
        return []
    url = (
        "https://web.archive.org/cdx/search/cdx?url=*."
        + urllib.parse.quote(dom)
        + "/*&output=json&collapse=urlkey&limit=150"
    )
    r = _fetch_cached("wayback", dom, url, cache=cache, http_get=http_get, force_refresh=force_refresh, ttl=keyless_cache.DEFAULT_TTLS["wayback"])
    if not r["ok"] or not isinstance(r["json"], list) or len(r["json"]) < 2:
        return []
    out = []
    for row in r["json"][1:151]:
        if not isinstance(row, (list, tuple)) or len(row) < 3:
            continue
        original = str(row[2])
        ts = str(row[1])
        if not original.startswith(("http://", "https://")):
            continue
        out.append(_result(
            "keyless_wayback", "url", original, dom,
            f"URL archivée ({ts})", f"Archivée le {ts} pour *.{dom}", 0.8, "Wayback CDX", url,
        ))
        if len(out) >= limit:
            break
    return [x for x in out if x]


# ------------------------------------------------------------------------------
# 4. RIPEstat (ASN / préfixe / pays / contact d'abus)
# ------------------------------------------------------------------------------
def query_ripestat(ip, http_get=None, cache=None, force_refresh=False):
    ip = str(ip or "").strip()
    if not _IPV4_RE.match(ip):
        return []
    out = []
    url = f"https://stat.ripe.net/data/network-info/data.json?resource={urllib.parse.quote(ip)}"
    r = _fetch_cached("ripestat", f"netinfo:{ip}", url, cache=cache, http_get=http_get, force_refresh=force_refresh)
    if r["ok"] and isinstance(r["json"], dict):
        d = (r["json"].get("data") or {})
        snippet = f"asn={d.get('asn')} prefix={d.get('prefix')} country={d.get('country')} resource={d.get('resource')}"
        out.append(_result("keyless_ripestat", "ip", ip, ip, f"RIPEstat network-info {ip}", snippet, 0.9, "RIPEstat", url))
    url2 = f"https://stat.ripe.net/data/abuse-contact-finder/data.json?resource={urllib.parse.quote(ip)}"
    r2 = _fetch_cached("ripestat", f"abuse:{ip}", url2, cache=cache, http_get=http_get, force_refresh=force_refresh)
    if r2["ok"] and isinstance(r2["json"], dict):
        params = ((r2["json"].get("data") or {}).get("parameters") or {})
        abuse = ((r2["json"].get("data") or {}).get("abuse_contacts") or [])
        for em in abuse[:5]:
            e = str(em).strip().lower()
            if _EMAIL_RE.match(e):
                out.append(_result("keyless_ripestat", "email", e, ip, f"Contact d'abus RIPEstat pour {ip}", f"abuse-contact de {params.get('resource','')}", 0.85, "RIPEstat", url2))
    return [x for x in out if x]


# ------------------------------------------------------------------------------
# 5. DNS-over-HTTPS (Cloudflare, JSON) — aucune fuite DNS locale
# ------------------------------------------------------------------------------
DOH_RECORD_TYPES = ("A", "AAAA", "MX", "TXT", "NS")


def query_doh(domain, http_get=None, cache=None, force_refresh=False, record_types=None):
    dom = _root_domain(domain)
    if not dom:
        return []
    types = list(record_types or DOH_RECORD_TYPES)
    out = []
    txt_blob = []
    for rtype in types:
        url = f"https://cloudflare-dns.com/dns-query?name={urllib.parse.quote(dom)}&type={rtype}"
        headers = {"Accept": "application/dns-json"}
        r = _fetch_cached("doh", f"{dom}:{rtype}", url, headers=headers, cache=cache, http_get=http_get, force_refresh=force_refresh, ttl=keyless_cache.DEFAULT_TTLS["doh"])
        if not r["ok"] or not isinstance(r["json"], dict):
            continue
        for ans in (r["json"].get("Answer") or [])[:20]:
            if not isinstance(ans, dict):
                continue
            data = str(ans.get("data") or "").strip().rstrip(".")
            if not data:
                continue
            if rtype in ("A", "AAAA") and _IPV4_RE.match(data) or rtype == "AAAA" and ":" in data:
                out.append(_result("keyless_doh", "ip", data, dom, f"DNS {rtype} {dom}", f"{dom} {rtype} -> {data}", 0.9, "DoH Cloudflare", url))
            elif rtype == "MX":
                exch = data.split()[-1].lower()
                if _DOMAIN_RE.match(exch):
                    out.append(_result("keyless_doh", "domain", exch, dom, f"MX {dom}", f"{dom} MX -> {data}", 0.85, "DoH Cloudflare", url))
            elif rtype == "TXT":
                txt_blob.append(data[:200])
            elif rtype == "NS" and _DOMAIN_RE.match(data.lower()):
                out.append(_result("keyless_doh", "domain", data.lower(), dom, f"NS {dom}", f"{dom} NS -> {data}", 0.85, "DoH Cloudflare", url))
    if txt_blob:
        out.insert(0, _result("keyless_doh", "domain", dom, dom, f"TXT/SPF/DMARC {dom}", " | ".join(txt_blob)[:500], 0.85, "DoH Cloudflare", f"https://cloudflare-dns.com/dns-query?name={urllib.parse.quote(dom)}&type=TXT"))
    # dédup
    seen, dedup = set(), []
    for x in out:
        k = (x["observable_type"], x["value"])
        if x and k not in seen:
            seen.add(k)
            dedup.append(x)
    return dedup


# ------------------------------------------------------------------------------
# 6. AlienVault OTX (endpoints publics ; clé optionnelle secondaire)
# ------------------------------------------------------------------------------
_OTX_TYPE_MAP = {"ip": "IPv4", "domain": "domain", "url": "URL", "email": "email", "hash": "FileHash-SHA256", "onion": "hostname"}


def query_otx(observable_type, value, http_get=None, cache=None, force_refresh=False):
    otx_type = _OTX_TYPE_MAP.get(str(observable_type or "").lower())
    val = str(value or "").strip()
    if not otx_type or not val:
        return []
    url = f"https://otx.alienvault.com/api/v1/indicators/{otx_type}/{urllib.parse.quote(val, safe='')}/general"
    headers = {"Accept": "application/json"}
    if OTX_API_KEY:
        headers["X-OTX-API-KEY"] = OTX_API_KEY  # enrichissement optionnel, jamais requis
    r = _fetch_cached("otx", f"{otx_type}:{val.lower()}", url, headers=headers, cache=cache, http_get=http_get, force_refresh=force_refresh)
    if not r["ok"] or not isinstance(r["json"], dict):
        return []  # 401/403 sans clé -> aucun blocage
    d = r["json"]
    pulses = d.get("pulse_info", {}).get("count", 0) if isinstance(d.get("pulse_info"), dict) else 0
    snippet = f"pulses={pulses} reputation={d.get('reputation')} base_indicator={str(d.get('base_indicator', {}))[:120]}"
    res = _result("keyless_otx", str(observable_type), val, val, f"OTX {otx_type} {val}", snippet, 0.7, "AlienVault OTX", url)
    return [res] if res else []


# ------------------------------------------------------------------------------
# Pipeline d'enrichissement keyless par type d'observable
# ------------------------------------------------------------------------------
_SOURCES_BY_TYPE = {
    "ip": ("internetdb", "ripestat", "otx"),
    "domain": ("crtsh", "wayback", "doh", "otx"),
    "url": ("wayback", "doh"),
    "email": ("otx",),
    "hash": ("otx",),
    "onion": (),
    "username": (),
}


def providers_for(observable_type: str) -> tuple:
    return _SOURCES_BY_TYPE.get(str(observable_type or "").lower(), ())


def enrich_observable(
    observable_type,
    value,
    inv_id="",
    target="",
    force_refresh=False,
    sources=None,
    http_get=None,
    cache=None,
    sse_publish=None,
    ingest=True,
) -> dict:
    """
    Pipeline principal keyless : exécute les sources publiques sans clé pour
    un observable, met en cache, ingère les ConnectorResult dans le Coffre
    (et publie en SSE si demandé). Ne bloque jamais (aucune clé requise).
    """
    otype = detect_observable(value) if observable_type in (None, "", "auto") else str(observable_type).lower()
    val = str(value or "").strip()
    if not val:
        return {"ok": False, "error": "value vide", "results": [], "findings_added": 0}
    srcs = tuple(sources) if sources else providers_for(otype)
    if otype == "url":
        val_dom = _root_domain(val)
    elif otype == "email":
        val_dom = val.split("@")[-1].lower() if "@" in val else ""
    else:
        val_dom = val

    all_results = []
    by_source = {}
    for src in srcs:
        try:
            if src == "internetdb":
                res = query_internetdb(val, http_get=http_get, cache=cache, force_refresh=force_refresh)
            elif src == "crtsh":
                res = query_crtsh(val_dom, http_get=http_get, cache=cache, force_refresh=force_refresh)
            elif src == "wayback":
                res = query_wayback(val_dom or val, http_get=http_get, cache=cache, force_refresh=force_refresh)
            elif src == "ripestat":
                res = query_ripestat(val, http_get=http_get, cache=cache, force_refresh=force_refresh)
            elif src == "doh":
                res = query_doh(val_dom, http_get=http_get, cache=cache, force_refresh=force_refresh)
            elif src == "otx":
                res = query_otx(otype if otype != "url" else "url", val_dom if otype in ("email",) else val, http_get=http_get, cache=cache, force_refresh=force_refresh)
            else:
                res = []
        except Exception as exc:
            by_source[src] = {"ok": False, "error": str(exc), "count": 0}
            continue
        by_source[src] = {"ok": True, "count": len(res)}
        all_results.extend(res)

    ingest_res = {"stored": 0, "ingested": 0, "invalid": 0}
    if ingest and all_results:
        ingest_res = connector_result.ingest_connector_results(
            all_results, inv_id=inv_id, target=target or val,
            sse_publish=sse_publish, sse_event="keyless.hit",
        )
    return {
        "ok": True,
        "observable_type": otype,
        "value": val,
        "by_source": by_source,
        "count": len(all_results),
        "results": all_results,
        "findings_added": ingest_res["stored"],
        "ingested": ingest_res["ingested"],
    }


async def enrich_observable_async(observable_type, value, **kwargs):
    """Variante asynchrone : exécute `enrich_observable` dans un thread (hub threadé)."""
    return await asyncio.to_thread(enrich_observable, observable_type, value, **kwargs)


async def enrich_many_async(observables, inv_id="", target="", **kwargs):
    """Enrichit plusieurs observables en parallèle (gather + to_thread)."""
    tasks = [
        asyncio.to_thread(enrich_observable, otype, val, inv_id=inv_id, target=target or val, **kwargs)
        for otype, val in observables
    ]
    return await asyncio.gather(*tasks, return_exceptions=True)
