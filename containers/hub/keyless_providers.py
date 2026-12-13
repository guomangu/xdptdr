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


def _fetch_cached(source, key, url, headers=None, cache=None, http_get=None, force_refresh=False, ttl=None, inv_id=None):
    """GET JSON avec cache keyless (TTL par source) + gestion 403/429."""
    c = cache or keyless_cache.get_cache()
    http = http_get or _http_get
    key_n = str(key or "").strip().lower()
    if not force_refresh:
        try:
            hit = c.get(source, key_n, inv_id=inv_id or None)
        except Exception:
            hit = None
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
        try:
            c.set(source, key_n, payload, ttl=ttl, inv_id=inv_id or None)
        except Exception:
            pass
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
def query_internetdb(ip, http_get=None, cache=None, force_refresh=False, inv_id=None):
    ip = str(ip or "").strip()
    if not _IPV4_RE.match(ip):
        return []
    url = f"https://internetdb.shodan.io/{urllib.parse.quote(ip)}"
    r = _fetch_cached("internetdb", ip, url, cache=cache, http_get=http_get, force_refresh=force_refresh, inv_id=inv_id)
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
def query_crtsh(domain, http_get=None, cache=None, force_refresh=False, limit=25, inv_id=None):
    dom = _root_domain(domain)
    if not dom:
        return []
    url = f"https://crt.sh/?q=%25.{urllib.parse.quote(dom)}&output=json"
    r = _fetch_cached("crtsh", dom, url, cache=cache, http_get=http_get, force_refresh=force_refresh, inv_id=inv_id, ttl=keyless_cache.DEFAULT_TTLS["crtsh"])
    # Spec V2 §5.1 : circuit-breaker crt.sh -> certspotter (HTTP 502/503/504 ou délai dépassé -> status 0)
    if not r["ok"] or not isinstance(r["json"], list):
        if r.get("status") in (502, 503, 504, 0):
            return query_certspotter(dom, http_get=http_get, cache=cache, force_refresh=force_refresh, inv_id=inv_id, limit=limit)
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
def query_wayback(domain_or_url, http_get=None, cache=None, force_refresh=False, limit=50, inv_id=None):
    dom = _root_domain(domain_or_url)
    if not dom:
        return []
    url = (
        "https://web.archive.org/cdx/search/cdx?url=*."
        + urllib.parse.quote(dom)
        + "/*&output=json&collapse=urlkey&limit=150"
    )
    r = _fetch_cached("wayback", dom, url, cache=cache, http_get=http_get, force_refresh=force_refresh, inv_id=inv_id, ttl=keyless_cache.DEFAULT_TTLS["wayback"])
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
def query_ripestat(ip, http_get=None, cache=None, force_refresh=False, inv_id=None):
    ip = str(ip or "").strip()
    if not _IPV4_RE.match(ip):
        return []
    out = []
    url = f"https://stat.ripe.net/data/network-info/data.json?resource={urllib.parse.quote(ip)}"
    r = _fetch_cached("ripestat", f"netinfo:{ip}", url, cache=cache, http_get=http_get, force_refresh=force_refresh, inv_id=inv_id)
    if r["ok"] and isinstance(r["json"], dict):
        d = (r["json"].get("data") or {})
        snippet = f"asn={d.get('asn')} prefix={d.get('prefix')} country={d.get('country')} resource={d.get('resource')}"
        out.append(_result("keyless_ripestat", "ip", ip, ip, f"RIPEstat network-info {ip}", snippet, 0.9, "RIPEstat", url))
    url2 = f"https://stat.ripe.net/data/abuse-contact-finder/data.json?resource={urllib.parse.quote(ip)}"
    r2 = _fetch_cached("ripestat", f"abuse:{ip}", url2, cache=cache, http_get=http_get, force_refresh=force_refresh, inv_id=inv_id)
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


def query_doh(domain, http_get=None, cache=None, force_refresh=False, record_types=None, inv_id=None):
    dom = _root_domain(domain)
    if not dom:
        return []
    types = list(record_types or DOH_RECORD_TYPES)
    out = []
    txt_blob = []
    for rtype in types:
        url = f"https://cloudflare-dns.com/dns-query?name={urllib.parse.quote(dom)}&type={rtype}"
        headers = {"Accept": "application/dns-json"}
        r = _fetch_cached("doh", f"{dom}:{rtype}", url, headers=headers, cache=cache, http_get=http_get, force_refresh=force_refresh, inv_id=inv_id, ttl=keyless_cache.DEFAULT_TTLS["doh"])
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


def query_otx(observable_type, value, http_get=None, cache=None, force_refresh=False, inv_id=None):
    otx_type = _OTX_TYPE_MAP.get(str(observable_type or "").lower())
    val = str(value or "").strip()
    if not otx_type or not val:
        return []
    url = f"https://otx.alienvault.com/api/v1/indicators/{otx_type}/{urllib.parse.quote(val, safe='')}/general"
    headers = {"Accept": "application/json"}
    if OTX_API_KEY:
        headers["X-OTX-API-KEY"] = OTX_API_KEY  # enrichissement optionnel, jamais requis
    r = _fetch_cached("otx", f"{otx_type}:{val.lower()}", url, headers=headers, cache=cache, http_get=http_get, force_refresh=force_refresh, inv_id=inv_id)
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
                res = query_internetdb(val, http_get=http_get, cache=cache, force_refresh=force_refresh, inv_id=inv_id)
            elif src == "crtsh":
                res = query_crtsh(val_dom, http_get=http_get, cache=cache, force_refresh=force_refresh, inv_id=inv_id)
            elif src == "wayback":
                res = query_wayback(val_dom or val, http_get=http_get, cache=cache, force_refresh=force_refresh, inv_id=inv_id)
            elif src == "ripestat":
                res = query_ripestat(val, http_get=http_get, cache=cache, force_refresh=force_refresh, inv_id=inv_id)
            elif src == "doh":
                res = query_doh(val_dom, http_get=http_get, cache=cache, force_refresh=force_refresh, inv_id=inv_id)
            elif src == "otx":
                res = query_otx(otype if otype != "url" else "url", val_dom if otype in ("email",) else val, http_get=http_get, cache=cache, force_refresh=force_refresh, inv_id=inv_id)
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


# ==============================================================================
# Spec V2 §3/§5/§8 — Collecte passive zero-key complétée
# ==============================================================================

# --- §5.1 : CertSpotter (repli circuit-breaker de crt.sh) ---
def query_certspotter(domain, http_get=None, cache=None, force_refresh=False, limit=25, inv_id=None):
    dom = _root_domain(domain)
    if not dom:
        return []
    url = (
        "https://api.certspotter.com/v1/issuances?domain="
        + urllib.parse.quote(dom)
        + "&include_subdomains=true&expand=dns_names"
    )
    r = _fetch_cached("certspotter", dom, url, cache=cache, http_get=http_get, force_refresh=force_refresh, inv_id=inv_id)
    if not r["ok"] or not isinstance(r["json"], list):
        return []
    subs, seen = [], set()
    for entry in r["json"][:200]:
        if not isinstance(entry, dict):
            continue
        for name in entry.get("dns_names") or []:
            n = str(name).strip().lower().lstrip("*.")
            if n and n not in seen and _DOMAIN_RE.match(n):
                seen.add(n)
                subs.append(_result(
                    "keyless_certspotter", "domain", n, dom,
                    f"Sous-domaine CT (certspotter) : {n}",
                    f"not_before={entry.get('not_before','')} issuer={str(entry.get('issuer',{}).get('name',''))[:80]}",
                    0.85, "CertSpotter", url,
                ))
        if len(subs) >= limit:
            break
    return [x for x in subs if x]


# --- §3.2 : Gabarits de requêtes dorks déterministes par type d'entité (SearXNG local, format JSON) ---
DORK_TEMPLATES = {
    "domain": [
        "site:{target} (filetype:pdf OR filetype:docx OR filetype:xlsx OR filetype:csv)",
        "site:*.{target} -www",
        "site:{target} (inurl:admin OR inurl:login OR inurl:api OR inurl:config)",
    ],
    "username": [
        '"{target}" (site:github.com OR site:gitlab.com OR site:pastebin.com)',
        '"{target}" (site:linkedin.com/in/ OR site:viadeo.journaldunet.com)',
    ],
    "email": [
        '"{target}" (site:github.com OR site:gitlab.com OR site:pastebin.com)',
        '"{target}" (site:linkedin.com/in/ OR site:viadeo.journaldunet.com)',
    ],
    "person": [
        '"{target}" (filetype:pdf OR inurl:communique OR inurl:equipe OR inurl:mentions-legales)',
    ],
    "organization": [
        '"{target}" (filetype:pdf OR inurl:communique OR inurl:equipe OR inurl:mentions-legales)',
    ],
}

SEARXNG_URL = os.environ.get("SEARXNG_INTERNAL_URL", "http://127.0.0.1:8080")


def build_dork_queries(entity_type: str, target: str) -> list:
    """Retourne les gabarits de dorks déterministes pour un type d'entité (§3.2)."""
    et = str(entity_type or "").strip().lower().replace("type:", "")
    tpls = DORK_TEMPLATES.get(et) or DORK_TEMPLATES.get("person") or []
    t = str(target or "").strip()
    return [tpl.format(target=t) for tpl in tpls if t]


def query_searxng_dorks(entity_type, target, searxng_url=None, http_get=None, cache=None, force_refresh=False, limit=20, inv_id=None):
    """Exécute les dorks via l'API JSON locale de SearXNG (§3.1, réseau interne uniquement)."""
    base = (searxng_url or SEARXNG_URL).rstrip("/")
    queries = build_dork_queries(entity_type, target)
    out = []
    for q in queries:
        url = f"{base}/search?q={urllib.parse.quote(q)}&format=json"
        r = _fetch_cached("searxng_dorks", q.lower(), url, headers={"Accept": "application/json"}, cache=cache, http_get=http_get, force_refresh=force_refresh, inv_id=inv_id, ttl=1800)
        if not r["ok"] or not isinstance(r["json"], dict):
            continue
        for item in (r["json"].get("results") or [])[:limit]:
            if not isinstance(item, dict):
                continue
            u = str(item.get("url") or "")
            if not u:
                continue
            out.append(_result(
                "keyless_searxng_dorks", "url", u, target,
                str(item.get("title") or u)[:200],
                f"dork={q[:80]} | {str(item.get('content') or '')[:300]}",
                0.8, "SearXNG dorks", u,
            ))
    seen, dedup = set(), []
    for x in out:
        k = x["value"]
        if x and k not in seen:
            seen.add(k)
            dedup.append(x)
    return dedup


# --- §5.2 : DoH TXT — SPF (plages IP / prestataires) + jetons de vérification SaaS ---
SPF_INCLUDE_RE = re.compile(r"(?:^|\s)(?:include|v=spf1[^\s]*\s+)?([a-z0-9.-]+\.[a-z]{2,})", re.IGNORECASE)
SPF_IP_RE = re.compile(r"\b(?:ip4:|ip6:)([0-9a-fA-F:./]+)")
VERIFICATION_TOKEN_RE = re.compile(
    r"\b(google-site-verification|atlassian-domain-verification|docusign=|stripe-verification|"
    r"slack-domain-verification|facebook-domain-verification|apple-domain-verification|"
    r"ms|github-domain-verification|hubspot-|onetrust-|yandex-verification)[:=][^\s\"']+",
    re.IGNORECASE,
)
_MX_PROVIDER_MAP = {
    "google": "Google Workspace", "aspmx.l.google": "Google Workspace",
    "outlook.com": "Microsoft 365", "protection.outlook": "Microsoft 365",
    "protonmail": "Proton Mail", "proton.me": "Proton Mail",
    "zoho": "Zoho Mail", "zohomail": "Zoho Mail",
    "gmx": "GMX", "yahoo": "Yahoo Mail", "orange": "Orange Mail", "free.fr": "Free Mail",
}


def parse_spf_record(txt: str) -> dict:
    """Extrait d'un enregistrement SPF : plages IP autorisées + prestataires + mécanismes."""
    txt = str(txt or "")
    out = {"ips": [], "includes": [], "providers": [], "all": ""}
    if "v=spf1" not in txt.lower():
        return out
    for m in SPF_IP_RE.finditer(txt):
        out["ips"].append(m.group(1))
    for token in txt.split():
        low = token.lower()
        if low.startswith("include:"):
            inc = token.split(":", 1)[1].lower()
            out["includes"].append(inc)
            for key, label in _MX_PROVIDER_MAP.items():
                if key in inc:
                    out["providers"].append(label)
        elif low.startswith("redirect="):
            out["includes"].append(low.split("=", 1)[1])
        elif low.endswith("all") and low[0] in "+-~?":
            out["all"] = low
    out["providers"] = sorted(set(out["providers"]))
    return out


def extract_verification_tokens(txt: str) -> list:
    """Jetons de vérification SaaS présents dans les TXT (google-site-verification, etc.)."""
    return [m.group(0) for m in VERIFICATION_TOKEN_RE.finditer(str(txt or ""))]


def query_doh_txt_analysis(domain, http_get=None, cache=None, force_refresh=False, inv_id=None):
    """DoH TXT analysés : MX provider, SPF (IP/plages/prestataires), jetons de vérification SaaS."""
    dom = _root_domain(domain)
    if not dom:
        return []
    out = []
    url = f"https://cloudflare-dns.com/dns-query?name={urllib.parse.quote(dom)}&type=TXT"
    headers = {"Accept": "application/dns-json"}
    r = _fetch_cached("doh_txt", dom, url, headers=headers, cache=cache, http_get=http_get, force_refresh=force_refresh, inv_id=inv_id, ttl=keyless_cache.DEFAULT_TTLS["doh"])
    if not r["ok"] or not isinstance(r["json"], dict):
        return []
    txts = [str(a.get("data") or "").strip() for a in (r["json"].get("Answer") or []) if isinstance(a, dict)]
    spf = next((t for t in txts if t.lower().startswith("v=spf1")), "")
    tokens = []
    for t in txts:
        tokens.extend(extract_verification_tokens(t))
    if spf:
        parsed = parse_spf_record(spf)
        snippet = f"SPF: ips={parsed['ips']} prestataires={parsed['providers']} includes={parsed['includes'][:6]} all={parsed['all']}"
        out.append(_result("keyless_doh_txt", "domain", dom, dom, f"SPF {dom}", snippet, 0.9, "DoH Cloudflare", url))
    if tokens:
        out.append(_result("keyless_doh_txt", "domain", dom, dom, f"Jetons de vérification SaaS ({dom})", " | ".join(sorted(set(tokens))[:12]), 0.85, "DoH Cloudflare", url))
    url_mx = f"https://cloudflare-dns.com/dns-query?name={urllib.parse.quote(dom)}&type=MX"
    r2 = _fetch_cached("doh_txt", f"{dom}:MX", url_mx, headers=headers, cache=cache, http_get=http_get, force_refresh=force_refresh, inv_id=inv_id, ttl=keyless_cache.DEFAULT_TTLS["doh"])
    if r2["ok"] and isinstance(r2["json"], dict):
        for ans in (r2["json"].get("Answer") or [])[:10]:
            if isinstance(ans, dict):
                exch = str(ans.get("data") or "").split()[-1].lower().rstrip(".")
                provider = next((label for key, label in _MX_PROVIDER_MAP.items() if key in exch), "serveur auto-hébergé/autre")
                if _DOMAIN_RE.match(exch):
                    out.append(_result("keyless_doh_txt", "domain", exch, dom, f"MX {dom} -> {exch}", f"Fournisseur de messagerie : {provider}", 0.85, "DoH Cloudflare", url_mx))
    return [x for x in out if x]


# --- §5.4 : RIPEstat prefix-overview (ASN + détenteur officiel) ---
def query_ripestat_prefix(ip, http_get=None, cache=None, force_refresh=False, inv_id=None):
    ip = str(ip or "").strip()
    if not _IPV4_RE.match(ip):
        return []
    url = f"https://stat.ripe.net/data/prefix-overview/data.json?resource={urllib.parse.quote(ip)}"
    r = _fetch_cached("ripestat_prefix", ip, url, cache=cache, http_get=http_get, force_refresh=force_refresh, inv_id=inv_id)
    if not r["ok"] or not isinstance(r["json"], dict):
        return []
    d = r["json"].get("data") or {}
    asn = str(d.get("asn") or "")
    holder = str(d.get("holder") or "")
    prefix = str(d.get("prefix") or "")
    out = [_result("keyless_ripestat_prefix", "asn" if asn else "ip", asn or ip, ip, f"ASN {asn} ({holder})", f"prefix={prefix} holder={holder} resource={d.get('resource','')}", 0.9, "RIPEstat prefix-overview", url)]
    import warning_matcher
    if asn:
        hit = warning_matcher.check("asn", asn)
        if hit.get("shared_infrastructure"):
            out[0]["shared_infrastructure"] = True
            out[0]["warning_reason"] = hit.get("warning_reason", "")
    return [x for x in out if x]


# --- §5.5 : RDAP (IANA bootstrap public) — registrar, dates, NS ---
def query_rdap(domain, http_get=None, cache=None, force_refresh=False, inv_id=None):
    dom = _root_domain(domain)
    if not dom:
        return []
    url = f"https://rdap.org/domain/{urllib.parse.quote(dom)}"
    r = _fetch_cached("rdap", dom, url, headers={"Accept": "application/rdap+json, application/json"}, cache=cache, http_get=http_get, force_refresh=force_refresh, inv_id=inv_id)
    if not r["ok"] or not isinstance(r["json"], dict):
        return []
    d = r["json"]
    out = []
    registrar = ""
    dates = {}
    ns = []
    entities = d.get("entities") or []
    for ent in entities:
        if not isinstance(ent, dict):
            continue
        roles = ent.get("roles") or []
        if "registrar" in roles and not registrar:
            vcard = ent.get("vcardArray")
            if isinstance(vcard, list) and len(vcard) > 1:
                for item in vcard[1]:
                    if isinstance(item, (list, tuple)) and item and str(item[0]).lower() == "fn" and len(item) > 3:
                        registrar = str(item[3]).strip()
                        break
    for ev in d.get("events") or []:
        if isinstance(ev, dict):
            dates[str(ev.get("eventAction") or "")] = str(ev.get("eventDate") or "")
    for n in d.get("nameservers") or []:
        if isinstance(n, dict) and n.get("ldhName"):
            ns.append(str(n["ldhName"]).lower())
    snippet = f"registrar={registrar or '?'} creation={dates.get('registration','?')} expiration={dates.get('expiration','?')} update={dates.get('last changed','?')} ns={ns[:6]}"
    out.append(_result("keyless_rdap", "domain", dom, dom, f"RDAP {dom}", snippet, 0.9, "RDAP (rdap.org)", url))
    if registrar:
        out.append(_result("keyless_rdap", "domain", registrar.lower(), dom, f"Registrar de {dom}", f"Registrar : {registrar}", 0.8, "RDAP", url))
    for n in ns[:6]:
        out.append(_result("keyless_rdap", "domain", n, dom, f"NS {dom}", f"Serveur de noms : {n}", 0.85, "RDAP", url))
    return [x for x in out if x]


# --- §8 : Registres légaux & financiers sans clé (UA conforme Open Data) ---
LEGAL_UA = "xdptdr-osint-workbench/2.0"
LEGAL_REGISTRIES = ("gouv_entreprises", "bodacc", "gleif", "zefix", "sec_edgar")


def _legal_headers():
    return {"User-Agent": LEGAL_UA, "Accept": "application/json"}


def query_legal_registry(registry, query, http_get=None, cache=None, force_refresh=False, inv_id=None):
    """Interroge un registre public sans clé API (header UA `xdptdr-osint-workbench/2.0`)."""
    reg = str(registry or "").strip().lower()
    q = str(query or "").strip()
    if not q:
        return []
    if reg == "gouv_entreprises":
        url = f"https://recherche-entreprises.api.gouv.fr/search?q={urllib.parse.quote(q)}"
        r = _fetch_cached("legal_gouv", q.lower(), url, headers=_legal_headers(), cache=cache, http_get=http_get, force_refresh=force_refresh, inv_id=inv_id)
        if not r["ok"] or not isinstance(r["json"], dict):
            return []
        out = []
        for ent in (r["json"].get("results") or [])[:10]:
            if not isinstance(ent, dict):
                continue
            nom = str(ent.get("nom_complet") or ent.get("denomination") or q)
            siren = str((ent.get("siren") or ""))
            siege = ent.get("siege") or {}
            adr = ", ".join(str(x) for x in [siege.get("adresse"), siege.get("code_postal"), siege.get("libelle_commune")] if x)
            dirigeants = []
            for d in (ent.get("dirigeants") or [])[:10]:
                if isinstance(d, dict):
                    dirigeants.append(f"{d.get('nom','')} {d.get('prenoms','')} ({d.get('qualite','')})")
            naf = str(ent.get("activite_principale") or "")
            snippet = f"SIREN={siren} NAF={naf} adresse={adr} dirigeants={'; '.join(dirigeants)[:200]}"
            out.append(_result("legal_gouv_entreprises", "siren", siren or nom, q, f"{nom} (SIREN {siren})", snippet, 0.95, "API Recherche Entreprises", url))
        return [x for x in out if x]
    if reg == "bodacc":
        url = (
            "https://bodacc-datadila.opendatasoft.com/api/explore/v2.1/catalog/datasets/annonces-commerciales/records?"
            + urllib.parse.urlencode({"where": f'search(registre,"{q}")', "limit": "20"})
        )
        r = _fetch_cached("legal_bodacc", q.lower(), url, headers=_legal_headers(), cache=cache, http_get=http_get, force_refresh=force_refresh, inv_id=inv_id)
        if not r["ok"] or not isinstance(r["json"], dict):
            return []
        out = []
        for rec in (r["json"].get("results") or [])[:20]:
            if not isinstance(rec, dict):
                continue
            pub = str(rec.get("publication") or rec.get("datepub") or "")
            nature = str(rec.get("nature") or rec.get("type_annonce") or "")
            tribunal = str(rec.get("tribunal") or "")
            out.append(_result("legal_bodacc", "siren", q, q, f"BODACC {q} : {nature}", f"publication={pub} tribunal={tribunal} nature={nature}", 0.9, "BODACC (OpenDataSoft)", url))
        return [x for x in out if x]
    if reg == "gleif":
        url = f"https://api.gleif.org/api/v1/lei-records?filter[entity.legalName]={urllib.parse.quote(q)}"
        r = _fetch_cached("legal_gleif", q.lower(), url, headers=_legal_headers(), cache=cache, http_get=http_get, force_refresh=force_refresh, inv_id=inv_id)
        if not r["ok"] or not isinstance(r["json"], dict):
            return []
        out = []
        for rec in (r["json"].get("data") or [])[:10]:
            if not isinstance(rec, dict):
                continue
            lei = str((rec.get("attributes") or {}).get("lei") or "")
            name = str((rec.get("attributes") or {}).get("entity", {}).get("legalName") or q)
            juris = str((rec.get("attributes") or {}).get("jurisdiction") or "")
            status = str((rec.get("attributes") or {}).get("status") or "")
            rel = (rec.get("relationships") or {})
            parent = ""
            for kind in ("direct-parent", "ultimate-parent"):
                rels = ((rel.get(kind) or {}).get("data") or [])
                if rels:
                    parent = f"{kind}={rels[0].get('id','')}"
                    break
            out.append(_result("legal_gleif", "lei", lei or name, q, f"LEI {name}", f"LEI={lei} juridiction={juris} statut={status} {parent}", 0.95, "GLEIF", url))
        return [x for x in out if x]
    if reg == "zefix":
        url = "https://www.zefix.admin.ch/ZefixPublicREST/api/v1/firm/search.json"
        r = _fetch_cached("legal_zefix", q.lower(), url + "?" + urllib.parse.urlencode({"name": q}), headers=_legal_headers(), cache=cache, http_get=http_get, force_refresh=force_refresh, inv_id=inv_id)
        if not r["ok"] or not isinstance(r["json"], list):
            return []
        out = []
        for firm in r["json"][:10]:
            if not isinstance(firm, dict):
                continue
            uid = str(firm.get("uid") or firm.get("ide") or "")
            name = str(firm.get("name") or q)
            canton = str(firm.get("canton") or "")
            legal = str(firm.get("legalForm") or "")
            purpose = str(firm.get("purpose") or "")[:200]
            out.append(_result("legal_zefix", "ide", uid or name, q, f"{name} (UID {uid})", f"canton={canton} forme={legal} objet={purpose}", 0.95, "Zefix (CH)", url))
        return [x for x in out if x]
    if reg == "sec_edgar":
        # company_tickers.json (mapping nom -> CIK) puis submissions/CIK##########.json
        tickers_url = "https://www.sec.gov/files/company_tickers.json"
        headers = _legal_headers()
        r = _fetch_cached("legal_sec", "tickers", tickers_url, headers=headers, cache=cache, http_get=http_get, force_refresh=force_refresh, inv_id=inv_id)
        if not r["ok"] or not isinstance(r["json"], dict):
            return []
        cik = ""
        ql = q.lower()
        for item in r["json"].values():
            if isinstance(item, dict) and ql in str(item.get("title", "")).lower():
                cik = str(item.get("cik_str", "")).zfill(10)
                break
        if not cik:
            return []
        url = f"https://data.sec.gov/submissions/CIK{cik}.json"
        r2 = _fetch_cached("legal_sec", f"cik:{cik}", url, headers=headers, cache=cache, http_get=http_get, force_refresh=force_refresh, inv_id=inv_id)
        if not r2["ok"] or not isinstance(r2["json"], dict):
            return []
        d = r2["json"]
        out = [_result("legal_sec_edgar", "cik", cik, q, f"SEC EDGAR CIK {cik} — {d.get('name','')}", f"forme={d.get('form')} adresse={str(d.get('addresses',{}))[:200]}", 0.95, "SEC EDGAR", url)]
        filings = ((d.get("filings") or {}).get("recent") or {})
        forms = list((filings.get("form") or [])[:10])
        if forms:
            out.append(_result("legal_sec_edgar", "cik", cik, q, f"Déclarations récentes CIK {cik}", f"forms={forms}", 0.85, "SEC EDGAR", url))
        return [x for x in out if x]
    return []
