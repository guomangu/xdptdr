#!/usr/bin/env python3
"""
Audit passif instantané d'URL / Domaine (inspiré de Web-Check).
100 % bibliothèque standard Python 3.11 (ssl, socket, urllib, re, json).
Analyse TLS/X.509 (SAN), en-têtes HTTP, chaîne de redirections, empreinte technologique,
identifiants analytiques (UA-/G-/GTM-) et fichiers d'exposition (/robots.txt, /.well-known/security.txt).
"""

import re
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

_CONTAINERS_ROOT = str(Path(__file__).resolve().parents[1])
if _CONTAINERS_ROOT not in sys.path:
    sys.path.insert(0, _CONTAINERS_ROOT)
from common import url_security


class _RedirectTracker(urllib.request.HTTPRedirectHandler):
    """Capture la chaîne complète des redirections HTTP (301/302/303/307/308)."""

    def __init__(self, chain):
        super().__init__()
        self._chain = chain

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        self._chain.append({
            "status": code,
            "from": req.full_url,
            "to": newurl,
        })
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _normalize_url(url_or_domain):
    raw = (url_or_domain or "").strip()
    if not raw:
        return "", ""
    if not raw.startswith(("http://", "https://")):
        raw = "https://" + raw
    try:
        parsed = urllib.parse.urlsplit(raw)
        host = (parsed.hostname or "").lower()
        return raw, host
    except ValueError:
        return "", ""


def _extract_tls_info(host, port=443, timeout=4.0):
    """Récupère le certificat TLS/X.509 et la liste complète des SAN sans scan actif."""
    if not host:
        return {"ok": False, "error": "Hôte vide"}

    ctx = ssl.create_default_context()
    try:
        sock = url_security.connect_public_host(host, port, timeout=timeout)
        with sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert() or {}
                cipher = ssock.cipher()
                tls_version = ssock.version()
    except ssl.SSLCertVerificationError as exc:
        # Fallback non vérifié pour détecter au moins la présence TLS et l'erreur de certificat
        try:
            unverified = ssl.create_default_context()
            unverified.check_hostname = False
            unverified.verify_mode = ssl.CERT_NONE
            sock = url_security.connect_public_host(host, port, timeout=timeout)
            with sock:
                with unverified.wrap_socket(sock, server_hostname=host) as ssock:
                    return {
                        "ok": False,
                        "verified": False,
                        "tls_version": ssock.version(),
                        "error": f"Certificat non vérifié : {exc}",
                        "san": [],
                    }
        except Exception as exc2:
            return {"ok": False, "error": str(exc2), "san": []}
    except Exception as exc:
        return {"ok": False, "error": str(exc), "san": []}

    def _flatten_dn(dn_tuples):
        out = {}
        for rdn in dn_tuples or ():
            for k, v in rdn:
                out[k] = v
        return out

    subject = _flatten_dn(cert.get("subject"))
    issuer = _flatten_dn(cert.get("issuer"))
    san_entries = []
    for typ, val in cert.get("subjectAltName", ()):
        if typ in ("DNS", "IP Address"):
            v = val.strip().lower()
            if v and v not in san_entries:
                san_entries.append(v)

    return {
        "ok": True,
        "verified": True,
        "tls_version": tls_version,
        "cipher": cipher[0] if cipher else "",
        "subject": subject,
        "issuer": issuer,
        "notBefore": cert.get("notBefore", ""),
        "notAfter": cert.get("notAfter", ""),
        "san": san_entries[:150],
    }


def _detect_technologies(headers_lower, html_sample):
    """Détection légère de technologies dans les en-têtes HTTP et le HTML."""
    techs = set()
    server = headers_lower.get("server", "")
    powered = headers_lower.get("x-powered-by", "")
    via = headers_lower.get("via", "")
    h_low = (html_sample or "").lower()

    if "cloudflare" in server or "cf-ray" in headers_lower or "__cf_bm" in headers_lower.get("set-cookie", ""):
        techs.add("Cloudflare")
    if "nginx" in server:
        techs.add("Nginx")
    if "apache" in server:
        techs.add("Apache")
    if "caddy" in server:
        techs.add("Caddy")
    if "litespeed" in server:
        techs.add("LiteSpeed")
    if "iis" in server or "asp.net" in powered or "x-aspnet-version" in headers_lower:
        techs.add("ASP.NET")
    if "php" in powered:
        techs.add("PHP")
    if "express" in powered:
        techs.add("Express")
    if "next.js" in powered or "__next_data__" in h_low or "/_next/static" in h_low:
        techs.add("Next.js")
    if "wp-content" in h_low or "wp-includes" in h_low or re.search(r'<meta[^>]+wordpress', h_low):
        techs.add("WordPress")
    if "matomo" in h_low or "piwik.js" in h_low or "_paq.push" in h_low:
        techs.add("Matomo")
    if "drupal" in h_low or "drupal" in headers_lower.get("x-generator", ""):
        techs.add("Drupal")
    if "cdn.shopify.com" in h_low or "x-shopify-stage" in headers_lower:
        techs.add("Shopify")
    if "data-reactroot" in h_low or "react-dom" in h_low:
        techs.add("React")
    if "data-v-" in h_low or "__vue__" in h_low:
        techs.add("Vue.js")
    if "varnish" in via or "x-varnish" in headers_lower:
        techs.add("Varnish")
    if "cloudfront" in via or "x-amz-cf-id" in headers_lower:
        techs.add("AWS CloudFront")

    # Identifiants analytiques (Google Analytics UA-/G- & Tag Manager GTM-)
    analytics = set()
    for pat in (
        r"\bUA-\d{4,10}-\d{1,4}\b",
        r"\bG-[A-Z0-9]{6,12}\b",
        r"\bGTM-[A-Z0-9]{5,10}\b",
    ):
        for m in re.findall(pat, html_sample or ""):
            analytics.add(m)

    if analytics:
        techs.add("Google Analytics / GTM")

    return sorted(techs), sorted(analytics)


def extract_rel_me_links(html_sample, base_url=""):
    """
    V2.5 — Extrait les liens vérifiés IndieWeb / Mastodon (`<a rel="me" href="...">`
    et `<link rel="me" href="...">`) prouvant une propriété bidirectionnelle.
    """
    if not html_sample:
        return []
    links = []
    seen = set()
    # Recherche les balises <a> et <link> contenant rel="...me..."
    tag_re = re.compile(r"<(?:a|link)\b[^>]*>", re.IGNORECASE)
    rel_re = re.compile(r"""\brel\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))""", re.IGNORECASE)
    href_re = re.compile(r"""\bhref\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))""", re.IGNORECASE)

    for tag in tag_re.findall(html_sample):
        rm = rel_re.search(tag)
        if not rm:
            continue
        rel_val = (rm.group(1) or rm.group(2) or rm.group(3) or "").lower().split()
        if "me" not in rel_val:
            continue
        hm = href_re.search(tag)
        if not hm:
            continue
        href = (hm.group(1) or hm.group(2) or hm.group(3) or "").strip()
        if not href or href.startswith(("#", "javascript:", "mailto:")):
            continue
        if base_url and not href.startswith(("http://", "https://")):
            href = urllib.parse.urljoin(base_url, href)
        if href.startswith(("http://", "https://")) and href not in seen:
            seen.add(href)
            links.append(href)
            if len(links) >= 30:
                break
    return links


def extract_external_uids(html_sample, host=""):
    """
    V2.5 — Extrait les identifiants numériques immuables de plateforme (`external_uid`)
    présents dans le DOM HTML (`data-user-id`, `twitter:creator:id`, `profile_id`, etc.).
    """
    if not html_sample:
        return []
    found = []
    seen = set()
    patterns = (
        ("data-user-id", r"""data-user-id\s*=\s*["'](\d{3,22})["']"""),
        ("twitter_creator_id", r"""name\s*=\s*["']twitter:creator:id["'][^>]*content\s*=\s*["'](\d{3,22})["']"""),
        ("fb_profile_id", r"""(?:al:ios:url|al:android:url)["'][^>]*content\s*=\s*["']fb://profile/(\d{5,22})["']"""),
        ("octolytics_uid", r"""name\s*=\s*["']octolytics-dimension-user_id["'][^>]*content\s*=\s*["'](\d{1,22})["']"""),
        ("orcid_id", r"""\b(\d{4}-\d{4}-\d{4}-\d{3}[\dX])\b"""),
    )
    for kind, pat in patterns:
        for m in re.findall(pat, html_sample, flags=re.IGNORECASE):
            uid = str(m).strip()
            key = (kind, uid)
            if uid and key not in seen:
                seen.add(key)
                found.append({"kind": kind, "uid": uid, "host": host})
                if len(found) >= 15:
                    return found
    return found


def _fetch_text_opportunistic(opener, url, timeout=3.0, max_bytes=32768):
    try:
        req = urllib.request.Request(
            url,
            headers={"User-Agent": "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0"},
        )
        with opener.open(req, timeout=timeout) as resp:
            if resp.status != 200:
                return {"present": False, "status": resp.status}
            ct = (resp.headers.get("Content-Type") or "").lower()
            raw = resp.read(max_bytes).decode("utf-8", errors="replace")
            if "html" in ct and "<html" in raw[:300].lower():
                return {"present": False, "status": resp.status, "note": "HTML fallback"}
            return {"present": True, "status": resp.status, "content": raw.strip()[:8000]}
    except Exception:
        return {"present": False, "status": 0}


def run_webcheck(url_or_domain, timeout=6.0):
    """Exécute un audit passif complet (TLS/SAN, HTTP headers, redirections, tech, robots.txt, security.txt)."""
    t0 = time.monotonic()
    url, host = _normalize_url(url_or_domain)
    if not url or not host:
        return {"ok": False, "error": "URL ou domaine invalide."}
    try:
        validated = url_security.validate_url(url)
    except url_security.UnsafeURL as exc:
        return {"ok": False, "error": str(exc)}

    url, host = validated.url, validated.host
    parsed = urllib.parse.urlparse(url)
    port = validated.port

    # 1. Certificat TLS/X.509 (même si l'URL était http://, on sonde 443 si pas de port custom)
    tls_port = port if parsed.scheme == "https" else 443
    tls_info = _extract_tls_info(host, port=tls_port, timeout=min(timeout, 4.0))

    # 2. En-têtes HTTP, chaîne de redirections & empreinte HTML
    redirect_chain = []
    opener = url_security.build_safe_opener(
        _RedirectTracker(redirect_chain),
    )

    http_info = {
        "ok": False,
        "status": 0,
        "final_url": url,
        "redirects": redirect_chain,
        "headers": {},
        "security_headers": {},
    }
    html_sample = ""

    try:
        req = urllib.request.Request(
            url,
            headers={
                "User-Agent": "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0",
                "Accept": "text/html,application/xhtml+xml,text/plain;q=0.9,*/*;q=0.8",
            },
        )
        with opener.open(req, timeout=timeout) as resp:
            http_info["ok"] = True
            http_info["status"] = resp.status
            http_info["final_url"] = resp.geturl()
            raw_headers = {k: v for k, v in resp.headers.items()}
            headers_lower = {k.lower(): v.lower() for k, v in raw_headers.items()}
            http_info["headers"] = {
                "Server": raw_headers.get("Server", ""),
                "X-Powered-By": raw_headers.get("X-Powered-By", ""),
                "Via": raw_headers.get("Via", ""),
                "Content-Type": raw_headers.get("Content-Type", ""),
            }
            sec_keys = [
                "Strict-Transport-Security",
                "Content-Security-Policy",
                "X-Frame-Options",
                "X-Content-Type-Options",
                "Referrer-Policy",
            ]
            http_info["security_headers"] = {k: raw_headers.get(k, "") for k in sec_keys}
            html_sample = resp.read(250_000).decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        http_info["status"] = exc.code
        http_info["error"] = f"HTTP {exc.code}"
        raw_headers = {k: v for k, v in (exc.headers.items() if exc.headers else [])}
        headers_lower = {k.lower(): v.lower() for k, v in raw_headers.items()}
        http_info["headers"] = {
            "Server": raw_headers.get("Server", ""),
            "X-Powered-By": raw_headers.get("X-Powered-By", ""),
            "Via": raw_headers.get("Via", ""),
        }
        try:
            html_sample = exc.read(100_000).decode("utf-8", errors="replace") if exc.fp else ""
        except Exception:
            html_sample = ""
    except Exception as exc:
        http_info["error"] = str(exc)
        headers_lower = {}

    technologies, analytics_ids = _detect_technologies(headers_lower, html_sample)
    rel_me_links = extract_rel_me_links(html_sample, base_url=http_info["final_url"])
    external_uids = extract_external_uids(html_sample, host=host)

    # 3. Fichiers d'exposition standard (timeout court 3s)
    base_opener = url_security.build_safe_opener()
    final_parsed = urllib.parse.urlparse(http_info["final_url"])
    origin = f"{final_parsed.scheme or 'https'}://{final_parsed.netloc or host}"
    robots_info = _fetch_text_opportunistic(base_opener, f"{origin}/robots.txt", timeout=3.0)
    security_txt_info = _fetch_text_opportunistic(base_opener, f"{origin}/.well-known/security.txt", timeout=3.0)

    if robots_info.get("present"):
        disallowed = re.findall(r"(?im)^Disallow:\s*(\S+)", robots_info.get("content", ""))
        sitemaps = re.findall(r"(?im)^Sitemap:\s*(\S+)", robots_info.get("content", ""))
        robots_info["disallowed"] = disallowed[:40]
        robots_info["sitemaps"] = sitemaps[:10]

    elapsed_ms = int((time.monotonic() - t0) * 1000)
    return {
        "ok": bool(http_info["ok"] or tls_info.get("ok")),
        "url": url,
        "host": host,
        "tls": tls_info,
        "http": http_info,
        "technologies": technologies,
        "analytics_ids": analytics_ids,
        "rel_me_links": rel_me_links,
        "external_uids": external_uids,
        "robots_txt": robots_info,
        "security_txt": security_txt_info,
        "elapsed_ms": elapsed_ms,
    }


def webcheck_to_findings(wc, target=""):
    """Convertit les résultats d'un audit Web-Check en découvertes structurées pour vault.store_findings()."""
    if not isinstance(wc, dict) or not wc.get("ok"):
        return []

    items = []
    host = wc.get("host", "")
    url = wc.get("url", "")
    tls = wc.get("tls") or {}

    # 1. Sous-domaines / domaines découverts via SAN TLS
    for san in (tls.get("san") or [])[:50]:
        clean_san = san.lstrip("*.")
        if not clean_san or clean_san == host:
            continue
        items.append({
            "source": "webcheck",
            "title": f"TLS SAN : {san}",
            "value": clean_san,
            "url": f"https://{clean_san}",
            "snippet": f"Découvert dans le certificat X.509 de {host} (émetteur: {(tls.get('issuer') or {}).get('organizationName', 'Inconnu')})",
            "engine": "webcheck-tls",
            "category": "infra",
            "tags": ["webcheck", "tls-san", "infra"],
            "confidence": 0.92,
            "created_at_ext": tls.get("notBefore", ""),
            "closed_at_ext": tls.get("notAfter", ""),
            "relation_type": "HAS_SUBDOMAIN" if host and clean_san.endswith(host) else "SHARES_TLS_SAN",
        })

    # 2. Identifiants analytiques (très forts pour le pivot cross-domaines)
    for aid in wc.get("analytics_ids") or []:
        items.append({
            "source": "webcheck",
            "title": f"Analytics ID : {aid}",
            "value": aid,
            "url": url,
            "snippet": f"Identifiant analytique détecté dans le HTML de {host}",
            "engine": "webcheck-analytics",
            "category": "infra",
            "tags": ["webcheck", "analytics", "pivot"],
            "confidence": 0.95,
            "relation_type": "USES_ANALYTICS",
        })

    # 3. Technologies détectées
    techs = wc.get("technologies") or []
    if techs:
        items.append({
            "source": "webcheck",
            "title": f"Empreinte technique ({host}) : {', '.join(techs[:8])}",
            "value": ", ".join(techs),
            "url": url,
            "snippet": f"Server={wc.get('http', {}).get('headers', {}).get('Server', '')} | X-Powered-By={wc.get('http', {}).get('headers', {}).get('X-Powered-By', '')}",
            "engine": "webcheck-tech",
            "category": "infra",
            "tags": ["webcheck", "tech", "infra"],
            "confidence": 0.88,
            "relation_type": "USES_TECH",
        })

    # 4. Contacts trouvés dans /.well-known/security.txt
    sec_txt = wc.get("security_txt") or {}
    if sec_txt.get("present") and sec_txt.get("content"):
        emails = set(re.findall(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}", sec_txt["content"]))
        for em in sorted(emails)[:10]:
            items.append({
                "source": "webcheck",
                "title": f"Security.txt contact : {em}",
                "value": em.lower(),
                "url": f"https://{host}/.well-known/security.txt",
                "snippet": f"Contact sécurité déclaré dans /.well-known/security.txt sur {host}",
                "engine": "webcheck-security-txt",
                "category": "contact",
                "tags": ["webcheck", "security.txt", "email"],
                "confidence": 0.95,
                "relation_type": "CONTAINS_CONTACT",
            })

    # 5. Liens vérifiés IndieWeb / Mastodon (`rel="me"`)
    for link in (wc.get("rel_me_links") or [])[:20]:
        items.append({
            "source": "webcheck",
            "title": f"Lien vérifié rel=\"me\" ({host}) -> {link}",
            "value": link,
            "url": link,
            "snippet": f"Balise <a/link rel=\"me\"> détectée sur {url} prouvant une propriété bidirectionnelle",
            "engine": "webcheck-rel-me",
            "category": "identity",
            "tags": ["webcheck", "rel:me", "qual:verified_link"],
            "confidence": 0.92,
            "relation_type": "VERIFIED_LINK",
        })

    # 6. Identifiants numériques immuables (`external_uid`)
    for uinfo in (wc.get("external_uids") or [])[:10]:
        uid = uinfo.get("uid", "")
        ukind = uinfo.get("kind", "uid")
        if not uid:
            continue
        items.append({
            "source": "webcheck",
            "title": f"Plateforme UID ({ukind}) : {uid}",
            "value": uid,
            "url": url,
            "snippet": f"Identifiant numérique immuable ({ukind}) extrait du DOM de {host}",
            "engine": "webcheck-uid",
            "category": "identity",
            "tags": ["webcheck", "external_uid", f"uid:{ukind}"],
            "confidence": 0.96,
            "external_uid": f"{ukind}:{uid}",
            "relation_type": "SAME_PLATFORM_UID",
        })

    return items


# ==============================================================================
# LOT 3 — Pipeline keyless principal dès qu'une IP, un domaine ou une URL est soumis
# ==============================================================================
def enrich_host_keyless(url_or_domain, inv_id="", target=""):
    """Enrichissement Zero-Key (DoH, OTX, InternetDB, RIPEstat, crt.sh, Wayback) pour un hôte."""
    import keyless_providers

    _, host = _normalize_url(url_or_domain)
    if not host:
        return {"ok": False, "error": "hôte invalide", "findings_added": 0}
    otype = keyless_providers.detect_observable(host)
    if otype == "url":
        otype = "domain"
    return keyless_providers.enrich_observable(otype, host, inv_id=inv_id, target=target or host)
