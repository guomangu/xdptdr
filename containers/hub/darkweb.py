#!/usr/bin/env python3
"""
V2.2 — Collecteur Dark Web contrôlé (`Tor-over-VPN`, 100 % stdlib Python 3.11).
Architecture réseau :
  osint-hub (:8090) -> SOCKS5 127.0.0.1:9050 [osint-tor (96m)] -> Tunnel VPN [sentinel-dvpn] -> Réseau Tor

Modes d'opération :
  1. Mode Passif (par défaut) : interrogation de l'indexeur Clearnet Ahmia (`https://ahmia.fi/search/?q=...`),
     extraction stricte des titres, URLs `.onion` v3 (56 caractères base32) et extraits textuels
     (aucun téléchargement binaire automatique).
  2. Mode Actif (`allow_onion_fetch=True`, opt-in explicite) : résolution HTTP sur `.onion` v3 via
     un client SOCKS5h RFC 1928 (`ATYP=0x03`, résolution DNS distante dans Tor sans aucune fuite DNS locale),
     extraction du texte brut et scellement cryptographique `SHA-256 + HMAC-SHA256` dans le Coffre.
"""

import html as html_lib
import json
import os
import re
import socket
import ssl
import struct
import urllib.parse
import urllib.request

import connector_result
import keyless_cache
import vault

TOR_SOCKS_HOST = os.environ.get("TOR_SOCKS_HOST", "127.0.0.1")
TOR_SOCKS_PORT = int(os.environ.get("TOR_SOCKS_PORT", "9050"))
# LOT 2 : micro-service darkweb autonome (aucun port publié sur l'hôte)
DARKWEB_SERVICE_URL = os.environ.get("DARKWEB_INTERNAL_URL", "http://127.0.0.1:8094")
DARKWEB_SERVICE_TIMEOUT = float(os.environ.get("DARKWEB_SERVICE_TIMEOUT", "75"))

ONION_V3_HOST_RE = re.compile(r"^[a-z2-7]{56}\.onion$", re.IGNORECASE)
ONION_V3_URL_RE = re.compile(r"https?://[a-z2-7]{56}\.onion(?:/[^\s\"'<>]*)?", re.IGNORECASE)


def is_valid_onion_v3_url(url):
    """Vérifie qu'une URL pointe strictement vers un service caché Tor `.onion` v3 (56 car. base32)."""
    try:
        parsed = urllib.parse.urlparse(str(url or "").strip())
        if parsed.scheme not in ("http", "https"):
            return False
        host = (parsed.hostname or "").lower()
        return bool(ONION_V3_HOST_RE.fullmatch(host))
    except Exception:
        return False


def check_tor_socks(host=None, port=None, timeout=1.5):
    """Vérifie la disponibilité locale du démon Tor (`127.0.0.1:9050`) dans le namespace `sentinel-dvpn`."""
    h = host or TOR_SOCKS_HOST
    p = int(port or TOR_SOCKS_PORT)
    try:
        with socket.create_connection((h, p), timeout=timeout) as sock:
            # Handshake SOCKS5 minimal : VER=5, NMETHODS=1, METHOD=0x00 (No Auth)
            sock.sendall(b"\x05\x01\x00")
            resp = sock.recv(2)
            if resp == b"\x05\x00":
                return {"up": True, "host": h, "port": p, "protocol": "socks5h"}
            return {"up": False, "host": h, "port": p, "error": f"Handshake inattendu: {resp!r}"}
    except Exception as exc:
        return {"up": False, "host": h, "port": p, "error": str(exc)}


def _recv_exact(sock, n):
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("Connexion SOCKS5 fermée prématurément")
        buf.extend(chunk)
    return bytes(buf)


def _decode_chunked(body_bytes):
    """Décode un corps HTTP `Transfer-Encoding: chunked` en Python pur."""
    out = bytearray()
    pos = 0
    ln = len(body_bytes)
    while pos < ln:
        crlf = body_bytes.find(b"\r\n", pos)
        if crlf == -1:
            break
        size_str = body_bytes[pos:crlf].split(b";", 1)[0].strip()
        try:
            chunk_size = int(size_str, 16)
        except ValueError:
            break
        if chunk_size == 0:
            break
        start = crlf + 2
        end = start + chunk_size
        out.extend(body_bytes[start:end])
        pos = end + 2
    return bytes(out)


def socks5h_http_get(url, socks_host=None, socks_port=None, timeout=15.0, max_bytes=220_000):
    """
    Client HTTP/1.1 sur SOCKS5h (RFC 1928, ATYP=0x03) 100 % stdlib :
    le nom d'hôte `.onion` est envoyé tel quel au démon Tor — aucune résolution DNS locale.
    Rejette strictement tout téléchargement binaire (autorise uniquement text/*, html, json, xml).
    """
    parsed = urllib.parse.urlparse(str(url or "").strip())
    scheme = (parsed.scheme or "http").lower()
    host = (parsed.hostname or "").lower()
    if scheme not in ("http", "https") or not host:
        return {"ok": False, "error": "URL invalide"}
    port = parsed.port or (443 if scheme == "https" else 80)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"

    sh = socks_host or TOR_SOCKS_HOST
    sp = int(socks_port or TOR_SOCKS_PORT)
    host_bytes = host.encode("ascii", errors="ignore")
    if not host_bytes or len(host_bytes) > 255:
        return {"ok": False, "error": "Nom d'hôte trop long pour SOCKS5h"}

    sock = None
    try:
        sock = socket.create_connection((sh, sp), timeout=timeout)
        sock.settimeout(timeout)

        # 1. Handshake SOCKS5 (NO AUTH)
        sock.sendall(b"\x05\x01\x00")
        ver_meth = _recv_exact(sock, 2)
        if ver_meth != b"\x05\x00":
            return {"ok": False, "error": f"Échec authentification SOCKS5: {ver_meth!r}"}

        # 2. CONNECT avec ATYP=0x03 (DOMAINNAME -> résolution distante Tor, zéro fuite DNS)
        req_pkt = b"\x05\x01\x00\x03" + bytes([len(host_bytes)]) + host_bytes + struct.pack("!H", port)
        sock.sendall(req_pkt)
        rep_hdr = _recv_exact(sock, 4)
        if rep_hdr[0] != 0x05 or rep_hdr[1] != 0x00:
            return {"ok": False, "error": f"SOCKS5 CONNECT refusé (code=0x{rep_hdr[1]:02x})"}

        atyp = rep_hdr[3]
        if atyp == 0x01:
            _recv_exact(sock, 4 + 2)
        elif atyp == 0x03:
            alen = _recv_exact(sock, 1)[0]
            _recv_exact(sock, alen + 2)
        elif atyp == 0x04:
            _recv_exact(sock, 16 + 2)

        conn = sock
        if scheme == "https":
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            conn = ctx.wrap_socket(sock, server_hostname=host)

        http_req = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host}\r\n"
            f"User-Agent: Mozilla/5.0 (Windows NT 10.0; rv:128.0) Gecko/20100101 Firefox/128.0\r\n"
            f"Accept: text/html,text/plain;q=0.9,*/*;q=0.1\r\n"
            f"Accept-Encoding: identity\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("ascii", errors="ignore")
        conn.sendall(http_req)

        raw = bytearray()
        while len(raw) < max_bytes + 16384:
            try:
                chunk = conn.recv(8192)
            except socket.timeout:
                break
            if not chunk:
                break
            raw.extend(chunk)
        conn.close()

        sep = raw.find(b"\r\n\r\n")
        if sep == -1:
            return {"ok": False, "error": "Réponse HTTP malformée sur Tor"}
        hdr_bytes = bytes(raw[:sep])
        body_bytes = bytes(raw[sep + 4:sep + 4 + max_bytes])

        hdr_lines = hdr_bytes.decode("iso-8859-1", errors="replace").split("\r\n")
        status_line = hdr_lines[0] if hdr_lines else ""
        sm = re.match(r"HTTP/\d\.\d\s+(\d{3})", status_line)
        status_code = int(sm.group(1)) if sm else 0

        headers = {}
        for ln in hdr_lines[1:]:
            if ":" in ln:
                k, v = ln.split(":", 1)
                headers[k.strip().lower()] = v.strip()

        ctype = headers.get("content-type", "text/html").lower()
        if not any(t in ctype for t in ("text/", "html", "json", "xml", "xhtml")):
            return {
                "ok": False,
                "status": status_code,
                "error": f"Contenu binaire bloqué par sécurité ({ctype})",
            }

        if "chunked" in headers.get("transfer-encoding", "").lower():
            body_bytes = _decode_chunked(body_bytes)

        return {
            "ok": 200 <= status_code < 400,
            "status": status_code,
            "content_type": ctype,
            "text": body_bytes.decode("utf-8", errors="replace"),
            "bytes_read": len(body_bytes),
        }
    except Exception as exc:
        return {"ok": False, "error": str(exc)}
    finally:
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass


def _strip_html_to_text(html_text):
    """Extrait titre + texte brut propre sans balises ni scripts."""
    if not html_text:
        return "", ""
    tm = re.search(r"<title[^>]*>(.*?)</title>", html_text, flags=re.IGNORECASE | re.DOTALL)
    title = re.sub(r"\s+", " ", html_lib.unescape(re.sub(r"<[^>]+>", " ", tm.group(1)))).strip()[:160] if tm else ""
    cleaned = re.sub(r"<(?:script|style|noscript|svg)[^>]*>.*?</(?:script|style|noscript|svg)>", " ", html_text, flags=re.IGNORECASE | re.DOTALL)
    cleaned = re.sub(r"<[^>]+>", " ", cleaned)
    cleaned = re.sub(r"\s+", " ", html_lib.unescape(cleaned)).strip()
    return title, cleaned


def parse_ahmia_html(html_text, limit=15):
    """
    Parse les résultats HTML de l'indexeur Ahmia (`https://ahmia.fi/search/?q=...`)
    en filtrant strictement les URLs `.onion` v3 (56 caractères base32).
    """
    if not html_text:
        return []
    results = []
    seen = set()
    # Blocs <li class="result">...</li> sur Ahmia
    blocks = re.findall(r'<li[^>]*class="[^"]*result[^"]*"[^>]*>(.*?)</li>', html_text, flags=re.IGNORECASE | re.DOTALL)
    for blk in blocks:
        # Ahmia encode l'URL cible dans redirect_url=... ou dans <cite>
        onion_match = ONION_V3_URL_RE.search(urllib.parse.unquote(blk))
        if not onion_match:
            cm = re.search(r"<cite[^>]*>(.*?)</cite>", blk, flags=re.IGNORECASE | re.DOTALL)
            if cm:
                cite_txt = re.sub(r"<[^>]+>", "", cm.group(1)).strip()
                if ONION_V3_HOST_RE.match(cite_txt.split("/")[0]):
                    onion_url = "http://" + cite_txt
                else:
                    continue
            else:
                continue
        else:
            onion_url = onion_match.group(0)

        if not is_valid_onion_v3_url(onion_url):
            continue
        if onion_url in seen:
            continue
        seen.add(onion_url)

        hm = re.search(r"<h4[^>]*>(.*?)</h4>", blk, flags=re.IGNORECASE | re.DOTALL)
        pm = re.search(r"<p[^>]*>(.*?)</p>", blk, flags=re.IGNORECASE | re.DOTALL)
        title = re.sub(r"\s+", " ", html_lib.unescape(re.sub(r"<[^>]+>", " ", hm.group(1)))).strip()[:160] if hm else onion_url
        snippet = re.sub(r"\s+", " ", html_lib.unescape(re.sub(r"<[^>]+>", " ", pm.group(1)))).strip()[:300] if pm else ""
        results.append({
            "title": title or onion_url,
            "url": onion_url,
            "snippet": snippet,
        })
        if len(results) >= limit:
            break
    return results


AHMIA_ONION_SEARCH_URL = "http://juhanurmihxlp77nkq76byazcldy2hlmovfu2epvl5ankdibsot4csyd.onion/search/?q="


def _clean_darkweb_query(query):
    """Nettoie les exclusions (-mot) et guillemets superflus qui cassent la recherche Ahmia."""
    q = str(query or "").strip()
    q = re.sub(r"(?:^|\s)-\S+", " ", q)
    q = q.replace('"', " ").replace("'", " ")
    return re.sub(r"\s+", " ", q).strip()


def _store_darkweb_results(results, q, inv_id, target, source="ahmia", engine="ahmia.fi"):
    if not results or not inv_id:
        return 0
    items = []
    for r in results:
        items.append({
            "source": source,
            "title": f"[Dark Web / {source}] {r['title']}",
            "value": r["url"],
            "url": r["url"],
            "snippet": r["snippet"] or f"Mention Dark Web indexée pour '{q}'",
            "engine": engine,
            "category": "web",
            "tags": ["darkweb", "onion-v3", "type:onion_service", "domain:darkweb", f"src:{source}"],
            "confidence": 0.78,
            "relation_type": "CORROBORATES",
        })
    return vault.store_findings(inv_id, target or q, items)


def search_ahmia_passive(query, inv_id="", target="", limit=15, force_refresh=False, fallback_searxng_fn=None):
    """
    V2.2 Mode Passif (par défaut) : interroge Ahmia Clearnet, puis bascule automatiquement
    sur Ahmia .onion (si osint-tor est actif) et/ou sur SearXNG (.onion/darkweb) si Ahmia
    Clearnet retourne son formulaire d'accueil ou est inaccessible.
    """
    q = _clean_darkweb_query(query)
    if not q or len(q) < 2:
        return {"ok": False, "error": "Requête Dark Web vide", "results": [], "findings_added": 0}

    if not force_refresh:
        cached = vault.get_cached_call("darkweb_ahmia", q, inv_id=inv_id or None)
        if cached and cached.get("ok") and cached.get("results"):
            added = _store_darkweb_results(cached["results"], q, inv_id, target)
            out_cached = dict(cached)
            out_cached["findings_added"] = added
            out_cached["cached"] = True
            return out_cached

    warnings = []
    results = []
    engine_used = "ahmia.fi"
    tor_st = check_tor_socks()

    # 1. Tentative Clearnet Ahmia
    search_url = f"https://ahmia.fi/search/?q={urllib.parse.quote(q)}"
    req = urllib.request.Request(
        search_url,
        headers={
            "User-Agent": "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0",
            "Accept": "text/html,application/xhtml+xml;q=0.9,*/*;q=0.8",
        },
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    ahmia_clearnet_gated = False
    try:
        with opener.open(req, timeout=10.0) as resp:
            raw_html = resp.read(300_000).decode("utf-8", errors="replace")
        results = parse_ahmia_html(raw_html, limit=limit)
        if not results and 'id="searchForm"' in raw_html and 'class="result"' not in raw_html:
            ahmia_clearnet_gated = True
            warnings.append("Ahmia Clearnet exige un jeton de session web (formulaire renvoyé sans résultats).")
    except Exception as exc:
        warnings.append(f"Ahmia Clearnet inaccessible : {exc}")

    # 2. Repli officiel Ahmia .onion via SOCKS5h si osint-tor est actif
    if not results and tor_st.get("up"):
        tor_resp = socks5h_http_get(AHMIA_ONION_SEARCH_URL + urllib.parse.quote(q), timeout=18.0)
        if tor_resp.get("ok") and tor_resp.get("text"):
            tor_results = parse_ahmia_html(tor_resp["text"], limit=limit)
            if tor_results:
                results = tor_results
                engine_used = "ahmia.onion (Tor)"
        elif tor_resp.get("error"):
            warnings.append(f"Ahmia .onion (Tor) : {tor_resp['error']}")

    # 3. Repli SearXNG (mentions .onion / darkweb / fuites) si fourni par app.py
    fallback_items = []
    if not results and callable(fallback_searxng_fn):
        try:
            sx = fallback_searxng_fn(f'"{q}" (".onion" OR "darkweb" OR "ahmia" OR "paste" OR "breach")')
            for r in (sx.get("results") or [])[:limit]:
                u = str(r.get("url") or "").strip()
                if not u:
                    continue
                fallback_items.append({
                    "title": str(r.get("title") or u)[:160],
                    "url": u,
                    "snippet": str(r.get("content") or r.get("snippet") or "")[:300],
                })
            if fallback_items:
                results = fallback_items
                engine_used = "searxng-darkweb-fallback"
        except Exception as exc:
            warnings.append(f"Repli SearXNG darkweb échoué : {exc}")

    added = _store_darkweb_results(
        results, q, inv_id, target,
        source="ahmia" if "ahmia" in engine_used else "darkweb_fallback",
        engine=engine_used,
    )
    ok = bool(results) or not ahmia_clearnet_gated
    out = {
        "ok": ok,
        "mode": "passive",
        "engine": engine_used,
        "query": q,
        "tor_status": tor_st,
        "results": results,
        "findings_added": added,
        "warning": " | ".join(warnings) if warnings else "",
    }
    if not ok and warnings:
        out["error"] = out["warning"]
    if results:
        vault.put_cached_call("darkweb_ahmia", out, len(results), q, inv_id=inv_id or None)
    return out


def fetch_onion_active(onion_url, inv_id="", target="", allow_onion_fetch=False, vpn_ip="Tor-over-VPN"):
    """
    V2.2 Mode Actif (opt-in explicite `allow_onion_fetch=True`) :
    résout une URL `.onion` v3 via SOCKS5h (`osint-tor:9050`), extrait le texte brut
    et le scelle par `SHA-256 + HMAC-SHA256` dans le Coffre (`domain:darkweb`, `src:tor_onion`).
    """
    if not allow_onion_fetch:
        return {
            "ok": False,
            "error": "Mode actif désactivé : passez `allow_onion_fetch=true` explicitement pour interroger un service .onion.",
        }
    u = str(onion_url or "").strip()
    if not is_valid_onion_v3_url(u):
        return {"ok": False, "error": "URL .onion v3 invalide (56 caractères base32 + .onion requis)."}

    tor_st = check_tor_socks()
    if not tor_st.get("up"):
        return {
            "ok": False,
            "error": f"Conteneur osint-tor indisponible sur {tor_st['host']}:{tor_st['port']} ({tor_st.get('error', '')}).",
        }

    resp = socks5h_http_get(u, timeout=18.0)
    if not resp.get("ok"):
        return {"ok": False, "error": resp.get("error", "Échec récupération .onion"), "status": resp.get("status", 0)}

    title, plain_text = _strip_html_to_text(resp.get("text", ""))
    seal = vault.seal_export_content(plain_text.encode("utf-8"), vpn_ip=vpn_ip, target=target or u)

    item = {
        "source": "tor_onion",
        "title": f"[Tor .onion] {title or u}",
        "value": u,
        "url": u,
        "snippet": f"{plain_text[:280]} | SHA-256={seal['sha256'][:16]}… | HMAC={seal['hmac_seal'][:16]}…",
        "engine": "osint-tor-socks5h",
        "category": "web",
        "tags": ["darkweb", "tor", "onion-v3", "type:onion_service", "domain:darkweb", "src:tor_onion", "qual:sealed_hmac"],
        "confidence": 0.85,
        "relation_type": "CORROBORATES",
    }
    added = vault.store_findings(inv_id, target or u, [item]) if inv_id else 0

    return {
        "ok": True,
        "mode": "active_tor",
        "url": u,
        "title": title or u,
        "excerpt": plain_text[:600],
        "bytes_read": resp.get("bytes_read", 0),
        "integrity": {
            "sha256": seal["sha256"],
            "hmac_seal": seal["hmac_seal"],
            "timestamp_utc": seal["timestamp_utc"],
        },
        "findings_added": added,
    }


# ==============================================================================
# LOT 2 — Routage vers le micro-service `darkweb` autonome (zéro clé API)
# ==============================================================================
def _post_json_service(url, payload, timeout=DARKWEB_SERVICE_TIMEOUT):
    """POST JSON stdlib vers un micro-service interne (sans proxy local)."""
    data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=data,
        headers={"Content-Type": "application/json", "User-Agent": "OSINT-Hub/3.0"},
        method="POST",
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=timeout) as resp:
            return {"ok": True, "status": resp.status, "json": json.loads(resp.read(2_000_000).decode("utf-8", "replace") or "{}")}
    except Exception as exc:
        return {"ok": False, "status": 0, "error": str(exc), "json": None}


def darkweb_service_health(post_json=None):
    """Sonde `GET /health` du micro-service darkweb (résilience : jamais bloquant)."""
    post = post_json or _post_json_service
    url = f"{DARKWEB_SERVICE_URL}/health"
    data = None
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "OSINT-Hub/3.0"})
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(req, timeout=3.0) as resp:
            data = json.loads(resp.read(65536).decode("utf-8", "replace") or "{}")
    except Exception as exc:
        return {"up": False, "error": str(exc)}
    return {"up": bool(data.get("ok")), "tor_socks": data.get("tor_socks", {}), "engines": data.get("engines", [])}


def search_darkweb_service(
    query,
    engines=None,
    crawl_depth=0,
    max_results=50,
    inv_id="",
    target="",
    force_refresh=False,
    post_json=None,
    sse_publish=None,
    ingest=True,
):
    """
    LOT 2 — Recherche Dark Web via le micro-service `darkweb` (zéro clé API).
    Retourne None si le service est indisponible (le caller bascule alors sur
    le mode passif local Ahmia), sinon un dict avec les ConnectorResult ingérés
    dans le Coffre et publiés en SSE (`event: "darkweb_hit"`).
    """
    q = _clean_darkweb_query(query)
    if not q or len(q) < 2:
        return None
    post = post_json or _post_json_service

    cache = keyless_cache.get_cache()
    cache_key = f"svc2:{','.join(sorted(engines or []))}:{crawl_depth}:{max_results}:{q}"
    if not force_refresh:
        try:
            hit = cache.get("darkweb", cache_key, inv_id=inv_id or None)
        except Exception:
            hit = None
        if hit and hit.get("ok") and hit.get("results"):
            stored = 0
            if ingest:
                cached_ingest = connector_result.ingest_connector_results(
                    hit["results"], inv_id=inv_id, target=target or q,
                    sse_publish=sse_publish, sse_event="darkweb_hit",
                )
                stored = cached_ingest["stored"]
            out = dict(hit)
            out["cached"] = True
            out["findings_added"] = stored
            return out

    payload = {
        "query": q,
        "engines": list(engines) if engines else ["ahmia", "torch", "haystak", "tor66"],
        "crawl_depth": int(crawl_depth or 0),
        "max_results": int(max_results or 50),
    }
    resp = post(f"{DARKWEB_SERVICE_URL}/search", payload)
    if not resp.get("ok") or not isinstance(resp.get("json"), dict):
        return None
    data = resp["json"]
    if not data.get("ok"):
        return None
    results = data.get("results") or []
    ingest_res = {"stored": 0, "ingested": 0, "invalid": 0}
    if ingest:
        ingest_res = connector_result.ingest_connector_results(
            results, inv_id=inv_id, target=target or q,
            sse_publish=sse_publish, sse_event="darkweb_hit",
        )
    eng_map = data.get("engines") or {}
    failed_engines = [n for n, st in eng_map.items() if isinstance(st, dict) and not st.get("ok")]
    ok_engines = [n for n, st in eng_map.items() if isinstance(st, dict) and st.get("ok")]
    warning = ""
    if failed_engines and ok_engines:
        warning = f"moteurs .onion hors ligne isolés : {', '.join(failed_engines)}"
    elif failed_engines and not ok_engines:
        warning = f"tous les moteurs darkweb injoignables ({', '.join(failed_engines)})"

    out = {
        "ok": True,
        "mode": "service",
        "engine": "darkweb-service",
        "query": q,
        "engines": eng_map,
        "results": results,
        "count": data.get("count", len(results)),
        "findings_added": ingest_res["stored"],
        "ingested": ingest_res["ingested"],
        "invalid": ingest_res["invalid"],
        "warning": warning,
    }
    cache_payload = {k: out[k] for k in ("ok", "mode", "engine", "query", "engines", "results", "count")}
    try:
        cache.set("darkweb", cache_key, cache_payload, ttl=keyless_cache.DEFAULT_TTLS["darkweb"], inv_id=inv_id or None)
    except Exception:
        pass
    return out
