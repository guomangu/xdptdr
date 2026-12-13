#!/usr/bin/env python3
"""
LOT 6 — Capture forensique « SingleFile » ultra-légère (100 % stdlib).

Depuis le DOM rendu par Chromium headless, on produit un **fichier HTML
autonome unique** (CSS/JS/images encodés en data: URI, borné) puis compressé
en gzip, avec empreinte SHA-256 immédiate. Pour les pages `.onion`, Chromium
est lancé avec `--proxy-server=socks5://…` + `MAP * ~NOTFOUND` (résolution DNS
uniquement via Tor = sémantique socks5h, aucune fuite DNS locale).
"""

import base64
import gzip
import hashlib
import mimetypes
import re
import sys
import urllib.parse
import urllib.request
from pathlib import Path

_CONTAINERS_ROOT = str(Path(__file__).resolve().parents[1])
if _CONTAINERS_ROOT not in sys.path:
    sys.path.insert(0, _CONTAINERS_ROOT)
from common import url_security

ONION_HOST_RE = re.compile(r"^[a-z2-7]{56}\.onion$", re.IGNORECASE)

MAX_INLINE_BYTES_PER_RESOURCE = 200_000
MAX_RESOURCES = 60


def detect_onion(url: str) -> bool:
    try:
        host = (urllib.parse.urlparse(str(url or "")).hostname or "").lower()
    except Exception:
        return False
    return bool(ONION_HOST_RE.match(host))


def chromium_proxy_flags(url: str, tor_host="127.0.0.1", tor_port=9050):
    """
    Flags proxy pour Chromium : si l'URL est un `.onion` (ou via Tor demandé),
    tout le trafic passe par le proxy SOCKS5 de Tor et AUCUNE résolution DNS
    locale n'est faite (`MAP * ~NOTFOUND` force le DNS via le proxy).
    """
    if not detect_onion(url):
        return []
    return [
        f"--proxy-server=socks5://{tor_host}:{int(tor_port)}",
        "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1",
    ]


def sha256_hex(data) -> str:
    if isinstance(data, str):
        data = data.encode("utf-8", errors="replace")
    return hashlib.sha256(data or b"").hexdigest()


def gzip_bytes(data) -> bytes:
    if isinstance(data, str):
        data = data.encode("utf-8", errors="replace")
    return gzip.compress(data or b"", compresslevel=6, mtime=0)


def snapshot_filename(sha256: str) -> str:
    return f"{str(sha256)[:16]}.html.gz"


def _guess_mime(path: str) -> str:
    mime, _ = mimetypes.guess_type(path)
    return mime or "application/octet-stream"


def _to_data_uri(raw: bytes, mime: str) -> str:
    return f"data:{mime};base64,{base64.b64encode(raw).decode('ascii')}"


def build_singlefile_html(dom_html: str, base_url: str = "", resource_fetcher=None, max_resources: int = MAX_RESOURCES) -> str:
    """
    Transforme un DOM rendu en HTML autonome : les feuilles de style, images
    et scripts externes référencés sont téléchargés (via `resource_fetcher`,
    borné à 200 Ko/ressource et 60 ressources) puis encodés en data: URI.
    """
    if not dom_html:
        return ""
    fetcher = resource_fetcher or _default_fetcher
    base = str(base_url or "")
    inlined = {"count": 0}

    def _resolve(u):
        try:
            return urllib.parse.urljoin(base, u)
        except Exception:
            return u

    def _inline(href):
        if inlined["count"] >= max_resources:
            return href
        absu = _resolve(href)
        if not absu.startswith(("http://", "https://")):
            return href
        if absu.startswith("data:"):
            return href
        raw = fetcher(absu, MAX_INLINE_BYTES_PER_RESOURCE)
        if not raw:
            return href
        inlined["count"] += 1
        return _to_data_uri(raw, _guess_mime(urllib.parse.urlparse(absu).path))

    html = dom_html
    # <link rel="stylesheet" href="..."> -> href en data: URI
    def _link_sub(m):
        attrs, href = m.group(1), m.group(2)
        new_href = _inline(href)
        if new_href == href:
            return m.group(0)
        return f'<link{attrs}href="{new_href}"' + m.group(3)

    html = re.sub(
        r'<link([^>]*?)href=["\']([^"\']+)["\']([^>]*)>',
        _link_sub, html, flags=re.IGNORECASE,
    )
    # <img src="..."> et <script src="...">
    for tag in ("img", "script"):
        def _tag_sub(m, _tag=tag):
            attrs, src = m.group(1), m.group(2)
            new_src = _inline(src)
            if new_src == src:
                return m.group(0)
            return f'<{_tag}{attrs}src="{new_src}"' + m.group(3)

        html = re.sub(
            rf'<{tag}([^>]*?)src=["\']([^"\']+)["\']([^>]*)>',
            _tag_sub, html, flags=re.IGNORECASE,
        )
    return html


def _default_fetcher(url: str, max_bytes: int):
    """Télécharge une ressource (jamais de proxy local ; bornes strictes)."""
    try:
        req = urllib.request.Request(
            url,
            headers={"User-Agent": "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0"},
        )
        opener = url_security.build_safe_opener()
        with opener.open(req, timeout=10) as resp:
            ctype = (resp.headers.get("Content-Type") or "").lower()
            if not any(t in ctype for t in ("text/", "css", "javascript", "image/", "svg", "json", "font", "woff")):
                return None
            return resp.read(max_bytes)
    except Exception:
        return None
