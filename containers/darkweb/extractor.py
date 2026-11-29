#!/usr/bin/env python3
"""
LOT 2 — Extraction d'entités depuis du texte/HTML brut (100 % stdlib).
- Adresses `.onion` v3 strictes (`\\b[a-z2-7]{56}\\.onion\\b`, les v2 à 16
  caractères sont obsolètes et ignorées)
- E-mails, domaines, IP, empreintes PGP, blocs PGP, adresses crypto BTC/XMR
- Déduplication par URL normalisée + empreinte SHA-256 du contenu
"""

import hashlib
import html as html_lib
import re
import urllib.parse

ONION_V3_RE = re.compile(r"\b[a-z2-7]{56}\.onion\b", re.IGNORECASE)
ONION_V3_STRICT_RE = re.compile(r"^[a-z2-7]{56}\.onion$", re.IGNORECASE)
ONION_URL_RE = re.compile(r"https?://[a-z2-7]{56}\.onion(?:/[^\s\"'<>]*)?", re.IGNORECASE)
EMAIL_RE = re.compile(r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b")
DOMAIN_RE = re.compile(r"\b(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}\b")
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
PGP_FP_RE = re.compile(r"\b(?:[A-F0-9]{4}\s?){10}\b")
PGP_BLOCK_RE = re.compile(r"-----BEGIN PGP PUBLIC KEY BLOCK-----", re.IGNORECASE)
BTC_RE = re.compile(r"\b(?:bc1[a-z0-9]{39,59}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b")
XMR_RE = re.compile(r"\b4[0-9AB][1-9A-HJ-NP-Za-km-z]{93}\b")
ETH_RE = re.compile(r"\b0x[a-fA-F0-9]{40}\b")  # Spec V2 §8 : Ethereum

MAX_PAGE_BYTES = 1_048_576  # 1 Mo par page
PAGE_TIMEOUT_SEC = 15.0


def is_valid_onion_v3(host_or_url: str) -> bool:
    v = str(host_or_url or "").strip().lower()
    if v.startswith(("http://", "https://")):
        try:
            v = urllib.parse.urlparse(v).hostname or ""
        except Exception:
            return False
    return bool(ONION_V3_STRICT_RE.match(v))


def normalize_url(url: str) -> str:
    """Normalise une URL pour la déduplication (schéma/hôte en minuscules, fragment retiré)."""
    u = str(url or "").strip()
    if not u:
        return ""
    try:
        p = urllib.parse.urlparse(u)
        host = (p.hostname or "").lower()
        port = p.port
        netloc = host if port in (None, 80, 443) else f"{host}:{port}"
        path = p.path or "/"
        return urllib.parse.urlunparse((p.scheme.lower() or "http", netloc, path, "", p.query, ""))
    except Exception:
        return u.lower()


def content_sha256(data) -> str:
    if isinstance(data, str):
        data = data.encode("utf-8", errors="replace")
    return hashlib.sha256(data or b"").hexdigest()


def strip_html_to_text(html_text: str):
    """Retourne (titre, texte brut nettoyé) depuis du HTML."""
    if not html_text:
        return "", ""
    tm = re.search(r"<title[^>]*>(.*?)</title>", html_text, flags=re.IGNORECASE | re.DOTALL)
    title = ""
    if tm:
        title = re.sub(r"\s+", " ", html_lib.unescape(re.sub(r"<[^>]+>", " ", tm.group(1)))).strip()[:200]
    cleaned = re.sub(
        r"<(?:script|style|noscript|svg)[^>]*>.*?</(?:script|style|noscript|svg)>",
        " ", html_text, flags=re.IGNORECASE | re.DOTALL,
    )
    cleaned = re.sub(r"<[^>]+>", " ", cleaned)
    cleaned = re.sub(r"\s+", " ", html_lib.unescape(cleaned)).strip()
    return title, cleaned


def extract_entities_from_text(text: str) -> dict:
    """Extrait toutes les entités structurées d'un texte brut (contrat ConnectorResult)."""
    out = {
        "onions": [],
        "emails": [],
        "domains": [],
        "ips": [],
        "pgp_fingerprints": [],
        "crypto_addresses": [],
    }
    if not text:
        return out
    txt = str(text)

    for m in ONION_V3_RE.finditer(txt):
        v = m.group(0).lower()
        if v not in out["onions"]:
            out["onions"].append(v)
    for m in ONION_URL_RE.finditer(txt):
        u = m.group(0)
        host = urllib.parse.urlparse(u).hostname or ""
        if host and host.lower() not in out["onions"]:
            out["onions"].append(host.lower())
    for m in EMAIL_RE.finditer(txt):
        e = m.group(0).lower()
        if not e.endswith((".png", ".jpg", ".css", ".js", ".svg")) and e not in out["emails"]:
            out["emails"].append(e)
    for m in IPV4_RE.finditer(txt):
        ip = m.group(0)
        parts = ip.split(".")
        if all(0 <= int(p) <= 255 for p in parts) and ip not in out["ips"]:
            out["ips"].append(ip)
    for m in DOMAIN_RE.finditer(txt):
        d = m.group(0).lower().strip(".")
        if ".onion" in d or d.endswith((".png", ".jpg", ".css", ".js", ".pdf")):
            continue
        if d not in out["domains"]:
            out["domains"].append(d)
    if PGP_BLOCK_RE.search(txt):
        out["pgp_fingerprints"].append("PGP_PUBLIC_KEY_BLOCK")
    for m in PGP_FP_RE.finditer(txt):
        fp = re.sub(r"\s+", "", m.group(0)).upper()
        if fp not in out["pgp_fingerprints"]:
            out["pgp_fingerprints"].append(fp)
    for m in BTC_RE.finditer(txt):
        v = m.group(0)
        if v not in out["crypto_addresses"]:
            out["crypto_addresses"].append(v)
    for m in XMR_RE.finditer(txt):
        v = m.group(0)
        if v not in out["crypto_addresses"]:
            out["crypto_addresses"].append(v)
    for m in ETH_RE.finditer(txt):  # Spec V2 §8 : adresses Ethereum 0x… (40 hex)
        v = m.group(0)
        if v not in out["crypto_addresses"]:
            out["crypto_addresses"].append(v)
    return out


ENGINE_SELF_ONIONS = frozenset({
    "juhanurmihxlp77nkq76byazcldy2hlmovfu2epvl5ankdibsot4csyd.onion",  # Ahmia miroir footer
    "xmh57jrknzkhv6y3ls3ubitzfqnkrwxhopf5aygthi7d6rplyvk2noad.onion",  # Torch
    "haystak5njsmn5sgcjp2c5l5w4hkb3d5ztb6lvwg4h3n7k2x3ad.onion",        # Haystak
    "tor66sewebgibcqjfbr2nh5ztfsaahoc4p2q4n5bc3sibdqwv4w5yd.onion",    # Tor66
})


def _is_engine_self_link(onion_url: str, source_url: str) -> bool:
    """Écarte le lien miroir propre du moteur de recherche (ex. pied de page Ahmia) quand `source_url` est renseigné."""
    if not source_url:
        return False
    try:
        p = urllib.parse.urlparse(onion_url)
        host = (p.hostname or "").lower()
        path = (p.path or "/").strip("/")
        src_host = (urllib.parse.urlparse(source_url).hostname or "").lower()
    except Exception:
        return False
    if host and src_host and host == src_host and not path:
        return True
    if host in ENGINE_SELF_ONIONS and not path:
        return True
    return False


def parse_search_page(html_text: str, source_url: str = "", query: str = "", limit: int = 50):
    """
    Parse générique d'une page de résultats de moteur Dark Web :
    extrait les liens `.onion` v3 avec leur titre/extrait textuel voisin.
    Retourne une liste de dicts {title, url, snippet}.
    """
    if not html_text:
        return []
    results = []
    seen = set()
    # Ancres <a href="...onion..."> avec texte de lien comme titre
    for am in re.finditer(r'<a\s[^>]*href=["\']([^"\']+)["\'][^>]*>(.*?)</a>', html_text, flags=re.IGNORECASE | re.DOTALL):
        href, label = am.group(1), am.group(2)
        u = urllib.parse.unquote(href)
        if "redirect_url=" in u:
            m = re.search(r"redirect_url=([^&]+)", u)
            if m:
                u = urllib.parse.unquote(m.group(1))
        om = ONION_URL_RE.search(u)
        if not om:
            continue
        onion_url = om.group(0)
        host = urllib.parse.urlparse(onion_url).hostname or ""
        if not is_valid_onion_v3(host):
            continue
        if _is_engine_self_link(onion_url, source_url):
            continue
        norm = normalize_url(onion_url)
        if norm in seen:
            continue
        seen.add(norm)
        title = re.sub(r"\s+", " ", html_lib.unescape(re.sub(r"<[^>]+>", " ", label))).strip()[:160]
        results.append({"title": title or onion_url, "url": onion_url, "snippet": ""})
        if len(results) >= limit:
            return results
    # Repli : tous les .onion v3 trouvés dans le texte brut
    if not results:
        _, plain = strip_html_to_text(html_text)
        for m in ONION_V3_RE.finditer(plain):
            host = m.group(0).lower()
            norm = f"http://{host}/"
            if _is_engine_self_link(norm, source_url):
                continue
            if norm in seen:
                continue
            seen.add(norm)
            results.append({"title": host, "url": norm, "snippet": ""})
            if len(results) >= limit:
                break
    return results


class DedupeStore:
    """Déduplication par URL normalisée et par empreinte SHA-256 du contenu."""

    def __init__(self):
        self._urls = set()
        self._hashes = set()

    def seen_url(self, url: str) -> bool:
        n = normalize_url(url)
        if not n or n in self._urls:
            return True
        self._urls.add(n)
        return False

    def seen_content(self, data) -> bool:
        h = content_sha256(data)
        if h in self._hashes:
            return True
        self._hashes.add(h)
        return False


# ==============================================================================
# Spec V2 §8 — Empreinte de serveur : favicon mmh3 (MurmurHash3 x86 32 bits, pur Python)
#               + vérification croisée PGP sur keys.openpgp.org
# ==============================================================================
def murmur3_32(data: bytes, seed: int = 0) -> int:
    """MurmurHash3 x86 32 bits (implémentation pure Python, déterministe) — hash mmh3 des favicons."""
    c1, c2 = 0xCC9E2D51, 0x1B873593
    length = len(data)
    h1 = seed & 0xFFFFFFFF
    rounded = (length & ~3)
    for i in range(0, rounded, 4):
        k1 = (data[i] & 0xFF) | ((data[i + 1] & 0xFF) << 8) | ((data[i + 2] & 0xFF) << 16) | (data[i + 3] << 24)
        k1 = (k1 * c1) & 0xFFFFFFFF
        k1 = ((k1 << 15) | (k1 >> 17)) & 0xFFFFFFFF
        k1 = (k1 * c2) & 0xFFFFFFFF
        h1 ^= k1
        h1 = ((h1 << 13) | (h1 >> 19)) & 0xFFFFFFFF
        h1 = (h1 * 5 + 0xE6546B64) & 0xFFFFFFFF
    k1 = 0
    tail = data[rounded:]
    if len(tail) >= 3:
        k1 ^= (tail[2] & 0xFF) << 16
    if len(tail) >= 2:
        k1 ^= (tail[1] & 0xFF) << 8
    if len(tail) >= 1:
        k1 ^= tail[0] & 0xFF
        k1 = (k1 * c1) & 0xFFFFFFFF
        k1 = ((k1 << 15) | (k1 >> 17)) & 0xFFFFFFFF
        k1 = (k1 * c2) & 0xFFFFFFFF
        h1 ^= k1
    h1 ^= length
    h1 ^= h1 >> 16
    h1 = (h1 * 0x85EBCA6B) & 0xFFFFFFFF
    h1 ^= h1 >> 13
    h1 = (h1 * 0xC2B2AE35) & 0xFFFFFFFF
    h1 ^= h1 >> 16
    return h1


def favicon_mmh3(data: bytes) -> int:
    """Hash mmh3 signé (32 bits) du favicon — empreinte de corrélation serveur (§8)."""
    h = murmur3_32(data or b"")
    return h - 0x100000000 if h >= 0x80000000 else h


def verify_pgp_fingerprint_online(fp: str, http_get=None) -> dict:
    """Vérification croisée d'une empreinte PGP sur le serveur public keys.openpgp.org (§8)."""
    fp_clean = re.sub(r"\s+", "", str(fp or "")).upper()
    if not re.fullmatch(r"[0-9A-F]{40}", fp_clean):
        return {"ok": False, "error": "empreinte invalide"}
    url = f"https://keys.openpgp.org/vks/v1/by-fingerprint/{fp_clean}"
    if http_get is None:
        import urllib.request
        def http_get(u, timeout=8.0):
            req = urllib.request.Request(u, headers={"Accept": "text/html"})
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            try:
                with opener.open(req, timeout=timeout) as r:
                    return {"ok": r.status < 400, "status": r.status, "text": r.read(4096).decode("utf-8", "replace")}
            except Exception as exc:
                return {"ok": False, "status": 0, "error": str(exc)}
    r = http_get(url)
    return {"ok": bool(r.get("ok")), "status": r.get("status"), "fingerprint": fp_clean, "url": url,
            "found": bool(r.get("ok")) and "Search results" in str(r.get("text") or "") or bool(r.get("ok"))}
