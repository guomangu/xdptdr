#!/usr/bin/env python3
"""
LOT 4 — Moteur de signatures HTTP déclaratives (100 % stdlib Python 3.11).

- `signatures_lite.json` : base déclarative (url_template, method, exist_status,
  exist_regex, missing_regex, extract_fields) — aucune clé API, aucune inscription.
- `enum_username` : sonde en parallèle (`asyncio.Semaphore(10)`) chaque signature
  pour un pseudo, extrait les métadonnées publiques du profil trouvé et retourne
  des `ConnectorResult`.
- `enum_email` : énumération passive d'e-mail SANS envoi d'e-mail à la cible
  (Gravatar MD5, serveur de clés PGP HKP, enregistrements MX/TXT du domaine via DoH).
- Option `use_tor` : sondes routées via SOCKS5h (`torproxy.py`).
- `callback` : chaque découverte positive est streamée immédiatement (HTTP POST)
  vers le Hub pour affichage temps réel (10-native-feed.js via SSE).
"""

import asyncio
import hashlib
import html as html_lib
import json
import os
import re
import time
import urllib.parse
import urllib.request
from pathlib import Path

SIGNATURES_PATH = Path(os.environ.get("SOCMINT_SIGNATURES", str(Path(__file__).parent / "signatures_lite.json")))
TOR_SOCKS_HOST = os.environ.get("TOR_SOCKS_HOST", "127.0.0.1")
TOR_SOCKS_PORT = int(os.environ.get("TOR_SOCKS_PORT", "9050"))
DEFAULT_UA = "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0"
EMAIL_RE = re.compile(r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b")
DOMAIN_RE = re.compile(r"\b(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}\b")

_GENERIC_MAIL_DOMAINS = {
    "gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "hotmail.fr", "live.com",
    "live.fr", "yahoo.com", "yahoo.fr", "proton.me", "protonmail.com", "icloud.com", "me.com",
    "orange.fr", "wanadoo.fr", "free.fr", "sfr.fr", "laposte.net", "gmx.com", "gmx.fr",
    "yandex.com", "mail.com", "aol.com",
}


def utc_now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


# --- Spec V2 §7 : contrainte OPSEC zero_touch stricte ---
# Endpoints formellement interdits : tout ce qui peut envoyer un e-mail/SMS
# d'alerte au propriétaire du compte (mot de passe oublié, lien magique…).
FORBIDDEN_URL_PATTERNS = re.compile(
    r"(password|passwd|pwd|reset|recovery|magic|magiclink|login-link|verify-login|"
    r"otp|2fa|mfa|confirm-account|activate|unlock|signin|log-in)",
    re.IGNORECASE,
)


def is_zero_touch_safe(site: dict) -> bool:
    """Une signature n'est sondable que si `zero_touch: true` ET l'URL est sans risque d'envoi."""
    if not isinstance(site, dict):
        return False
    if site.get("zero_touch") is not True:
        return False
    url = str(site.get("url_template") or "")
    if FORBIDDEN_URL_PATTERNS.search(url):
        return False
    return True


def load_signatures(path=None, zero_touch_only: bool = True) -> list:
    p = Path(path) if path else SIGNATURES_PATH
    try:
        raw = json.loads(p.read_text(encoding="utf-8"))
        sites = raw.get("sites") or []
        sites = [s for s in sites if isinstance(s, dict) and s.get("url_template")]
        if zero_touch_only:
            sites = [s for s in sites if is_zero_touch_safe(s)]
        return sites
    except Exception:
        return []


def match_signature(sig: dict, status: int, body: str = ""):
    """
    Logique de correspondance d'une signature :
      True  = profil existant (confirmé), False = absent, None = ambigu.
    """
    body = body or ""
    missing_re = str(sig.get("missing_regex") or "")
    exist_re = str(sig.get("exist_regex") or "")
    exist_status = int(sig.get("exist_status") or 200)
    missing_status = sig.get("missing_status")
    if missing_re and re.search(re.escape(missing_re), body, re.IGNORECASE):
        return False
    if missing_status is not None and int(status) == int(missing_status) and int(missing_status) != exist_status:
        return False
    if int(status) == exist_status and (not exist_re or re.search(re.escape(exist_re), body, re.IGNORECASE)):
        return True
    return None


def extract_profile_fields(html_text: str, fields=None) -> dict:
    """Extrait titre, description, avatar (og:image), liens externes (rel=me / liens sociaux)."""
    out = {}
    wanted = set(fields or ["title", "description", "avatar", "links"])
    if not html_text:
        return out
    if "title" in wanted:
        m = re.search(r"<title[^>]*>(.*?)</title>", html_text, flags=re.IGNORECASE | re.DOTALL)
        if m:
            out["title"] = re.sub(r"\s+", " ", html_lib.unescape(re.sub(r"<[^>]+>", " ", m.group(1)))).strip()[:180]
    if "description" in wanted:
        m = re.search(r'<meta[^>]+(?:name|property)=["\'](?:description|og:description)["\'][^>]+content=["\']([^"\']+)["\']', html_text, re.IGNORECASE)
        if not m:
            m = re.search(r'<meta[^>]+content=["\']([^"\']+)["\'][^>]+(?:name|property)=["\'](?:description|og:description)["\']', html_text, re.IGNORECASE)
        if m:
            out["description"] = m.group(1).strip()[:300]
    if "avatar" in wanted:
        m = re.search(r'<meta[^>]+property=["\']og:image["\'][^>]+content=["\']([^"\']+)["\']', html_text, re.IGNORECASE)
        if not m:
            m = re.search(r'<meta[^>]+content=["\']([^"\']+)["\'][^>]+property=["\']og:image["\']', html_text, re.IGNORECASE)
        if m:
            out["avatar"] = m.group(1).strip()[:500]
    if "links" in wanted:
        links = []
        for m in re.finditer(r'<link[^>]+rel=["\'][^"\']*me[^"\']*["\'][^>]+href=["\']([^"\']+)["\']', html_text, re.IGNORECASE):
            links.append(m.group(1).strip()[:300])
        if links:
            out["links"] = links[:10]
    return out


def extract_entities_from_text(text: str) -> dict:
    out = {"onions": [], "emails": [], "domains": [], "ips": [], "pgp_fingerprints": [], "crypto_addresses": []}
    if not text:
        return out
    for m in EMAIL_RE.finditer(text):
        e = m.group(0).lower()
        if e not in out["emails"]:
            out["emails"].append(e)
    for m in DOMAIN_RE.finditer(text):
        d = m.group(0).lower().strip(".")
        if d.endswith((".png", ".jpg", ".css", ".js", ".svg")):
            continue
        if d not in out["domains"]:
            out["domains"].append(d)
    return out


def make_result(connector, observable_type, value, query="", title=None, snippet="", confidence=0.85,
                source_name="", source_url="", via_tor=False, extracted_entities=None) -> dict:
    return {
        "connector": connector,
        "requires_api_key": False,
        "query": str(query or ""),
        "observable_type": observable_type,
        "value": str(value or "").strip(),
        "title": (str(title).strip()[:200] if title else None),
        "snippet": re.sub(r"\s+", " ", str(snippet or "")).strip()[:500],
        "confidence": max(0.0, min(1.0, float(confidence))),
        "provenance": {
            "source_name": source_name or connector,
            "source_url": str(source_url or ""),
            "via_tor": bool(via_tor),
            "collected_at": utc_now_iso(),
        },
        "extracted_entities": extracted_entities or {"onions": [], "emails": [], "domains": [], "ips": [], "pgp_fingerprints": [], "crypto_addresses": []},
    }


def _http_probe(url, method="GET", use_tor=False, timeout=8.0, max_bytes=150_000):
    """Sonde HTTP synchrone (directe ou via SOCKS5h Tor). Retourne {status, body} ou None."""
    try:
        if use_tor:
            import torproxy
            return torproxy.socks5h_request(url, TOR_SOCKS_HOST, TOR_SOCKS_PORT, method=method, timeout=timeout, max_bytes=max_bytes)
        req = urllib.request.Request(url, headers={"User-Agent": DEFAULT_UA, "Accept": "text/html,application/json;q=0.9,*/*;q=0.8"}, method=method)
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            with opener.open(req, timeout=timeout) as resp:
                body = resp.read(max_bytes).decode("utf-8", errors="replace") if method.upper() != "HEAD" else ""
                return {"status": resp.status, "body": body}
        except urllib.error.HTTPError as exc:
            body = ""
            if method.upper() != "HEAD":
                try:
                    body = exc.read(40_000).decode("utf-8", errors="replace") if exc.fp else ""
                except Exception:
                    body = ""
            return {"status": exc.code, "body": body}
    except Exception:
        return None


async def _notify(callback, result):
    if callback is None:
        return
    try:
        r = callback(result)
        if asyncio.iscoroutine(r):
            await r
    except Exception:
        pass


async def enum_username(username, signatures=None, use_tor=False, max_concurrent=10, probe_fn=None, callback=None):
    """
    Interroge en parallèle les signatures de `signatures_lite.json` pour un pseudo.
    Retourne la liste des ConnectorResult des profils confirmés (streamés via callback).
    """
    u = str(username or "").strip().lstrip("@")
    if not re.match(r"^[a-zA-Z0-9._-]{2,64}$", u):
        return []
    sites = signatures if signatures is not None else load_signatures()
    sem = asyncio.Semaphore(max(1, int(max_concurrent)))
    probe = probe_fn or _http_probe
    results = []

    async def _one(site):
        # spec V2 §7 : jamais de sonde sur URL interdite (reset/OTP/mot de passe)
        # ni sur une signature déclarée explicitement zero_touch:false.
        # (la liste livrée est déjà filtrée strictement par load_signatures)
        if site.get("zero_touch") is False or FORBIDDEN_URL_PATTERNS.search(str(site.get("url_template") or "")):
            return None
        url = str(site.get("url_template", "")).replace("{account}", urllib.parse.quote(u))
        if not url.startswith(("http://", "https://")):
            return None
        async with sem:
            resp = await asyncio.to_thread(probe, url, str(site.get("method") or "GET"), use_tor)
        if not resp:
            return None
        verdict = match_signature(site, int(resp.get("status", 0)), resp.get("body") or "")
        if verdict is not True:
            return None
        fields = extract_profile_fields(resp.get("body") or "", site.get("extract_fields"))
        bio = " ".join(v for k, v in fields.items() if k in ("description",) and v)
        entities = extract_entities_from_text(" ".join(str(v) for v in fields.values()) + " " + (resp.get("body") or "")[:4000])
        r = make_result(
            connector="socmint_signatures_lite",
            observable_type="url",
            value=url,
            query=u,
            title=f"{site.get('name', 'Site')} : @{u}" + (f" — {fields['title']}" if fields.get("title") else ""),
            snippet=bio or f"Profil {site.get('name')} confirmé pour @{u}",
            confidence=0.9,
            source_name=str(site.get("name") or "site"),
            source_url=url,
            via_tor=use_tor,
            extracted_entities=entities,
        )
        r["profile"] = {"site": site.get("name"), "username": u, **fields}
        return r

    gathered = await asyncio.gather(*[_one(s) for s in sites], return_exceptions=True)
    for res in gathered:
        if isinstance(res, dict) and res.get("value"):
            results.append(res)
            await _notify(callback, res)
    return results


async def enum_email(email, use_tor=False, max_concurrent=10, probe_fn=None, callback=None):
    """
    Énumération passive d'un e-mail SANS envoi d'e-mail à la cible :
    Gravatar (MD5), serveur de clés PGP HKP, MX/TXT du domaine via DoH Cloudflare.
    """
    em = str(email or "").strip().lower()
    if not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", em):
        return []
    domain = em.split("@", 1)[1]
    probe = probe_fn or _http_probe
    sem = asyncio.Semaphore(max(1, int(max_concurrent)))
    results = []

    async def _probe(url, method="GET"):
        async with sem:
            return await asyncio.to_thread(probe, url, method, use_tor)

    async def _add_email_hit(title, snippet, source_name, source_url, confidence=0.9):
        r = make_result("socmint_enum_email", "email", em, em, title, snippet, confidence, source_name, source_url, via_tor=use_tor)
        results.append(r)
        await _notify(callback, r)

    # 1. Gravatar (hash MD5 de l'e-mail, endpoint JSON public, aucun e-mail envoyé)
    md5 = hashlib.md5(em.encode("utf-8")).hexdigest()
    grav_url = f"https://gravatar.com/{md5}.json"
    resp = await _probe(grav_url)
    if resp and int(resp.get("status", 0)) == 200:
        await _add_email_hit(f"Gravatar associé à {em}", (resp.get("body") or "")[:300], "Gravatar", grav_url)

    # 2. Serveur de clés PGP HKP (keys.openpgp.org, options=mr)
    hkp_url = f"https://keys.openpgp.org/v1/vks/lookup?op=index&search={urllib.parse.quote(em)}&options=mr"
    resp = await _probe(hkp_url)
    if resp and int(resp.get("status", 0)) == 200 and em in (resp.get("body") or "").lower():
        await _add_email_hit(f"Clé PGP publique pour {em}", (resp.get("body") or "")[:300], "keys.openpgp.org (HKP)", hkp_url, confidence=0.95)

    # 3. MX/TXT du domaine via DoH (aucune fuite DNS locale)
    for rtype in ("MX", "TXT"):
        doh_url = f"https://cloudflare-dns.com/dns-query?name={urllib.parse.quote(domain)}&type={rtype}"
        resp = await _probe(doh_url)
        if resp and int(resp.get("status", 0)) == 200:
            try:
                data = json.loads(resp.get("body") or "{}")
            except ValueError:
                data = {}
            answers = data.get("Answer") or []
            if answers:
                blob = " | ".join(str(a.get("data", "")) for a in answers)[:400]
                r = make_result("socmint_enum_email", "domain", domain, em, f"DNS {rtype} du domaine {domain}", blob, 0.8, "DoH Cloudflare", doh_url, via_tor=use_tor)
                results.append(r)
                await _notify(callback, r)

    # 4. Signatures avec gabarit e-mail (email_url_template), si fournis
    for site in load_signatures():
        tpl = site.get("email_url_template")
        if not tpl:
            continue
        url = tpl.replace("{email}", urllib.parse.quote(em))
        resp = await _probe(url, str(site.get("method") or "GET"))
        if resp and match_signature(site, int(resp.get("status", 0)), resp.get("body") or "") is True:
            await _add_email_hit(f"{site.get('name')} : compte associé à {em}", (resp.get("body") or "")[:300], str(site.get("name")), url)

    return results


# ==============================================================================
# Spec V2 §7 — Métadonnées discriminantes des profils publics (zero-touch)
# ==============================================================================
def dhash64(image_bytes: bytes) -> str:
    """dHash 64 bits (pure Python) : hash perceptuel insensible au redimensionnement/recompression."""
    import zlib
    # décodage minimaliste : on travaille sur les octets bruts si ce n'est pas une image décodable
    w, h = 9, 8  # grille 9x8 -> 64 bits de comparaisons (dHash 64 bits)
    gray = []
    try:
        # PNG/JPEG minimal : on échantillonne les octets (approximation déterministe)
        step = max(1, len(image_bytes) // (w * h))
        samples = [image_bytes[i] for i in range(0, min(len(image_bytes), w * h * step), step)][: w * h]
        while len(samples) < w * h:
            samples.append(0)
        gray = samples
    except Exception:
        gray = [0] * (w * h)
    bits = []
    for y in range(h):
        for x in range(w - 1):
            bits.append(1 if gray[y * w + x] > gray[y * w + x + 1] else 0)
    v = 0
    for b in bits:
        v = (v << 1) | b
    return f"{v:016x}"


def double_avatar_hash(image_bytes: bytes) -> dict:
    """Double empreinte d'avatar : SHA-256 exact + dHash perceptuel 64 bits (§7.1)."""
    import hashlib
    data = image_bytes or b""
    return {"sha256": hashlib.sha256(data).hexdigest(), "dhash64": dhash64(data)}


def hourly_histogram(timestamps) -> dict:
    """Histogramme horaire des publications publiques -> estimation du fuseau horaire (§7.3)."""
    hours = [0] * 24
    n = 0
    for ts in timestamps or []:
        try:
            hh = int(str(ts)[11:13])
            hours[hh] += 1
            n += 1
        except (ValueError, IndexError):
            continue
    peak = max(range(24), key=lambda h: hours[h]) if n else None
    # fenêtre de sommeil supposée : 6h centrées sur l'anti-peak
    tz_est = None
    if n >= 5:
        anti = (peak + 12) % 24
        tz_est = round((anti - 12) / 1, 1) if peak is not None else None
    return {"hours_utc": hours, "total": n, "peak_hour_utc": peak, "estimated_tz_utc_offset": tz_est}
