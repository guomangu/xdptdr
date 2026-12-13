#!/usr/bin/env python3
"""
Micro-service SOCMINT (127.0.0.1:8091) — Maigret (pseudos) + Holehe (e-mails).
Serveur HTTP en bibliothèque standard Python 3.11.
"""

import asyncio
import ipaddress
import json
import os
import re
import signal
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import signatures as sig_engine

PORT = int(os.environ.get("SOCMINT_PORT", "8091"))
RENDERER_URL = os.environ.get("RENDERER_INTERNAL_URL", "http://127.0.0.1:8092")
WMN_TMP_PATH = Path("/tmp/wmn-data.json")
_DIRECT_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_CALLBACK_OPENER = urllib.request.build_opener(
    urllib.request.ProxyHandler({}),
    _NoRedirectHandler(),
)
_USERNAME_RE = re.compile(r"^[a-zA-Z0-9._-]{2,64}$")
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_WMN_ALLOWED_CATS = {"social", "coding", "tech", "business"}
_SPA_MARKERS = ("__next_data__", 'id="root"', "enable javascript")

# Jeu critique embarqué (mode air-gapped garanti, schéma compatible WhatsMyName)
_EMBEDDED_WMN_SITES = [
    {"name": "GitHub", "cat": "coding", "uri_check": "https://github.com/{account}", "e_code": 200, "e_string": "og:title", "m_code": 404, "m_string": "Not Found"},
    {"name": "GitLab", "cat": "coding", "uri_check": "https://gitlab.com/{account}", "e_code": 200, "e_string": "gitlab", "m_code": 404, "m_string": "Page Not Found"},
    {"name": "Bitbucket", "cat": "coding", "uri_check": "https://bitbucket.org/{account}/", "e_code": 200, "e_string": "Bitbucket", "m_code": 404, "m_string": "Resource not found"},
    {"name": "npm", "cat": "coding", "uri_check": "https://www.npmjs.com/~{account}", "e_code": 200, "e_string": "npmjs", "m_code": 404, "m_string": "NotFound"},
    {"name": "PyPI", "cat": "coding", "uri_check": "https://pypi.org/user/{account}/", "e_code": 200, "e_string": "PyPI", "m_code": 404, "m_string": "Page Not Found"},
    {"name": "DockerHub", "cat": "coding", "uri_check": "https://hub.docker.com/u/{account}", "e_code": 200, "e_string": "docker", "m_code": 404, "m_string": "Page Not Found"},
    {"name": "Dev.to", "cat": "coding", "uri_check": "https://dev.to/{account}", "e_code": 200, "e_string": "dev.to", "m_code": 404, "m_string": "This page does not exist"},
    {"name": "CodePen", "cat": "coding", "uri_check": "https://codepen.io/{account}", "e_code": 200, "e_string": "CodePen", "m_code": 404, "m_string": "404"},
    {"name": "Replit", "cat": "coding", "uri_check": "https://replit.com/@{account}", "e_code": 200, "e_string": "replit", "m_code": 404, "m_string": "Not Found"},
    {"name": "Keybase", "cat": "tech", "uri_check": "https://keybase.io/{account}", "e_code": 200, "e_string": "keybase", "m_code": 404, "m_string": "Not Found"},
    {"name": "HackerNews", "cat": "tech", "uri_check": "https://news.ycombinator.com/user?id={account}", "e_code": 200, "e_string": "karma:", "m_code": 200, "m_string": "No such user."},
    {"name": "Reddit", "cat": "social", "uri_check": "https://www.reddit.com/user/{account}/about.json", "e_code": 200, "e_string": "total_karma", "m_code": 404, "m_string": "Not Found"},
    {"name": "Medium", "cat": "social", "uri_check": "https://medium.com/@{account}", "e_code": 200, "e_string": "medium.com", "m_code": 404, "m_string": "PAGE NOT FOUND"},
    {"name": "Twitch", "cat": "social", "uri_check": "https://www.twitch.tv/{account}", "e_code": 200, "e_string": "og:image", "m_code": 404, "m_string": "Sorry. Unless you"},
    {"name": "Instagram", "cat": "social", "uri_check": "https://www.instagram.com/{account}/", "e_code": 200, "e_string": "og:title", "m_code": 404, "m_string": "Page Not Found"},
    {"name": "TikTok", "cat": "social", "uri_check": "https://www.tiktok.com/@{account}", "e_code": 200, "e_string": "uniqueId", "m_code": 404, "m_string": "Couldn't find this account"},
    {"name": "Pinterest", "cat": "social", "uri_check": "https://www.pinterest.com/{account}/", "e_code": 200, "e_string": "og:title", "m_code": 404, "m_string": "User not found"},
    {"name": "Gravatar", "cat": "social", "uri_check": "https://gravatar.com/{account}", "e_code": 200, "e_string": "gravatar", "m_code": 404, "m_string": "Uh oh"},
    {"name": "Linktree", "cat": "social", "uri_check": "https://linktr.ee/{account}", "e_code": 200, "e_string": "og:title", "m_code": 404, "m_string": "The page you’re looking for"},
    {"name": "Behance", "cat": "business", "uri_check": "https://www.behance.net/{account}", "e_code": 200, "e_string": "behance", "m_code": 404, "m_string": "Oops! We can"},
    {"name": "Dribbble", "cat": "business", "uri_check": "https://dribbble.com/{account}", "e_code": 200, "e_string": "dribbble", "m_code": 404, "m_string": "Whoops, that page is gone"},
    {"name": "About.me", "cat": "business", "uri_check": "https://about.me/{account}", "e_code": 200, "e_string": "about.me", "m_code": 404, "m_string": "Page Not Found"},
    {"name": "Mastodon.social", "cat": "social", "uri_check": "https://mastodon.social/@{account}", "e_code": 200, "e_string": "og:title", "m_code": 404, "m_string": "The page you are looking for"},
    {"name": "Bluesky", "cat": "social", "uri_check": "https://bsky.app/profile/{account}.bsky.social", "e_code": 200, "e_string": "bsky", "m_code": 404, "m_string": "Profile not found"},
    {"name": "Telegram", "cat": "social", "uri_check": "https://t.me/{account}", "e_code": 200, "e_string": "tgme_page_title", "m_code": 200, "m_string": "If you have Telegram, you can contact"},
]


def _load_wmn_sites(max_sites=40):
    """Charge /tmp/wmn-data.json si présent (filtré par catégorie), sinon le jeu embarqué air-gapped."""
    if WMN_TMP_PATH.exists():
        try:
            raw = json.loads(WMN_TMP_PATH.read_text(encoding="utf-8", errors="replace"))
            sites = [
                s for s in (raw.get("sites") or [])
                if str(s.get("cat") or "").lower() in _WMN_ALLOWED_CATS and s.get("uri_check")
            ]
            if sites:
                return sites[:max_sites]
        except Exception:
            pass
    return _EMBEDDED_WMN_SITES[:max_sites]


def _extract_html_meta(html):
    """Niveau 3 — Extrait <title>, meta description et og:image d'une page profil."""
    if not html:
        return {}
    meta = {}
    m_t = re.search(r"<title[^>]*>(.*?)</title>", html, re.IGNORECASE | re.DOTALL)
    if m_t:
        meta["title"] = re.sub(r"\s+", " ", m_t.group(1)).strip()[:180]
    m_d = re.search(r'<meta[^>]+name=["\']description["\'][^>]+content=["\']([^"\']+)["\']', html, re.IGNORECASE)
    if m_d:
        meta["description"] = m_d.group(1).strip()[:300]
    m_img = re.search(r'<meta[^>]+property=["\']og:image["\'][^>]+content=["\']([^"\']+)["\']', html, re.IGNORECASE)
    if m_img:
        meta["og_image"] = m_img.group(1).strip()[:500]
    return meta


def _render_dom_escalation(url):
    """Niveau 2 — Escalade headless DOM vers osint-renderer (:8092) pour pages SPA/403/429."""
    try:
        payload = json.dumps({"url": url, "screenshot": False}).encode("utf-8")
        req = urllib.request.Request(
            f"{RENDERER_URL}/render",
            data=payload,
            headers={"Content-Type": "application/json", "User-Agent": "OSINT-Socmint/1.0"},
            method="POST",
        )
        with _DIRECT_OPENER.open(req, timeout=18) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="replace"))
            if isinstance(data, dict) and data.get("ok"):
                return str(data.get("html") or "")
    except Exception:
        pass
    return ""


def _probe_wmn_site(site, username):
    """Exécute la sonde Niveau 1 (HTTP rapide) sur une signature WhatsMyName."""
    url = str(site.get("uri_check") or "").replace("{account}", username)
    if not url.startswith(("http://", "https://")):
        return None
    e_code = int(site.get("e_code") or 200)
    m_code = int(site.get("m_code") or 404)
    e_str = str(site.get("e_string") or "")
    m_str = str(site.get("m_string") or "")

    status = 0
    body = ""
    try:
        req = urllib.request.Request(
            url,
            headers={
                "User-Agent": "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0",
                "Accept": "text/html,application/json;q=0.9,*/*;q=0.8",
            },
        )
        with _DIRECT_OPENER.open(req, timeout=6) as resp:
            status = resp.status
            body = resp.read(120_000).decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        status = exc.code
        try:
            body = exc.read(40_000).decode("utf-8", errors="replace") if exc.fp else ""
        except Exception:
            body = ""
    except Exception:
        return None

    # Rejet immédiat sur m_string ou m_code (si m_code != e_code)
    if m_str and m_str in body:
        return None
    if status == m_code and m_code != e_code:
        return None

    # Validation Niveau 1
    if status == e_code and (not e_str or e_str in body):
        return {
            "state": "confirmed",
            "site": site.get("name", "Site"),
            "url": url,
            "confidence": 0.90,
            "engine": "whatsmyname-l1",
            "metadata": _extract_html_meta(body),
        }

    # Candidat ambigu pour escalade Niveau 2 (403/429 ou SPA JS courte)
    body_l = body.lower()
    if status in (403, 429) or (len(body) < 1500 and any(m in body_l for m in _SPA_MARKERS)):
        return {
            "state": "ambiguous",
            "site": site.get("name", "Site"),
            "url": url,
            "e_string": e_str,
            "m_string": m_str,
        }
    return None


def run_wmn_validation(username, max_sites=25):
    """Pipeline gradué P3 : Niveau 1 parallèle + Niveau 2 escalade headless (max 5) + Niveau 3 métadonnées."""
    sites = _load_wmn_sites(max_sites=max_sites)
    confirmed = []
    ambiguous = []
    with ThreadPoolExecutor(max_workers=8) as pool:
        futs = [pool.submit(_probe_wmn_site, s, username) for s in sites]
        for fut in as_completed(futs):
            try:
                res = fut.result()
            except Exception:
                res = None
            if not res:
                continue
            if res["state"] == "confirmed":
                confirmed.append(res)
            elif res["state"] == "ambiguous":
                ambiguous.append(res)

    # Niveau 2 : escalade DOM sur max 5 candidats ambigus
    for amb in ambiguous[:5]:
        dom = _render_dom_escalation(amb["url"])
        if not dom:
            continue
        if amb["m_string"] and amb["m_string"] in dom:
            continue
        if not amb["e_string"] or amb["e_string"] in dom:
            confirmed.append({
                "site": amb["site"],
                "url": amb["url"],
                "confidence": 0.85,
                "engine": "whatsmyname-l2-dom",
                "metadata": _extract_html_meta(dom),
            })
    return confirmed


def lookup_username(username, top_sites=150):
    u = (username or "").strip().lstrip("@")
    if not _USERNAME_RE.match(u):
        return {"ok": False, "error": "Pseudonyme invalide.", "results": []}
    top_n = max(10, min(500, int(top_sites or 150)))

    with tempfile.TemporaryDirectory(prefix="maigret_") as tmpdir:
        cmd = [
            "maigret", u,
            "--top-sites", str(top_n),
            "--timeout", "8",
            "--no-progressbar",
            "--no-color",
            "-J", "simple",
            "--folderoutput", tmpdir,
        ]
        try:
            subprocess.run(cmd, capture_output=True, text=True, timeout=32, check=False)
        except subprocess.TimeoutExpired:
            pass
        except Exception as exc:
            return {"ok": False, "error": str(exc), "results": []}

        hits = []
        for jf in Path(tmpdir).glob("*.json"):
            try:
                data = json.loads(jf.read_text(encoding="utf-8", errors="replace"))
            except Exception:
                continue
            if not isinstance(data, dict):
                continue
            for site, entry in data.items():
                if not isinstance(entry, dict):
                    continue
                status_obj = entry.get("status") or {}
                status_val = str(status_obj.get("status", "")).upper() if isinstance(status_obj, dict) else str(status_obj).upper()
                if status_val != "CLAIMED":
                    continue
                url = str(entry.get("url_user") or entry.get("url_main") or "").strip()
                if not url:
                    continue
                meta = {}
                if isinstance(status_obj, dict):
                    for k in ("ids", "tags"):
                        if status_obj.get(k):
                            meta[k] = status_obj[k]
                hits.append({
                    "site": site,
                    "url": url,
                    "confidence": 0.94,
                    "engine": "maigret",
                    "metadata": meta,
                })

        # Fusion dédupliquée avec la validation multi-couches WhatsMyName (P3)
        seen_urls = {h["url"].rstrip("/").lower() for h in hits}
        for wh in run_wmn_validation(u, max_sites=25):
            u_norm = wh["url"].rstrip("/").lower()
            if u_norm in seen_urls:
                # Enrichir les métadonnées (og:image / description) d'un hit Maigret déjà trouvé
                for existing in hits:
                    if existing["url"].rstrip("/").lower() == u_norm and wh.get("metadata"):
                        existing.setdefault("metadata", {}).update(wh["metadata"])
                continue
            seen_urls.add(u_norm)
            hits.append({
                "site": wh["site"],
                "url": wh["url"],
                "confidence": wh["confidence"],
                "engine": wh["engine"],
                "metadata": wh.get("metadata") or {},
            })

        return {"ok": True, "username": u, "count": len(hits), "results": hits[:120]}


def _make_http_callback(callback_url, callback_token=""):
    """LOT 4 — stream chaque découverte positive vers le Hub (callback HTTP POST)."""
    try:
        parts = urllib.parse.urlsplit(str(callback_url or ""))
        host_ip = ipaddress.ip_address(parts.hostname or "")
        if (
            parts.scheme.lower() != "http"
            or not host_ip.is_loopback
            or parts.username is not None
            or parts.password is not None
            or parts.path != "/api/socmint/callback"
            or parts.fragment
            or not callback_token
            or parts.port is None
        ):
            return None
    except (ValueError, TypeError):
        return None

    def _cb(result):
        try:
            payload = json.dumps({"results": [result]}, ensure_ascii=False).encode("utf-8")
            req = urllib.request.Request(
                callback_url, data=payload,
                headers={
                    "Content-Type": "application/json",
                    "User-Agent": "OSINT-Socmint/1.0",
                    **({"X-SOCMINT-Callback-Token": str(callback_token)} if callback_token else {}),
                },
                method="POST",
            )
            with _CALLBACK_OPENER.open(req, timeout=5) as resp:
                resp.read(1024)
        except Exception:
            pass
    return _cb


def lookup_email(email):
    em = (email or "").strip().lower()
    if not _EMAIL_RE.match(em):
        return {"ok": False, "error": "Adresse e-mail invalide.", "results": []}

    try:
        proc = subprocess.run(
            ["holehe", em, "--only-used", "--no-color"],
            capture_output=True,
            text=True,
            timeout=32,
            check=False,
        )
        output = (proc.stdout or "") + "\n" + (proc.stderr or "")
    except subprocess.TimeoutExpired:
        return {"ok": True, "email": em, "count": 0, "results": [], "note": "Timeout Holehe"}
    except Exception as exc:
        return {"ok": False, "error": str(exc), "results": []}

    hits = []
    seen = set()
    for line in output.splitlines():
        m = re.match(r"^\s*\[\+\]\s+([a-zA-Z0-9._-]+)", line.strip())
        if not m:
            continue
        svc = m.group(1).strip()
        low = svc.lower()
        if low in seen or low in ("email", "used"):
            continue
        seen.add(low)
        domain = svc if "." in svc else ""
        hits.append({
            "service": svc,
            "domain": domain,
            "confidence": 0.92,
        })
    return {"ok": True, "email": em, "count": len(hits), "results": hits[:100]}


class SocmintHandler(BaseHTTPRequestHandler):
    def _send_json(self, payload, status=200):
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read_json(self):
        length = int(self.headers.get("Content-Length", "0"))
        if length <= 0:
            return {}
        try:
            return json.loads(self.rfile.read(length).decode("utf-8", errors="replace"))
        except json.JSONDecodeError:
            return {}

    def do_GET(self):
        if self.path == "/health":
            self._send_json({"ok": True, "engines": ["maigret", "holehe", "whatsmyname", "signatures_lite"]})
            return
        self._send_json({"error": "Not found"}, status=404)

    def do_POST(self):
        body = self._read_json()
        if self.path == "/lookup/username":
            res = lookup_username(body.get("username", ""), body.get("top_sites", 150))
            self._send_json(res)
            return
        if self.path == "/lookup/email":
            res = lookup_email(body.get("email", ""))
            self._send_json(res)
            return
        # LOT 4 : énumération keyless par signatures déclaratives (aucune clé API)
        if self.path == "/enum/username":
            username = str(body.get("username", "")).strip()
            use_tor = bool(body.get("use_tor", False))
            cb_url = str(body.get("callback_url", "")).strip()
            cb = _make_http_callback(cb_url, str(body.get("callback_token", ""))) if cb_url else None
            res = asyncio.run(sig_engine.enum_username(username, use_tor=use_tor, callback=cb))
            self._send_json({"ok": True, "mode": "enum_username", "username": username, "use_tor": use_tor, "count": len(res), "results": res})
            return
        if self.path == "/enum/email":
            email = str(body.get("email", "")).strip()
            use_tor = bool(body.get("use_tor", False))
            cb_url = str(body.get("callback_url", "")).strip()
            cb = _make_http_callback(cb_url, str(body.get("callback_token", ""))) if cb_url else None
            res = asyncio.run(sig_engine.enum_email(email, use_tor=use_tor, callback=cb))
            self._send_json({"ok": True, "mode": "enum_email", "email": email, "use_tor": use_tor, "count": len(res), "results": res})
            return
        self._send_json({"error": "Not found"}, status=404)

    def log_message(self, fmt, *args):
        print(f"[socmint-worker] {self.address_string()} - {fmt % args}", flush=True)


if __name__ == "__main__":
    def _handle_sigterm(signum, frame):
        print("[socmint-worker] Arrêt propre (SIGTERM).", flush=True)
        sys.exit(0)

    signal.signal(signal.SIGTERM, _handle_sigterm)
    signal.signal(signal.SIGINT, _handle_sigterm)

    server = ThreadingHTTPServer(("127.0.0.1", PORT), SocmintHandler)
    print(f"[socmint-worker] Listening on 127.0.0.1:{PORT}", flush=True)
    server.serve_forever()
