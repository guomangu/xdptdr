#!/usr/bin/env python3
"""
Micro-service SOCMINT (127.0.0.1:8091) — Maigret (pseudos) + Holehe (e-mails).
Serveur HTTP en bibliothèque standard Python 3.11.
"""

import json
import os
import re
import signal
import subprocess
import sys
import tempfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

PORT = int(os.environ.get("SOCMINT_PORT", "8091"))
_USERNAME_RE = re.compile(r"^[a-zA-Z0-9._-]{2,64}$")
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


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
                    "metadata": meta,
                })
        return {"ok": True, "username": u, "count": len(hits), "results": hits[:120]}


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
            self._send_json({"ok": True, "engines": ["maigret", "holehe"]})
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
