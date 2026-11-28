#!/usr/bin/env python3
"""
Micro-service Headless Renderer (127.0.0.1:8092) — Rendu JS/SPA + Capture PNG via Chromium headless.
Aucun processus navigateur permanent entre deux requêtes (empreinte RAM minimale).
100 % bibliothèque standard Python 3.11.
"""

import base64
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

PORT = int(os.environ.get("RENDERER_PORT", "8092"))
CHROMIUM_BIN = shutil.which("chromium") or shutil.which("chromium-browser") or "/usr/bin/chromium"
_RENDER_SEMAPHORE = threading.Semaphore(2)


def render_page(url, take_screenshot=True):
    url = (url or "").strip()
    if not url.startswith(("http://", "https://")):
        return {"ok": False, "error": "URL invalide (http:// ou https:// requis)."}

    base_flags = [
        CHROMIUM_BIN,
        "--headless=new",
        "--no-sandbox",
        "--disable-gpu",
        "--disable-dev-shm-usage",
        "--disable-extensions",
        "--disable-background-networking",
        "--disable-sync",
        "--no-first-run",
        "--window-size=1280,900",
        "--virtual-time-budget=8000",
    ]

    with _RENDER_SEMAPHORE:
        with tempfile.TemporaryDirectory(prefix="render_") as tmpdir:
            profile_dir = str(Path(tmpdir) / "profile")
            html_out = ""
            png_b64 = ""

            # 1. Extraction du DOM rendu après exécution JS
            try:
                dom_proc = subprocess.run(
                    base_flags + [f"--user-data-dir={profile_dir}", "--dump-dom", url],
                    capture_output=True,
                    timeout=22,
                    check=False,
                )
                if dom_proc.stdout:
                    html_out = dom_proc.stdout[:5 * 1024 * 1024].decode("utf-8", errors="replace")
            except subprocess.TimeoutExpired:
                return {"ok": False, "error": "Timeout lors du rendu DOM Chromium."}
            except Exception as exc:
                return {"ok": False, "error": f"Erreur Chromium DOM : {exc}"}

            # 2. Capture visuelle PNG optionnelle
            if take_screenshot:
                shot_path = Path(tmpdir) / "capture.png"
                try:
                    subprocess.run(
                        base_flags + [f"--user-data-dir={profile_dir}", f"--screenshot={shot_path}", url],
                        capture_output=True,
                        timeout=22,
                        check=False,
                    )
                    if shot_path.exists() and shot_path.stat().st_size > 0:
                        png_b64 = base64.b64encode(shot_path.read_bytes()).decode("ascii")
                except Exception:
                    png_b64 = ""

            if not html_out and not png_b64:
                return {"ok": False, "error": "Aucun contenu rendu par Chromium."}

            return {
                "ok": True,
                "final_url": url,
                "html": html_out,
                "screenshot_png_b64": png_b64,
            }


class RendererHandler(BaseHTTPRequestHandler):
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
            self._send_json({"ok": True, "browser": "chromium-headless"})
            return
        self._send_json({"error": "Not found"}, status=404)

    def do_POST(self):
        body = self._read_json()
        if self.path == "/render":
            res = render_page(body.get("url", ""), take_screenshot=bool(body.get("screenshot", True)))
            self._send_json(res)
            return
        self._send_json({"error": "Not found"}, status=404)

    def log_message(self, fmt, *args):
        print(f"[headless-renderer] {self.address_string()} - {fmt % args}", flush=True)


if __name__ == "__main__":
    def _handle_sigterm(signum, frame):
        print("[headless-renderer] Arrêt propre (SIGTERM).", flush=True)
        sys.exit(0)

    signal.signal(signal.SIGTERM, _handle_sigterm)
    signal.signal(signal.SIGINT, _handle_sigterm)

    server = ThreadingHTTPServer(("127.0.0.1", PORT), RendererHandler)
    print(f"[headless-renderer] Listening on 127.0.0.1:{PORT}", flush=True)
    server.serve_forever()
