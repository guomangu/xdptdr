#!/usr/bin/env python3
"""
Micro-service Headless Renderer (127.0.0.1:8092) — Rendu JS/SPA + Capture PNG via Chromium headless.
Aucun processus navigateur permanent entre deux requêtes (empreinte RAM minimale).
100 % bibliothèque standard Python 3.11.
"""

import base64
import json
import os
import re
import secrets
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import singlefile

_CONTAINERS_ROOT = str(Path(__file__).resolve().parents[1])
if _CONTAINERS_ROOT not in sys.path:
    sys.path.insert(0, _CONTAINERS_ROOT)
from common import url_security

PORT = int(os.environ.get("RENDERER_PORT", "8092"))
CHROMIUM_BIN = shutil.which("chromium") or shutil.which("chromium-browser") or "/usr/bin/chromium"
RENDERER_DATA_DIR = os.environ.get("RENDERER_DATA_DIR", "/data")
TOR_SOCKS_HOST = os.environ.get("TOR_SOCKS_HOST", "127.0.0.1")
TOR_SOCKS_PORT = int(os.environ.get("TOR_SOCKS_PORT", "9050"))
_RENDER_SEMAPHORE = threading.Semaphore(2)
_MAX_SNAPSHOT_FILE_BYTES = 32 * 1024 * 1024


def _read_existing_snapshot(snapshot_fd, filename, expected_blob):
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW
    fd = os.open(filename, flags, dir_fd=snapshot_fd)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > _MAX_SNAPSHOT_FILE_BYTES:
            raise ValueError("Destination snapshot existante non sûre.")
        blob = bytearray()
        while len(blob) <= _MAX_SNAPSHOT_FILE_BYTES:
            chunk = os.read(fd, min(65536, _MAX_SNAPSHOT_FILE_BYTES + 1 - len(blob)))
            if not chunk:
                break
            blob.extend(chunk)
        if len(blob) > _MAX_SNAPSHOT_FILE_BYTES or bytes(blob) != expected_blob:
            raise ValueError("Destination snapshot existante incohérente.")
        os.fchmod(fd, 0o600)
        return bytes(blob)
    finally:
        os.close(fd)


def _store_snapshot_blob(data_dir, sha256, compressed):
    """Store a content-addressed gzip under snapshots without following links."""
    if not hasattr(os, "O_NOFOLLOW") or not hasattr(os, "O_DIRECTORY"):
        raise OSError("Cette plateforme ne garantit pas l'ouverture sans suivi de lien.")
    if len(compressed) > _MAX_SNAPSHOT_FILE_BYTES:
        raise ValueError("Snapshot trop volumineux.")
    data_root = Path(os.path.abspath(os.fspath(data_dir)))
    if data_root.is_symlink() or data_root.resolve(strict=False) != data_root:
        raise ValueError("Racine de données snapshot non sûre.")
    data_root.mkdir(parents=True, exist_ok=True, mode=0o700)
    if data_root.is_symlink() or data_root.resolve(strict=True) != data_root:
        raise ValueError("Racine de données snapshot non sûre.")

    directory_flags = os.O_RDONLY | os.O_CLOEXEC | os.O_DIRECTORY | os.O_NOFOLLOW
    data_fd = os.open(data_root, directory_flags)
    try:
        try:
            os.mkdir("snapshots", mode=0o700, dir_fd=data_fd)
        except FileExistsError:
            pass
        snapshot_fd = os.open("snapshots", directory_flags, dir_fd=data_fd)
        try:
            os.fchmod(snapshot_fd, 0o700)
            filename = singlefile.snapshot_filename(sha256)
            try:
                existing = _read_existing_snapshot(snapshot_fd, filename, compressed)
                return data_root / "snapshots" / filename, existing
            except FileNotFoundError:
                pass

            temp_name = f".{filename}.{secrets.token_hex(8)}.tmp"
            temp_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW
            temp_fd = os.open(temp_name, temp_flags, 0o600, dir_fd=snapshot_fd)
            link_created = False
            try:
                os.fchmod(temp_fd, 0o600)
                stream = os.fdopen(temp_fd, "wb")
                temp_fd = -1
                with stream:
                    stream.write(compressed)
                    stream.flush()
                    os.fsync(stream.fileno())
                try:
                    os.link(
                        temp_name, filename,
                        src_dir_fd=snapshot_fd, dst_dir_fd=snapshot_fd,
                        follow_symlinks=False,
                    )
                except FileExistsError:
                    existing = _read_existing_snapshot(snapshot_fd, filename, compressed)
                    return data_root / "snapshots" / filename, existing
                link_created = True
            finally:
                if temp_fd >= 0:
                    os.close(temp_fd)
                try:
                    os.unlink(temp_name, dir_fd=snapshot_fd)
                except FileNotFoundError:
                    pass
                if link_created:
                    os.fsync(snapshot_fd)
            return data_root / "snapshots" / filename, compressed
        finally:
            os.close(snapshot_fd)
    finally:
        os.close(data_fd)


def render_page(url, take_screenshot=True):
    try:
        url = url_security.validate_url(url).url
    except url_security.UnsafeURL as exc:
        return {"ok": False, "error": str(exc)}

    base_flags = [
        CHROMIUM_BIN,
        "--headless=new",
        "--no-sandbox",
        "--disable-gpu",
        "--disable-dev-shm-usage",
        "--disable-extensions",
        "--disable-background-networking",
        "--disable-quic",
        "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
        "--disable-sync",
        "--no-first-run",
        "--window-size=1280,900",
        "--virtual-time-budget=8000",
    ]

    with _RENDER_SEMAPHORE, url_security.FilteringProxy() as proxy:
        with tempfile.TemporaryDirectory(prefix="render_") as tmpdir:
            profile_dir = str(Path(tmpdir) / "profile")
            html_out = ""
            png_b64 = ""

            # 1. Extraction du DOM rendu après exécution JS
            try:
                dom_proc = subprocess.run(
                    base_flags + [
                        f"--user-data-dir={profile_dir}",
                        f"--proxy-server=http://127.0.0.1:{proxy.port}",
                        "--proxy-bypass-list=<-loopback>",
                        "--dump-dom", url,
                    ],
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
                        base_flags + [
                            f"--user-data-dir={profile_dir}",
                            f"--proxy-server=http://127.0.0.1:{proxy.port}",
                            "--proxy-bypass-list=<-loopback>",
                            f"--screenshot={shot_path}", url,
                        ],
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


def snapshot_page(url, use_tor=False, data_dir=None):
    """
    LOT 6 — Capture SingleFile : DOM rendu par Chromium headless, ressources
    inlinées (data: URI, bornées), HTML autonome compressé en gzip + SHA-256,
    enregistré sous `<data_dir>/snapshots/<sha16>.html.gz`.
    Pages `.onion` : Chromium passe par le proxy SOCKS5 de Tor (socks5h).
    """
    onion = singlefile.detect_onion(url)
    try:
        # Onion hostnames are resolved only by the configured SOCKS5h transport.
        url = url_security.validate_url(url, allow_onion=bool(onion)).url
    except url_security.UnsafeURL as exc:
        return {"ok": False, "error": str(exc)}
    onion = singlefile.detect_onion(url)

    base_flags = [
        CHROMIUM_BIN,
        "--headless=new",
        "--no-sandbox",
        "--disable-gpu",
        "--disable-dev-shm-usage",
        "--disable-extensions",
        "--disable-background-networking",
        "--disable-quic",
        "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
        "--disable-sync",
        "--no-first-run",
        "--window-size=1280,900",
        "--virtual-time-budget=8000",
    ]

    with _RENDER_SEMAPHORE, url_security.FilteringProxy(
        allow_onion=bool(onion),
        tor_host=TOR_SOCKS_HOST,
        tor_port=TOR_SOCKS_PORT,
    ) as proxy:
        with tempfile.TemporaryDirectory(prefix="snap_") as tmpdir:
            profile_dir = str(Path(tmpdir) / "profile")
            try:
                dom_proc = subprocess.run(
                    base_flags + [
                        f"--user-data-dir={profile_dir}",
                        f"--proxy-server=http://127.0.0.1:{proxy.port}",
                        "--proxy-bypass-list=<-loopback>",
                        "--dump-dom", url,
                    ],
                    capture_output=True,
                    timeout=25,
                    check=False,
                )
            except subprocess.TimeoutExpired:
                return {"ok": False, "error": "Timeout lors du rendu DOM Chromium (snapshot)."}
            except Exception as exc:
                return {"ok": False, "error": f"Erreur Chromium snapshot : {exc}"}
            if not dom_proc.stdout:
                return {"ok": False, "error": "Aucun DOM rendu par Chromium (snapshot)."}
            dom = dom_proc.stdout[:5 * 1024 * 1024].decode("utf-8", errors="replace")

    # Inlining des ressources : direct (VPN) pour le clearnet ; aucun fetch
    # réseau local pour un .onion (les ressources distantes restent des liens).
    fetcher = (lambda u, m: None) if onion else None
    single_html = singlefile.build_singlefile_html(dom, base_url=url, resource_fetcher=fetcher)
    raw = single_html.encode("utf-8", errors="replace")
    sha = singlefile.sha256_hex(raw)
    gz = singlefile.gzip_bytes(raw)
    try:
        out_path, stored_gz = _store_snapshot_blob(data_dir or RENDERER_DATA_DIR, sha, gz)
    except (OSError, ValueError):
        return {"ok": False, "error": "Écriture sûre du snapshot refusée."}
    file_sha = singlefile.sha256_hex(stored_gz)

    tm = re.search(r"<title[^>]*>(.*?)</title>", single_html, flags=re.IGNORECASE | re.DOTALL)
    title = re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", tm.group(1))).strip()[:200] if tm else ""

    return {
        "ok": True,
        "url": url,
        "final_url": url,
        "onion": onion,
        "title": title,
        "sha256": sha,
        "file_sha256": file_sha,
        "path": str(out_path),
        "size_bytes": len(stored_gz),
        "raw_bytes": len(raw),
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
        if self.headers.get("Content-Type", "").split(";", 1)[0].strip().lower() != "application/json":
            return None, 415, "Content-Type application/json requis."
        raw_length = self.headers.get("Content-Length")
        if raw_length is None or not raw_length.isascii() or not raw_length.isdecimal():
            return None, 400, "Content-Length requis et valide."
        if len(raw_length) > 10 or int(raw_length) > 1024 * 1024:
            return None, 413, "Corps JSON trop volumineux."
        length = int(raw_length)
        if length == 0:
            return {}, 0, ""
        try:
            raw = self.rfile.read(length)
            if len(raw) != length:
                return None, 400, "Corps JSON incomplet."
            body = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return None, 400, "JSON invalide."
        if not isinstance(body, dict):
            return None, 400, "Le corps JSON doit être un objet."
        return body, 0, ""

    def do_GET(self):
        if self.path == "/health":
            self._send_json({"ok": True, "browser": "chromium-headless"})
            return
        self._send_json({"error": "Not found"}, status=404)

    def do_POST(self):
        body, status, error = self._read_json()
        if status:
            self._send_json({"ok": False, "error": error}, status=status)
            return
        if self.path == "/render":
            res = render_page(body.get("url", ""), take_screenshot=bool(body.get("screenshot", True)))
            self._send_json(res)
            return
        if self.path == "/snapshot":
            # LOT 6 : snapshot SingleFile gzip + SHA-256 (preuve dans hub-data/snapshots)
            res = snapshot_page(body.get("url", ""), use_tor=bool(body.get("use_tor", False)))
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
