#!/usr/bin/env python3
"""
LOT 8 — Micro-service NetRecon (port interne 8095) : découverte passive de
surface d'attaque web via les binaires Go statiques `subfinder` + `httpx`.

Endpoints (stdlib) :
  GET  /health          : binaires présents + sources configurées (sans clé)
  POST /recon/domain    : {"domain": "...", "max_hosts": 100}
      -> `subfinder -d <domain> -silent -config provider-config.yaml`
         puis `httpx -l subs.txt -silent -json -title -tech-detect -status-code`
      -> ConnectorResult[] normalisés (jsonl.py), ingérables par raw_extractor.py

100 % stdlib Python 3.11 pour le wrapper ; les binaires Go sont statiques.
"""

import asyncio
import json
import os
import signal
import subprocess
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import jsonl

PORT = int(os.environ.get("NETRECON_PORT", "8095"))
SUBFINDER_BIN = os.environ.get("SUBFINDER_BIN", "/usr/local/bin/subfinder")
HTTPX_BIN = os.environ.get("HTTPX_BIN", "/usr/local/bin/httpx")
PROVIDER_CONFIG = os.environ.get("NETRECON_PROVIDER_CONFIG", "/opt/netrecon/provider-config.yaml")
SUBFINDER_TIMEOUT = float(os.environ.get("SUBFINDER_TIMEOUT", "90"))
HTTPX_TIMEOUT = float(os.environ.get("HTTPX_TIMEOUT", "120"))
_RECON_SEMAPHORE = threading.Semaphore(2)

_DOMAIN_RE = __import__("re").compile(r"^(?:[a-z0-9-]+\.)+[a-z]{2,}$", __import__("re").IGNORECASE)


def _bin_ok(path):
    return Path(path).is_file() and os.access(path, os.X_OK)


def health_status():
    return {
        "ok": _bin_ok(SUBFINDER_BIN) and _bin_ok(HTTPX_BIN),
        "subfinder": _bin_ok(SUBFINDER_BIN),
        "httpx": _bin_ok(HTTPX_BIN),
        "provider_config": Path(PROVIDER_CONFIG).is_file(),
        "sources_keyless_only": True,
    }


async def _run(cmd, timeout, stdin_data=None):
    proc = await asyncio.create_subprocess_exec(
        *cmd,
        stdin=asyncio.subprocess.PIPE if stdin_data is not None else None,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        stdout, _stderr = await asyncio.wait_for(proc.communicate(stdin_data), timeout=timeout)
    except asyncio.TimeoutError:
        try:
            proc.kill()
        except Exception:
            pass
        return None
    return stdout.decode("utf-8", errors="replace") if stdout else ""


async def recon_domain(domain, max_hosts=100):
    """
    subfinder (sources passives keyless) -> httpx -json -> ConnectorResult[].
    Retourne {ok, domain, subdomains, count, results, errors}.
    """
    dom = str(domain or "").strip().lower().rstrip(".")
    if not _DOMAIN_RE.match(dom):
        return {"ok": False, "error": "Domaine invalide.", "results": []}
    max_hosts = max(5, min(500, int(max_hosts or 100)))
    errors = []
    with tempfile.TemporaryDirectory(prefix="netrecon_") as tmpdir:
        subs_file = Path(tmpdir) / "subs.txt"
        cfg_args = ["-config", PROVIDER_CONFIG] if Path(PROVIDER_CONFIG).is_file() else []
        with _RECON_SEMAPHORE:
            subs_out = await _run(
                # -duc : désactive le « update check » (aucune télémétrie vers ProjectDiscovery)
                [SUBFINDER_BIN, "-d", dom, "-silent", "-duc", "-o", str(subs_file)] + cfg_args,
                timeout=SUBFINDER_TIMEOUT,
            )
            if subs_out is None:
                errors.append("subfinder: timeout")
        subs = []
        if subs_file.exists():
            subs = [ln.strip() for ln in subs_file.read_text(encoding="utf-8", errors="replace").splitlines() if ln.strip()]
        subs = subs[:max_hosts]
        if not subs:
            return {"ok": True, "domain": dom, "subdomains": 0, "count": 0, "results": [], "errors": errors or ["aucun sous-domaine"]}

        with _RECON_SEMAPHORE:
            httpx_out = await _run(
                [HTTPX_BIN, "-l", str(subs_file), "-silent", "-duc", "-json", "-title", "-tech-detect",
                 "-status-code", "-timeout", "10", "-threads", "20"],
                timeout=HTTPX_TIMEOUT,
            )
        if httpx_out is None:
            errors.append("httpx: timeout")
            httpx_out = ""

    results = jsonl.normalize_jsonl_results(httpx_out, domain=dom, limit=max_hosts)
    return {
        "ok": True,
        "domain": dom,
        "subdomains": len(subs),
        "count": len(results),
        "results": results,
        "errors": errors,
    }


class NetReconHandler(BaseHTTPRequestHandler):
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
            self._send_json(health_status())
            return
        self._send_json({"error": "Not found"}, status=404)

    def do_POST(self):
        body = self._read_json()
        if self.path == "/recon/domain":
            res = asyncio.run(recon_domain(body.get("domain", ""), max_hosts=body.get("max_hosts", 100)))
            self._send_json(res)
            return
        self._send_json({"error": "Not found"}, status=404)

    def log_message(self, fmt, *args):
        print(f"[netrecon] {self.address_string()} - {fmt % args}", flush=True)


if __name__ == "__main__":
    def _handle_sigterm(signum, frame):
        print("[netrecon] Arrêt propre (SIGTERM).", flush=True)
        sys.exit(0)

    signal.signal(signal.SIGTERM, _handle_sigterm)
    signal.signal(signal.SIGINT, _handle_sigterm)

    server = ThreadingHTTPServer(("127.0.0.1", PORT), NetReconHandler)
    print(f"[netrecon] Listening on 127.0.0.1:{PORT}", flush=True)
    server.serve_forever()
