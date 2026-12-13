#!/usr/bin/env python3
"""
Micro-service Document Forensics (127.0.0.1:8093) — ExifTool + Poppler (pdftotext) + Tesseract OCR.
Télécharge le document via le tunnel VPN (plafonné à 15 Mo), extrait métadonnées/EXIF/GPS + texte + entités,
puis nettoie immédiatement le fichier temporaire.
100 % bibliothèque standard Python 3.11.
"""

import gzip
import hashlib
import io
import json
import os
import re
import signal
import subprocess
import sys
import tempfile
import time
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

_CONTAINERS_ROOT = str(Path(__file__).resolve().parents[1])
if _CONTAINERS_ROOT not in sys.path:
    sys.path.insert(0, _CONTAINERS_ROOT)
from common import url_security

PORT = int(os.environ.get("FORENSICS_PORT", "8093"))
FORENSICS_DATA_DIR = os.environ.get("FORENSICS_DATA_DIR", "/data")
SNAPSHOTS_DIR = Path(FORENSICS_DATA_DIR) / "snapshots"
_DIRECT_OPENER = url_security.build_safe_opener()
_IMAGE_EXTS = {".png", ".jpg", ".jpeg", ".webp", ".tif", ".tiff", ".bmp", ".gif"}
_USEFUL_META_KEYS = (
    "Author", "Creator", "Producer", "LastModifiedBy", "Title", "Subject", "Keywords",
    "CreateDate", "ModifyDate", "DateTimeOriginal", "GPSPosition", "GPSLatitude", "GPSLongitude",
    "Make", "Model", "Software", "MIMEType", "FileType", "PageCount", "ImageSize",
)


def _extract_entities(text):
    emails = sorted(set(re.findall(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}", text or "")))
    domains = set()
    for m in re.findall(r"\b(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,10}\b", text or ""):
        low = m.lower()
        if not low.endswith((".pdf", ".png", ".jpg", ".jpeg", ".docx", ".xlsx", ".txt")):
            domains.add(low)
    return {"emails": [e.lower() for e in emails[:50]], "domains": sorted(domains)[:50]}


def safe_snapshot_path(path) -> Path:
    """LOT 6 — Restreint l'inspection locale aux snapshots `*.html.gz` sous /data/snapshots (anti-traversée)."""
    try:
        base = SNAPSHOTS_DIR.resolve()
        p = Path(str(path or "")).resolve()
        if p.parent != base:
            return None
        if not p.name.endswith(".html.gz") or not p.is_file():
            return None
        return p
    except Exception:
        return None


def inspect_snapshot_local(path):
    """
    LOT 6 — Analyse forensique d'un snapshot SingleFile local (gzip) :
    décompression, SHA-256 (comparé au nom de fichier), titre, métadonnées
    et horodatage d'intégrité, extraction d'entités.
    """
    p = safe_snapshot_path(path)
    if p is None:
        return {"ok": False, "error": "Chemin invalide (attendu : /data/snapshots/<sha16>.html.gz)."}
    try:
        raw_gz = p.read_bytes()
        html_raw = gzip.decompress(raw_gz)
    except Exception as exc:
        return {"ok": False, "error": f"Snapshot illisible : {exc}"}
    sha = hashlib.sha256(html_raw).hexdigest()
    html_text = html_raw.decode("utf-8", errors="replace")

    tm = re.search(r"<title[^>]*>(.*?)</title>", html_text, flags=re.IGNORECASE | re.DOTALL)
    title = re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", tm.group(1))).strip()[:200] if tm else ""
    metas = {}
    for m in re.finditer(r'<meta[^>]+(?:name|property)=["\']([^"\']+)["\'][^>]+content=["\']([^"\']*)["\']', html_text, re.IGNORECASE):
        metas[m.group(1).lower()] = m.group(2)[:300]
    body_text = re.sub(r"<(?:script|style)[^>]*>.*?</(?:script|style)>", " ", html_text, flags=re.IGNORECASE | re.DOTALL)
    body_text = re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", body_text)).strip()

    return {
        "ok": True,
        "path": str(p),
        "sha256": sha,
        "sha256_matches_filename": sha[:16] == p.name[:16],
        "size_bytes": len(raw_gz),
        "compressed_size_bytes": len(raw_gz),
        "raw_size_bytes": len(html_raw),
        "title": title,
        "metadata": metas,
        "extracted_text": body_text[:2000],
        "entities": _extract_entities(body_text),
        "collected_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }


def inspect_document(url, max_bytes=15728640):
    try:
        url = url_security.validate_url(url).url
    except url_security.UnsafeURL as exc:
        return {"ok": False, "error": str(exc)}
    cap = max(1024, min(15728640, int(max_bytes or 15728640)))

    with tempfile.TemporaryDirectory(prefix="forensics_") as tmpdir:
        parsed_path = urllib.parse.urlparse(url).path
        suffix = Path(parsed_path).suffix.lower()[:12] or ".bin"
        target_file = Path(tmpdir) / f"doc{suffix}"

        try:
            req = urllib.request.Request(
                url,
                headers={"User-Agent": "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0"},
            )
            with _DIRECT_OPENER.open(req, timeout=22) as resp:
                content_type = (resp.headers.get("Content-Type") or "").lower()
                raw = resp.read(cap)
            if not raw:
                return {"ok": False, "error": "Document vide."}
            target_file.write_bytes(raw)
        except Exception as exc:
            return {"ok": False, "error": f"Téléchargement impossible ({exc})"}

        # 1. ExifTool (-j)
        metadata = {}
        try:
            ex = subprocess.run(
                ["exiftool", "-j", str(target_file)],
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            if ex.stdout:
                arr = json.loads(ex.stdout)
                if isinstance(arr, list) and arr and isinstance(arr[0], dict):
                    raw_meta = arr[0]
                    for k in _USEFUL_META_KEYS:
                        if k in raw_meta and raw_meta[k] not in ("", None):
                            metadata[k] = raw_meta[k]
        except Exception:
            pass

        # 2. Extraction de texte (pdftotext pour PDF, Tesseract OCR pour images ou PDF scannés)
        extracted_text = ""
        is_pdf = suffix == ".pdf" or "pdf" in content_type or str(metadata.get("FileType", "")).upper() == "PDF"
        is_image = suffix in _IMAGE_EXTS or content_type.startswith("image/")

        if is_pdf:
            try:
                pt = subprocess.run(
                    ["pdftotext", str(target_file), "-"],
                    capture_output=True,
                    text=True,
                    timeout=18,
                    check=False,
                )
                extracted_text = (pt.stdout or "").strip()
            except Exception:
                extracted_text = ""

            # Fallback OCR sur les 2 premières pages si PDF scanné (peu de texte natif)
            if len(extracted_text) < 80:
                try:
                    prefix = str(Path(tmpdir) / "page")
                    subprocess.run(
                        ["pdftoppm", "-png", "-f", "1", "-l", "2", str(target_file), prefix],
                        capture_output=True,
                        timeout=18,
                        check=False,
                    )
                    ocr_chunks = []
                    for img in sorted(Path(tmpdir).glob("page-*.png"))[:2]:
                        oc = subprocess.run(
                            ["tesseract", str(img), "stdout", "-l", "fra+eng"],
                            capture_output=True,
                            text=True,
                            timeout=20,
                            check=False,
                        )
                        if oc.stdout:
                            ocr_chunks.append(oc.stdout.strip())
                    if ocr_chunks:
                        extracted_text = "\n\n".join(ocr_chunks)
                except Exception:
                    pass
        elif is_image:
            try:
                oc = subprocess.run(
                    ["tesseract", str(target_file), "stdout", "-l", "fra+eng"],
                    capture_output=True,
                    text=True,
                    timeout=20,
                    check=False,
                )
                extracted_text = (oc.stdout or "").strip()
            except Exception:
                extracted_text = ""

        extracted_text = extracted_text[:80000]
        entity_blob = json.dumps(metadata, ensure_ascii=False) + "\n" + extracted_text
        return {
            "ok": True,
            "size_bytes": len(raw),
            "metadata": metadata,
            "extracted_text": extracted_text,
            "entities": _extract_entities(entity_blob),
        }


def compute_avatar_dhash(url):
    """
    P4 — Calcule l'empreinte perceptuelle dHash 64-bit (gradient horizontal 9x8) d'un avatar.
    Téléchargement plafonné à 2 Mo via le tunnel VPN (timeout 8s).
    """
    try:
        u = url_security.validate_url(url).url
    except url_security.UnsafeURL as exc:
        return {"ok": False, "error": str(exc)}
    try:
        from PIL import Image
    except ImportError:
        return {"ok": False, "error": "Pillow indisponible dans osint-forensics."}

    try:
        req = urllib.request.Request(
            u,
            headers={"User-Agent": "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0"},
        )
        with _DIRECT_OPENER.open(req, timeout=8) as resp:
            raw = resp.read(2 * 1024 * 1024)
        if not raw:
            return {"ok": False, "error": "Image vide."}
        with Image.open(io.BytesIO(raw)) as img:
            w, h = img.size
            gray = img.convert("L").resize((9, 8))
            pixels = list(gray.getdata())
            bits = 0
            for y in range(8):
                row_off = y * 9
                for x in range(8):
                    if pixels[row_off + x] > pixels[row_off + x + 1]:
                        bits |= 1 << (y * 8 + x)
            return {"ok": True, "dhash": f"{bits:016x}", "width": w, "height": h}
    except Exception as exc:
        return {"ok": False, "error": f"Calcul dHash impossible ({exc})"}


class ForensicsHandler(BaseHTTPRequestHandler):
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
            self._send_json({"ok": True, "tools": ["exiftool", "pdftotext", "tesseract", "dhash"]})
            return
        self._send_json({"error": "Not found"}, status=404)

    def do_POST(self):
        body, status, error = self._read_json()
        if status:
            self._send_json({"ok": False, "error": error}, status=status)
            return
        if self.path == "/inspect":
            res = inspect_document(body.get("url", ""), max_bytes=body.get("max_bytes", 15728640))
            self._send_json(res)
            return
        if self.path == "/avatar-hash":
            res = compute_avatar_dhash(body.get("url", ""))
            self._send_json(res)
            return
        if self.path == "/inspect-local":
            # LOT 6 : inspection d'un snapshot SingleFile local (preuve d'intégrité)
            res = inspect_snapshot_local(body.get("path", ""))
            self._send_json(res)
            return
        self._send_json({"error": "Not found"}, status=404)

    def log_message(self, fmt, *args):
        print(f"[doc-forensics] {self.address_string()} - {fmt % args}", flush=True)


if __name__ == "__main__":
    def _handle_sigterm(signum, frame):
        print("[doc-forensics] Arrêt propre (SIGTERM).", flush=True)
        sys.exit(0)

    signal.signal(signal.SIGTERM, _handle_sigterm)
    signal.signal(signal.SIGINT, _handle_sigterm)

    server = ThreadingHTTPServer(("127.0.0.1", PORT), ForensicsHandler)
    print(f"[doc-forensics] Listening on 127.0.0.1:{PORT}", flush=True)
    server.serve_forever()
