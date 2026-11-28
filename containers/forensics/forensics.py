#!/usr/bin/env python3
"""
Micro-service Document Forensics (127.0.0.1:8093) — ExifTool + Poppler (pdftotext) + Tesseract OCR.
Télécharge le document via le tunnel VPN (plafonné à 15 Mo), extrait métadonnées/EXIF/GPS + texte + entités,
puis nettoie immédiatement le fichier temporaire.
100 % bibliothèque standard Python 3.11.
"""

import io
import json
import os
import re
import signal
import subprocess
import sys
import tempfile
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

PORT = int(os.environ.get("FORENSICS_PORT", "8093"))
_DIRECT_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))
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


def inspect_document(url, max_bytes=15728640):
    url = (url or "").strip()
    if not url.startswith(("http://", "https://")):
        return {"ok": False, "error": "URL invalide (http:// ou https:// requis)."}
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
    u = (url or "").strip()
    if not u.startswith(("http://", "https://")):
        return {"ok": False, "error": "URL d'avatar invalide."}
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
        length = int(self.headers.get("Content-Length", "0"))
        if length <= 0:
            return {}
        try:
            return json.loads(self.rfile.read(length).decode("utf-8", errors="replace"))
        except json.JSONDecodeError:
            return {}

    def do_GET(self):
        if self.path == "/health":
            self._send_json({"ok": True, "tools": ["exiftool", "pdftotext", "tesseract", "dhash"]})
            return
        self._send_json({"error": "Not found"}, status=404)

    def do_POST(self):
        body = self._read_json()
        if self.path == "/inspect":
            res = inspect_document(body.get("url", ""), max_bytes=body.get("max_bytes", 15728640))
            self._send_json(res)
            return
        if self.path == "/avatar-hash":
            res = compute_avatar_dhash(body.get("url", ""))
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
