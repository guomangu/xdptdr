#!/usr/bin/env python3
"""
Utilitaires de routage HTTP/REST, SSE et livraison d'actifs statiques (Lot 5).
100 % bibliothèque standard Python 3.11.
"""

import re
from pathlib import Path

import export_service
import sse_bus


_STATIC_MIME = {
    ".css": "text/css; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".html": "text/html; charset=utf-8",
    ".svg": "image/svg+xml",
    ".png": "image/png",
    ".json": "application/json; charset=utf-8",
}


def serve_static_asset(handler, raw_path: str, hub_dir: Path) -> bool:
    """Sert un fichier dans static/ en bloquant strictement toute traversée de répertoire."""
    if not raw_path.startswith("/static/"):
        return False
    static_root = (hub_dir / "static").resolve()
    rel = raw_path[len("/static/"):]
    if ".." in rel.split("/") or rel.startswith("/"):
        handler._send_json({"error": "Forbidden"}, status=403)
        return True
    target = (static_root / rel).resolve()
    try:
        target.relative_to(static_root)
    except ValueError:
        handler._send_json({"error": "Forbidden"}, status=403)
        return True
    if not target.is_file():
        handler._send_json({"error": "Not found"}, status=404)
        return True
    ctype = _STATIC_MIME.get(target.suffix.lower(), "application/octet-stream")
    handler._send_bytes(target.read_bytes(), ctype, status=200)
    return True


def handle_sse_stream(handler, inv_id: str, last_event_id_raw: str = "0") -> None:
    """Établit le flux Server-Sent Events GET /api/stream?inv_id=..."""
    try:
        last_id = int(last_event_id_raw or 0)
    except ValueError:
        last_id = 0
    handler.send_response(200)
    handler.send_header("Content-Type", "text/event-stream; charset=utf-8")
    handler.send_header("Cache-Control", "no-cache")
    handler.send_header("Connection", "keep-alive")
    handler.send_header("X-Accel-Buffering", "no")
    handler.end_headers()
    try:
        for chunk in sse_bus.BUS.iter_stream(inv_id, last_event_id=last_id):
            handler.wfile.write(chunk)
            handler.wfile.flush()
    except (BrokenPipeError, ConnectionResetError, OSError):
        pass


def dispatch_get(handler, parsed, qs) -> bool:
    """
    Plan d'amélioration §2.1 : délègue le routage GET au package `routes/`
    (montage des routeurs depuis `app.HubHandler`). Retourne True si traité.
    """
    from routes import dispatch_get as _dispatch
    return _dispatch(handler, parsed, qs)


def dispatch_post(handler, parsed, body) -> bool:
    """Idem pour POST (package `routes/`)."""
    from routes import dispatch_post as _dispatch
    return _dispatch(handler, parsed, body)


def _safe_send_json(handler, payload, status):
    try:
        handler._send_json(payload, status=status)
    except Exception:
        pass


def _log_http_error(method, path, exc):
    try:
        from app import log_activity
        log_activity("http", f"Erreur interne {method} {path} : {exc}", level="error")
    except Exception:
        try:
            print(f"[osint-hub] Erreur interne {method} {path} : {exc}", flush=True)
        except Exception:
            pass


def handle_get_safe(handler):
    """do_GET avec garde-fou global : AUCUNE erreur de route ne coupe la connexion
    sans réponse JSON 500 (sinon l'UI perdrait la recherche en cours)."""
    import urllib.parse
    try:
        parsed = urllib.parse.urlparse(handler.path)
        qs = urllib.parse.parse_qs(parsed.query)
        if dispatch_get(handler, parsed, qs):
            return
        _safe_send_json(handler, {"error": "Not found"}, 404)
    except (BrokenPipeError, ConnectionResetError):
        pass
    except Exception as exc:
        _log_http_error("GET", handler.path, exc)
        _safe_send_json(handler, {"ok": False, "error": f"Erreur interne : {exc}"}, 500)


def handle_post_safe(handler):
    """do_POST avec garde-fou global : réponse JSON 500 garantie à chaque requête POST."""
    import urllib.parse
    try:
        parsed = urllib.parse.urlparse(handler.path)
        body = handler._read_json_body()
        if dispatch_post(handler, parsed, body):
            return
        _safe_send_json(handler, {"error": "Not found"}, 404)
    except (BrokenPipeError, ConnectionResetError):
        pass
    except Exception as exc:
        _log_http_error("POST", handler.path, exc)
        _safe_send_json(handler, {"ok": False, "error": f"Erreur interne : {exc}"}, 500)


def handle_export_investigation(handler, inv_id: str, fmt: str, load_investigations_fn, vault_mod) -> None:
    """Exporte un dossier scellé au format JSON ou Markdown."""
    items = load_investigations_fn()
    found = next((i for i in items if i.get("id") == inv_id), None)
    if not found:
        handler._send_json({"ok": False, "error": "Dossier introuvable"}, status=404)
        return
    slug = re.sub(r"[^a-zA-Z0-9_-]+", "_", found.get("target", "osint"))[:40]
    if fmt == "json":
        raw = export_service.build_sealed_json_export(found, vault_mod)
        handler._send_bytes(
            raw,
            "application/json; charset=utf-8",
            extra_headers={"Content-Disposition": f'attachment; filename="osint_{slug}.json"'},
        )
    else:
        md = export_service.build_markdown_report(found, vault_mod).encode("utf-8")
        handler._send_bytes(
            md,
            "text/markdown; charset=utf-8",
            extra_headers={"Content-Disposition": f'attachment; filename="osint_{slug}.md"'},
        )
