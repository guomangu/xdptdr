#!/usr/bin/env python3
"""
Utilitaires de routage HTTP/REST, SSE et livraison d'actifs statiques (Lot 5).
100 % bibliothèque standard Python 3.11.
"""

import re
import os
import hmac
import ipaddress
from pathlib import Path
import urllib.parse

import export_service
import sse_bus
import error_privacy


_STATIC_MIME = {
    ".css": "text/css; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".html": "text/html; charset=utf-8",
    ".svg": "image/svg+xml",
    ".png": "image/png",
    ".json": "application/json; charset=utf-8",
}

MAX_JSON_BODY_BYTES = 2 * 1024 * 1024


class RequestBodyError(ValueError):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status


def _origin_tuple(value):
    """Return a canonical HTTP(S) origin, rejecting credentials and paths."""
    try:
        parts = urllib.parse.urlsplit(str(value or ""))
        port = parts.port
    except ValueError:
        return None
    if parts.scheme.lower() not in ("http", "https") or not parts.hostname:
        return None
    if parts.username is not None or parts.password is not None or parts.path not in ("", "/") or parts.query or parts.fragment:
        return None
    try:
        hostname = parts.hostname.encode("idna").decode("ascii").lower().rstrip(".")
    except UnicodeError:
        return None
    effective_port = port if port is not None else (443 if parts.scheme.lower() == "https" else 80)
    if not 1 <= effective_port <= 65535:
        return None
    return parts.scheme.lower(), hostname, effective_port


def _allowed_origins():
    """Use explicit configured origins; defaults match the local-only stack."""
    raw = os.environ.get("HUB_ALLOWED_ORIGINS", "").strip()
    if raw:
        return {value for value in (_origin_tuple(item.strip()) for item in raw.split(",")) if value}
    try:
        port = int(os.environ.get("HUB_PORT", "8090"))
    except ValueError:
        port = 8090
    port_suffix = f":{port}"
    defaults = (
        f"http://localhost{port_suffix}",
        f"http://127.0.0.1{port_suffix}",
        f"http://[::1]{port_suffix}",
    )
    return {value for value in (_origin_tuple(item) for item in defaults) if value}


def request_origin_allowed(handler):
    """Accept only an explicit local/configured Origin or Referer origin.

    Host is intentionally not an allowlist input: a hostile DNS-rebinding Host
    header must not make its own Origin trusted.
    """
    return _request_trusted_origin(handler) is not None


def _request_trusted_origin(handler):
    origin = handler.headers.get("Origin")
    if origin is not None:
        candidate = origin.strip()
    else:
        referer = handler.headers.get("Referer")
        try:
            parts = urllib.parse.urlsplit(referer) if referer else None
            candidate = parts.scheme + "://" + parts.netloc if parts else ""
        except ValueError:
            candidate = ""
    parsed = _origin_tuple(candidate)
    return parsed if parsed is not None and parsed in _allowed_origins() else None


def request_host_allowed(handler):
    """Reject Host values outside the same explicit host allowlist."""
    raw_host = str(handler.headers.get("Host", "")).strip()
    if not raw_host or any(ch.isspace() for ch in raw_host):
        return False
    try:
        parts = urllib.parse.urlsplit("//" + raw_host)
        port = parts.port
    except ValueError:
        return False
    if not parts.hostname or parts.username is not None or parts.password is not None or parts.path:
        return False
    try:
        hostname = parts.hostname.encode("idna").decode("ascii").lower().rstrip(".")
    except UnicodeError:
        return False
    configured = _allowed_origins()
    allowed_ports = {allowed_port for _, allowed_host, allowed_port in configured if allowed_host == hostname}
    if not allowed_ports:
        return False
    if port is not None:
        return port in allowed_ports
    trusted_origin = _request_trusted_origin(handler)
    if not trusted_origin or trusted_origin[1] != hostname:
        return False
    default_port = 443 if trusted_origin[0] == "https" else 80
    return trusted_origin[2] == default_port and default_port in allowed_ports


def request_host_matches_origin(handler):
    trusted_origin = _request_trusted_origin(handler)
    if trusted_origin is None:
        return False
    raw_host = str(handler.headers.get("Host", "")).strip()
    try:
        parts = urllib.parse.urlsplit("//" + raw_host)
        port = parts.port
        hostname = parts.hostname.encode("idna").decode("ascii").lower().rstrip(".")
    except (AttributeError, UnicodeError, ValueError):
        return False
    if hostname != trusted_origin[1]:
        return False
    request_port = port or (443 if trusted_origin[0] == "https" else 80)
    return request_port == trusted_origin[2]


def validate_request_host(handler):
    if not request_host_allowed(handler):
        raise RequestBodyError(403, "Host absent ou non autorisé.")


def validate_read_request(handler, path):
    """Protect API reads from cross-site probing and hostile Host rebinding."""
    validate_request_host(handler)
    if str(path).startswith("/api/v1/control/"):
        _validate_control_request_auth(handler, "GET", str(path))
    elif str(path).startswith("/api/"):
        if not request_origin_allowed(handler) or not request_host_matches_origin(handler):
            raise RequestBodyError(403, "Origine de lecture absente ou non autorisée.")


def _control_scope_for_request(method, path):
    """Return the minimum scope required before reading a control request body."""
    method = str(method).upper()
    path = str(path).partition("?")[0]
    if method == "GET":
        if path == "/api/v1/control/agents/tokens":
            return "admin_opsec"
        if path in {
            "/api/v1/control/investigations", "/api/v1/control/connectors",
            "/api/v1/control/system/health", "/api/v1/control/ui/state",
            "/api/v1/control/approvals",
        } or re.fullmatch(r"/api/v1/control/jobs/[^/]+", path) or re.fullmatch(r"/api/v1/control/vault/[^/]+/state", path):
            return "read_only"
        return "read_only"  # Unknown control paths still require an authenticated principal.
    if method != "POST":
        return None
    if path == "/api/v1/control/investigations" or path == "/api/v1/control/jobs/run":
        return "analyst"
    if re.fullmatch(r"/api/v1/control/investigations/[^/]+/(activate|export)", path):
        return "analyst"
    if re.fullmatch(r"/api/v1/control/jobs/[^/]+/cancel", path):
        return "analyst"
    if re.fullmatch(r"/api/v1/control/vault/[^/]+/(entities|pivot|correlate)", path):
        return "analyst"
    if path in {"/api/v1/control/ui/command", "/api/v1/control/ui/ack"}:
        return "ui_pilot"
    if path in {
        "/api/v1/control/investigations/delete", "/api/v1/control/opsec/rotate-tor",
        "/api/v1/control/opsec/policy", "/api/v1/control/agents/tokens",
        "/api/v1/control/agents/tokens/revoke",
    } or re.fullmatch(r"/api/v1/control/investigations/[^/]+/delete", path):
        return "admin_opsec"
    return "read_only"


def _validate_control_request_auth(handler, method, path):
    scope = _control_scope_for_request(method, path)
    if scope is None:
        raise RequestBodyError(405, "Méthode non autorisée.")
    try:
        from control_service import authorize
        result = authorize(handler.headers, scope)
    except Exception:
        result = {"ok": False}
    if not result.get("ok") or not result.get("token_id"):
        raise RequestBodyError(403, "Token agent absent, invalide ou scope insuffisant.")


def _validate_socmint_callback_auth(handler):
    """Authenticate the loopback SOCMINT capability before reading its body."""
    try:
        peer = ipaddress.ip_address(handler.client_address[0])
        if isinstance(peer, ipaddress.IPv6Address) and peer.ipv4_mapped:
            peer = peer.ipv4_mapped
    except (ValueError, IndexError, TypeError):
        peer = None
    try:
        from app import SOCMINT_CALLBACK_TOKEN
        expected = str(SOCMINT_CALLBACK_TOKEN)
    except Exception:
        expected = ""
    supplied = str(handler.headers.get("X-SOCMINT-Callback-Token", ""))
    if not peer or not peer.is_loopback or not expected or not hmac.compare_digest(supplied, expected):
        raise RequestBodyError(403, "Callback SOCMINT non autorisé.")


def validate_post_request(handler, *, allow_socmint_callback=False):
    """Validate media type, origin and size before reading a POST body."""
    validate_request_host(handler)
    content_type = handler.headers.get("Content-Type", "")
    if content_type.split(";", 1)[0].strip().lower() != "application/json":
        raise RequestBodyError(415, "Content-Type application/json requis.")

    path = handler.path.partition("?")[0]
    is_control_api = path.startswith("/api/v1/control/")
    is_socmint_callback = allow_socmint_callback and path == "/api/socmint/callback"
    is_mcp = path == "/api/mcp"
    if is_control_api:
        _validate_control_request_auth(handler, "POST", path)
    elif is_socmint_callback:
        _validate_socmint_callback_auth(handler)
    elif is_mcp:
        # MCP authorization depends on the JSON-RPC method and (for tools/call)
        # tool name, so the dispatcher validates Origin or token scope after this
        # bounded JSON body has been parsed. Host is still checked above.
        pass
    else:
        if not request_origin_allowed(handler) or not request_host_matches_origin(handler):
            raise RequestBodyError(403, "Origine de requête absente ou non autorisée.")

    if handler.headers.get("Transfer-Encoding"):
        raise RequestBodyError(400, "Transfer-Encoding non pris en charge.")
    raw_length = handler.headers.get("Content-Length")
    if raw_length is None:
        raise RequestBodyError(411, "Content-Length requis.")
    if not raw_length.isascii() or not raw_length.isdecimal():
        raise RequestBodyError(400, "Content-Length invalide.")
    if len(raw_length) > 10:
        raise RequestBodyError(413, "Corps JSON trop volumineux.")
    length = int(raw_length)
    if length > MAX_JSON_BODY_BYTES:
        raise RequestBodyError(413, "Corps JSON trop volumineux.")
    return length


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


def _log_http_error(method, path, exc, correlation_id=None):
    route_group = error_privacy.safe_http_route_group(path)
    component = "mcp" if route_group == "api.mcp" else "http"
    return error_privacy.log_internal_error(component, method, route_group, exc, correlation_id)


def handle_get_safe(handler):
    """do_GET avec garde-fou global : AUCUNE erreur de route ne coupe la connexion
    sans réponse JSON 500 (sinon l'UI perdrait la recherche en cours)."""
    import urllib.parse
    parsed = None
    try:
        parsed = urllib.parse.urlparse(handler.path)
        qs = urllib.parse.parse_qs(parsed.query)
        validate_read_request(handler, parsed.path)
        if dispatch_get(handler, parsed, qs):
            return
        _safe_send_json(handler, {"error": "Not found"}, 404)
    except (BrokenPipeError, ConnectionResetError):
        pass
    except RequestBodyError as exc:
        if exc.status < 500:
            _safe_send_json(handler, {"ok": False, "error": str(exc)}, exc.status)
        else:
            correlation_id = _log_http_error("GET", parsed.path if parsed else handler.path, exc)
            _safe_send_json(
                handler,
                error_privacy.http_error_payload(correlation_id, error_kind="internal_error"),
                500,
            )
    except Exception as exc:
        correlation_id = _log_http_error("GET", parsed.path if parsed else handler.path, exc)
        _safe_send_json(
            handler,
            error_privacy.http_error_payload(correlation_id, error_kind="internal_error"),
            500,
        )


def handle_post_safe(handler):
    """do_POST avec garde-fou global : réponse JSON 500 garantie à chaque requête POST."""
    import urllib.parse
    parsed = None
    body = None
    try:
        parsed = urllib.parse.urlparse(handler.path)
        body = handler._read_json_body()
        if body is None:
            return
        if dispatch_post(handler, parsed, body):
            return
        _safe_send_json(handler, {"error": "Not found"}, 404)
    except (BrokenPipeError, ConnectionResetError):
        pass
    except RequestBodyError as exc:
        if exc.status < 500:
            _safe_send_json(handler, {"ok": False, "error": str(exc)}, exc.status)
        else:
            correlation_id = _log_http_error("POST", parsed.path if parsed else handler.path, exc)
            _safe_send_json(
                handler,
                error_privacy.http_error_payload(correlation_id, error_kind="internal_error"),
                500,
            )
    except Exception as exc:
        route = parsed.path if parsed else handler.path
        correlation_id = _log_http_error("POST", route, exc)
        if error_privacy.safe_http_route_group(route) == "api.mcp":
            request_id = body.get("id") if isinstance(body, dict) else None
            payload = {
                "jsonrpc": "2.0",
                "id": request_id,
                "error": {
                    "code": -32603,
                    "message": error_privacy.GENERIC_MCP_ERROR,
                    "data": error_privacy.mcp_error_data(correlation_id),
                },
            }
            # MCP transports JSON-RPC errors in the response body; keep its
            # established HTTP 200 envelope while retaining JSON-RPC -32603.
            _safe_send_json(handler, payload, 200)
        else:
            _safe_send_json(
                handler,
                error_privacy.http_error_payload(correlation_id, error_kind="internal_error"),
                500,
            )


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
