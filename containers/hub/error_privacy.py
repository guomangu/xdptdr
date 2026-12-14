"""Safe, correlated error envelopes and diagnostics for Hub HTTP and MCP."""

import re
import sys
import uuid
from urllib.parse import urlsplit


GENERIC_INTERNAL_ERROR = "Une erreur interne est survenue."
GENERIC_MCP_ERROR = "Erreur interne."
_CORRELATION_RE = re.compile(r"^[a-f0-9]{16}$")
_SAFE_COMPONENTS = frozenset({"http", "mcp", "control", "investigations", "connectors", "vault"})
_SAFE_METHODS = frozenset({"GET", "POST", "MCP"})
_SAFE_ROUTE_GROUPS = frozenset({
    "api.investigations",
    "api.investigations.perform",
    "api.investigations.delete",
    "api.connectors.darkweb",
    "api.archive.snapshot",
    "api.vault.contact_reviews",
    "api.mcp",
    "api.mcp.resources_read",
    "api.mcp.tools_call",
    "api.control",
    "api.other",
    "other",
})
_SAFE_ERROR_KINDS = frozenset({
    "internal_error",
    "storage_unavailable",
    "tracking_unavailable",
    "investigation_failed",
    "purge_incomplete",
    "purge_result_invalid",
    "renderer_unavailable",
})
_SAFE_EXCEPTION_MARKERS = frozenset({
    "ContactReviewFailure",
    "PivotPlaybookFailure",
    "PurgeIncomplete",
    "PurgeResultInvalid",
    "RendererUnavailable",
    "StorageUnavailable",
    "TrackingUnavailable",
})


def new_correlation_id():
    """Return a non-input-derived opaque token suitable for a response and its log event."""
    return uuid.uuid4().hex[:16]


def safe_http_route_group(path):
    """Map a request path to a fixed route group without retaining IDs or query text."""
    try:
        clean_path = urlsplit(str(path or "")).path
    except ValueError:
        clean_path = ""
    if clean_path == "/api/investigate":
        return "api.investigations.perform"
    if clean_path == "/api/investigations/delete":
        return "api.investigations.delete"
    if clean_path == "/api/investigations" or clean_path.startswith("/api/investigations/"):
        return "api.investigations"
    if clean_path == "/api/darkweb/search":
        return "api.connectors.darkweb"
    if clean_path == "/api/archive/snapshot":
        return "api.archive.snapshot"
    if clean_path == "/api/contact-reviews":
        return "api.vault.contact_reviews"
    if clean_path == "/api/mcp":
        return "api.mcp"
    if clean_path.startswith("/api/v1/control/"):
        return "api.control"
    if clean_path.startswith("/api/"):
        return "api.other"
    return "other"


def _safe_exception_class(exc):
    if isinstance(exc, str):
        return exc if exc in _SAFE_EXCEPTION_MARKERS else "InternalError"
    name = type(exc).__name__
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,63}", name or ""):
        return "InternalError"
    return name


def log_internal_error(component, method, route_group, exc, correlation_id=None):
    """Emit one privacy-safe diagnostic event; fall back to stderr if Hub logging fails."""
    correlation_id = correlation_id if _CORRELATION_RE.fullmatch(str(correlation_id or "")) else new_correlation_id()
    component = component if component in _SAFE_COMPONENTS else "http"
    method = str(method or "").upper()
    method = method if method in _SAFE_METHODS else "OTHER"
    route_group = route_group if route_group in _SAFE_ROUTE_GROUPS else "other"
    exception_class = _safe_exception_class(exc)
    message = (
        f"Erreur interne; correlation_id={correlation_id}; method={method}; "
        f"route={route_group}; exception={exception_class}."
    )
    try:
        from app import log_activity
        log_activity(component, message, level="error")
    except Exception as logger_error:
        # Do not silently drop a diagnostic if the visible Hub activity logger fails.
        print(
            f"[osint-hub] {message} log_sink=stderr logger_exception={_safe_exception_class(logger_error)}",
            file=sys.stderr,
            flush=True,
        )
    return correlation_id


def http_error_payload(correlation_id, *, error_kind=None, error=GENERIC_INTERNAL_ERROR):
    """Build the stable HTTP internal-error shape without including diagnostic details."""
    payload = {
        "ok": False,
        "error": error if error == GENERIC_INTERNAL_ERROR else GENERIC_INTERNAL_ERROR,
        "correlation_id": correlation_id if _CORRELATION_RE.fullmatch(str(correlation_id or "")) else new_correlation_id(),
    }
    if error_kind in _SAFE_ERROR_KINDS:
        payload["error_kind"] = error_kind
    return payload


def report_http_error(component, method, route_group, exc, *, error_kind=None):
    """Log one safe failure and return its stable HTTP envelope."""
    correlation_id = log_internal_error(component, method, route_group, exc)
    return http_error_payload(correlation_id, error_kind=error_kind)


def mcp_error_data(correlation_id):
    """Return the JSON-RPC ``error.data`` extension carrying only a correlation token."""
    if not _CORRELATION_RE.fullmatch(str(correlation_id or "")):
        correlation_id = new_correlation_id()
    return {"correlation_id": correlation_id}
