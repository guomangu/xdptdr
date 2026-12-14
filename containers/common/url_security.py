"""Strict URL validation and DNS-pinned HTTP clients shared by services.

This module deliberately fails closed when hostname resolution is unavailable or
returns any non-public address. Connections use the validated IP addresses while
retaining the original hostname for the HTTP Host header and TLS verification.
"""

from __future__ import annotations

import http.client
import ipaddress
import select
import socket
import ssl
import threading
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class UnsafeURL(ValueError):
    """The input URL is not safe for an outbound request."""


@dataclass(frozen=True)
class ValidatedURL:
    url: str
    scheme: str
    host: str
    port: int
    addresses: tuple[str, ...]
    is_onion: bool = False


def _is_public_address(raw: str) -> bool:
    try:
        address = ipaddress.ip_address(raw.split("%", 1)[0])
    except ValueError:
        return False
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        address = address.ipv4_mapped
    return bool(
        address.is_global
        and not address.is_loopback
        and not address.is_private
        and not address.is_link_local
        and not address.is_multicast
        and not address.is_reserved
        and not address.is_unspecified
    )


def resolve_public_host(host: str, port: int, *, allow_onion: bool = False) -> tuple[str, ...]:
    """Resolve a host and reject it unless every result is a public address."""
    clean_host = str(host or "").rstrip(".").lower()
    if not clean_host or "%" in clean_host:
        raise UnsafeURL("Hôte invalide.")
    if clean_host == "localhost" or clean_host.endswith((".localhost", ".local", ".internal", ".home.arpa")):
        raise UnsafeURL("Les hôtes locaux ou internes sont interdits.")
    if clean_host.endswith(".onion"):
        if allow_onion and len(clean_host) == 62 and all(c in "abcdefghijklmnopqrstuvwxyz234567" for c in clean_host[:-6]):
            return ()  # Résolution distante uniquement, par le proxy Tor.
        raise UnsafeURL("Les domaines .onion ne sont autorisés qu’avec le transport Tor.")

    try:
        literal = ipaddress.ip_address(clean_host)
    except ValueError:
        literal = None
    if literal is not None:
        if not _is_public_address(str(literal)):
            raise UnsafeURL("Les adresses IP non publiques sont interdites.")
        return (str(literal),)

    try:
        records = socket.getaddrinfo(clean_host, port, type=socket.SOCK_STREAM, proto=socket.IPPROTO_TCP)
    except (OSError, UnicodeError) as exc:
        raise UnsafeURL("Le nom d’hôte n’a pas pu être résolu de façon sûre.") from exc
    addresses = tuple(dict.fromkeys(str(row[4][0]).split("%", 1)[0] for row in records))
    if not addresses or any(not _is_public_address(address) for address in addresses):
        raise UnsafeURL("L’hôte résout vers une adresse non publique.")
    return addresses


def validate_url(raw_url: str, *, allow_onion: bool = False) -> ValidatedURL:
    """Parse an absolute HTTP(S) URL and resolve/pin only public destinations."""
    raw = str(raw_url or "").strip()
    if not raw or len(raw) > 8192 or any(ord(char) < 0x20 or char.isspace() for char in raw):
        raise UnsafeURL("URL vide, trop longue ou contenant des caractères interdits.")
    if "\\" in raw:
        raise UnsafeURL("Les barres obliques inverses sont interdites dans l’URL.")
    try:
        parts = urllib.parse.urlsplit(raw)
        port = parts.port
    except ValueError as exc:
        raise UnsafeURL("URL invalide.") from exc
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https"):
        raise UnsafeURL("Seules les URL HTTP et HTTPS sont autorisées.")
    if not parts.netloc or parts.username is not None or parts.password is not None:
        raise UnsafeURL("L’URL doit avoir un hôte sans identifiants.")
    try:
        host = (parts.hostname or "").encode("idna").decode("ascii").lower().rstrip(".")
    except UnicodeError as exc:
        raise UnsafeURL("Nom d’hôte invalide.") from exc
    if not host or port == 0 or (port is not None and not 1 <= port <= 65535):
        raise UnsafeURL("Hôte ou port invalide.")
    effective_port = port or (443 if scheme == "https" else 80)
    is_onion = host.endswith(".onion")
    addresses = resolve_public_host(host, effective_port, allow_onion=allow_onion)

    host_part = f"[{host}]" if ":" in host else host
    default_port = 443 if scheme == "https" else 80
    netloc = host_part if effective_port == default_port else f"{host_part}:{effective_port}"
    normalized = urllib.parse.urlunsplit((scheme, netloc, parts.path or "/", parts.query, ""))
    return ValidatedURL(normalized, scheme, host, effective_port, addresses, is_onion)


def validate_web_target(raw_url: str) -> ValidatedURL:
    """Accept a bare DNS name where the legacy web-check API allowed one."""
    raw = str(raw_url or "").strip()
    if not raw:
        raise UnsafeURL("URL ou domaine requis.")
    if "://" not in raw:
        raw = "https://" + raw
    return validate_url(raw)


def _connect_pinned(host: str, port: int, addresses: tuple[str, ...], timeout, source_address=None):
    errors = []
    for address in addresses:
        try:
            return socket.create_connection((address, port), timeout=timeout, source_address=source_address)
        except OSError as exc:
            errors.append(exc)
    if errors:
        raise errors[-1]
    raise UnsafeURL(f"Aucune adresse sûre disponible pour {host}.")


def connect_public_host(host: str, port: int, timeout=10.0):
    """Connect to a freshly validated public host without a second DNS lookup."""
    addresses = resolve_public_host(host, int(port))
    return _connect_pinned(host, int(port), addresses, timeout)


class _PinnedHTTPConnection(http.client.HTTPConnection):
    def __init__(self, host, *, addresses, **kwargs):
        super().__init__(host, **kwargs)
        self._validated_addresses = addresses

    def connect(self):
        self.sock = _connect_pinned(self.host, self.port, self._validated_addresses, self.timeout, self.source_address)


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, host, *, addresses, **kwargs):
        super().__init__(host, **kwargs)
        self._validated_addresses = addresses

    def connect(self):
        raw = _connect_pinned(self.host, self.port, self._validated_addresses, self.timeout, self.source_address)
        server_hostname = self.host
        if self._tunnel_host:
            self.sock = raw
            self._tunnel()
            server_hostname = self._tunnel_host
        self.sock = self._context.wrap_socket(raw, server_hostname=server_hostname)


class _SafeHTTPHandler(urllib.request.HTTPHandler):
    def http_open(self, request):
        target = validate_url(request.full_url)
        addresses = target.addresses
        return self.do_open(lambda host, **kwargs: _PinnedHTTPConnection(host, addresses=addresses, **kwargs), request)


class _SafeHTTPSHandler(urllib.request.HTTPSHandler):
    def https_open(self, request):
        target = validate_url(request.full_url)
        addresses = target.addresses
        return self.do_open(
            lambda host, **kwargs: _PinnedHTTPSConnection(host, addresses=addresses, context=self._context, **kwargs),
            request,
        )


def build_safe_opener(*handlers):
    """Build an HTTP(S)-only opener with URL validation before every redirect."""
    redirect_observers = []
    extra_handlers = []
    for handler in handlers:
        if isinstance(handler, urllib.request.HTTPRedirectHandler):
            redirect_observers.append(handler)
        else:
            extra_handlers.append(handler)

    safe_redirect = urllib.request.HTTPRedirectHandler()

    def redirect_request(req, fp, code, msg, response_headers, newurl):
        try:
            safe_url = validate_url(newurl).url
        except UnsafeURL as exc:
            raise urllib.error.URLError("Redirection vers une destination refusée.") from exc
        for observer in redirect_observers:
            observed = observer.redirect_request(req, fp, code, msg, response_headers, safe_url)
            if observed is not None:
                return observed
        return urllib.request.HTTPRedirectHandler.redirect_request(
            safe_redirect, req, fp, code, msg, response_headers, safe_url
        )

    # An exact HTTPRedirectHandler instance suppresses urllib's permissive default.
    safe_redirect.redirect_request = redirect_request

    def reject_non_http(request):
        raise urllib.error.URLError("Seules les URL HTTP(S) sont autorisées.")

    blocked_ftp = urllib.request.FTPHandler()
    blocked_ftp.ftp_open = reject_non_http
    blocked_file = urllib.request.FileHandler()
    blocked_file.file_open = reject_non_http
    blocked_data = urllib.request.DataHandler()
    blocked_data.data_open = reject_non_http
    blocked_unknown = urllib.request.UnknownHandler()
    blocked_unknown.unknown_open = reject_non_http

    return urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        _SafeHTTPHandler(),
        _SafeHTTPSHandler(context=ssl.create_default_context()),
        safe_redirect,
        blocked_ftp,
        blocked_file,
        blocked_data,
        blocked_unknown,
        *extra_handlers,
    )


def _connect_socks5(host: str, port: int, proxy_host: str, proxy_port: int, timeout=15.0):
    """Use Tor SOCKS5 remote DNS for an explicitly allowed v3 onion host."""
    try:
        proxy_ip = ipaddress.ip_address(str(proxy_host))
    except ValueError as exc:
        raise UnsafeURL("Le proxy Tor doit être configuré sur une adresse IP locale.") from exc
    if not proxy_ip.is_loopback or not 1 <= int(proxy_port) <= 65535:
        raise UnsafeURL("Le proxy Tor doit être un service loopback valide.")
    sock = socket.create_connection((proxy_host, int(proxy_port)), timeout=timeout)
    try:
        def recv_exact(size):
            data = bytearray()
            while len(data) < size:
                chunk = sock.recv(size - len(data))
                if not chunk:
                    raise OSError("Réponse SOCKS5 tronquée.")
                data.extend(chunk)
            return bytes(data)

        sock.sendall(b"\x05\x01\x00")
        if recv_exact(2) != b"\x05\x00":
            raise OSError("Négociation SOCKS5 refusée.")
        domain = host.encode("ascii")
        if len(domain) > 255:
            raise UnsafeURL("Nom .onion trop long.")
        sock.sendall(b"\x05\x01\x00\x03" + bytes((len(domain),)) + domain + int(port).to_bytes(2, "big"))
        reply = recv_exact(4)
        if len(reply) != 4 or reply[:2] != b"\x05\x00":
            raise OSError("Connexion Tor SOCKS5 refusée.")
        atyp = reply[3]
        if atyp == 1:
            recv_exact(4)
        elif atyp == 4:
            recv_exact(16)
        elif atyp == 3:
            size = recv_exact(1)
            recv_exact(size[0])
        else:
            raise OSError("Réponse SOCKS5 invalide.")
        recv_exact(2)
        return sock
    except Exception:
        sock.close()
        raise


class _FilteredProxyServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class _FilteredProxyHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "SafeFetchProxy"
    sys_version = ""
    max_request_bytes = 4 * 1024 * 1024
    max_response_bytes = 25 * 1024 * 1024

    def log_message(self, fmt, *args):
        pass

    def _deny(self, status=403, message="Destination refusée."):
        self.close_connection = True
        body = message.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        try:
            self.wfile.write(body)
        except OSError:
            pass

    def _target_socket(self, target: ValidatedURL):
        if target.is_onion:
            return _connect_socks5(
                target.host, target.port,
                self.server.tor_host, self.server.tor_port,
            )
        return _connect_pinned(target.host, target.port, target.addresses, 15.0)

    def do_CONNECT(self):
        authority = str(self.path or "")
        try:
            target = validate_url("https://" + authority + "/", allow_onion=self.server.allow_onion)
            upstream = self._target_socket(target)
        except Exception:
            self._deny(403)
            return
        self.send_response(200, "Connection established")
        self.send_header("Proxy-Agent", "SafeFetchProxy")
        self.end_headers()
        self.close_connection = True
        try:
            self._tunnel(upstream)
        finally:
            upstream.close()

    def _tunnel(self, upstream):
        peers = (self.connection, upstream)
        while True:
            readable, _, exceptional = select.select(peers, (), peers, 30.0)
            if exceptional or not readable:
                return
            for source in readable:
                target = upstream if source is self.connection else self.connection
                try:
                    chunk = source.recv(65536)
                except OSError:
                    return
                if not chunk:
                    return
                try:
                    target.sendall(chunk)
                except OSError:
                    return

    def _forward_http(self):
        if self.headers.get("Transfer-Encoding"):
            self._deny(400, "Transfer-Encoding non pris en charge.")
            return
        raw_length = self.headers.get("Content-Length", "0")
        if not raw_length.isascii() or not raw_length.isdecimal() or len(raw_length) > 10:
            self._deny(400, "Content-Length invalide.")
            return
        length = int(raw_length)
        if length > self.max_request_bytes:
            self._deny(413, "Corps trop volumineux.")
            return
        try:
            target = validate_url(self.path, allow_onion=self.server.allow_onion)
            body = self.rfile.read(length) if length else b""
            if len(body) != length:
                self._deny(400, "Corps incomplet.")
                return
            upstream = self._target_socket(target)
        except Exception:
            self._deny(403)
            return

        path = urllib.parse.urlsplit(target.url)
        request_target = urllib.parse.urlunsplit(("", "", path.path or "/", path.query, ""))
        headers = []
        connection_named_headers = {
            token.strip().lower()
            for value in (self.headers.get_all("Connection", []) or [])
            for token in value.split(",")
            if token.strip()
        }
        seen_host = False
        for key, value in self.headers.items():
            low = key.lower()
            if low in connection_named_headers or low in (
                "proxy-connection", "proxy-authorization", "proxy-authenticate",
                "connection", "keep-alive", "transfer-encoding", "host",
                "content-length", "te", "trailer", "upgrade", "expect",
            ):
                continue
            headers.append(f"{key}: {value}\r\n".encode("iso-8859-1", errors="replace"))
        host_value = path.netloc
        try:
            upstream.sendall(f"{self.command} {request_target} HTTP/1.1\r\n".encode("ascii"))
            upstream.sendall(f"Host: {host_value}\r\nConnection: close\r\n".encode("ascii"))
            if body:
                upstream.sendall(f"Content-Length: {len(body)}\r\n".encode("ascii"))
            for header in headers:
                upstream.sendall(header)
            upstream.sendall(b"\r\n")
            if body:
                upstream.sendall(body)
            self.close_connection = True
            remaining = self.max_response_bytes
            while remaining > 0:
                chunk = upstream.recv(min(65536, remaining))
                if not chunk:
                    break
                self.connection.sendall(chunk)
                remaining -= len(chunk)
        except OSError:
            pass
        finally:
            upstream.close()

    do_GET = _forward_http
    do_HEAD = _forward_http
    do_POST = _forward_http
    do_PUT = _forward_http
    do_PATCH = _forward_http
    do_DELETE = _forward_http
    do_OPTIONS = _forward_http


class FilteringProxy:
    """Context manager for a URL-filtering proxy.

    By default the proxy binds to an ephemeral loopback port. Callers that need
    a stable endpoint may select a bind address and port explicitly.
    """

    def __init__(
        self,
        *,
        allow_onion=False,
        tor_host="127.0.0.1",
        tor_port=9050,
        bind_host="127.0.0.1",
        bind_port=0,
    ):
        bind_host = str(bind_host).strip()
        if not bind_host:
            raise ValueError("L’adresse d’écoute du proxy ne peut pas être vide.")
        raw_bind_port = str(bind_port)
        if isinstance(bind_port, bool) or not raw_bind_port.isascii() or not raw_bind_port.isdecimal():
            raise ValueError("Le port d’écoute du proxy doit être un entier entre 0 et 65535.")
        bind_port = int(raw_bind_port)
        if not 0 <= bind_port <= 65535:
            raise ValueError("Le port d’écoute du proxy doit être un entier entre 0 et 65535.")

        self.server = _FilteredProxyServer((bind_host, bind_port), _FilteredProxyHandler)
        self.server.allow_onion = bool(allow_onion)
        self.server.tor_host = str(tor_host)
        self.server.tor_port = int(tor_port)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True, name="url-filter-proxy")
        self._started = False
        self._closed = False

    @property
    def host(self):
        return str(self.server.server_address[0])

    @property
    def port(self):
        return int(self.server.server_address[1])

    @property
    def url(self):
        host = self.host
        if ":" in host and not host.startswith("["):
            host = f"[{host}]"
        return f"http://{host}:{self.port}"

    def start(self):
        if self._closed:
            raise RuntimeError("Le proxy filtrant est déjà fermé.")
        if self._started:
            return self
        try:
            self.thread.start()
        except BaseException:
            try:
                self.close()
            except Exception:
                pass
            raise
        self._started = True
        return self

    def close(self):
        if self._closed:
            return
        self._closed = True
        try:
            if self._started:
                self.server.shutdown()
        finally:
            self.server.server_close()
            if self.thread.ident is not None:
                self.thread.join()

    def __enter__(self):
        return self.start()

    def __exit__(self, exc_type, exc, tb):
        self.close()
