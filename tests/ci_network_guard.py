"""Loopback-only and temporary-SQLite guards used by the synthetic CI runner."""

from contextlib import ExitStack, contextmanager
import ipaddress
import os
from pathlib import Path
import socket
import sqlite3
from unittest import mock


class ExternalNetworkBlocked(RuntimeError):
    """Raised before a test can resolve or connect to a non-loopback host."""


class RuntimeDatabaseBlocked(RuntimeError):
    """Raised before a test can open a SQLite database outside its temp root."""


def _host_from_address(address):
    if isinstance(address, (tuple, list)):
        if not address:
            return None
        return address[0]
    return address


def assert_loopback_address(address):
    """Reject non-loopback destinations, including unresolved hostnames."""
    host = _host_from_address(address)
    if isinstance(host, bytes):
        host = host.decode("ascii", errors="strict")
    if host is None:
        raise ExternalNetworkBlocked("network destination is missing")

    normalized = str(host).strip().lower().rstrip(".")
    if normalized == "localhost":
        return

    ip_text = normalized.strip("[]")
    if "%" in ip_text:
        ip_text = ip_text.split("%", 1)[0]
    try:
        ip = ipaddress.ip_address(ip_text)
    except ValueError as exc:
        raise ExternalNetworkBlocked(
            f"external hostname resolution blocked by synthetic CI guard: {host!r}"
        ) from exc

    if ip.is_loopback or (getattr(ip, "ipv4_mapped", None) and ip.ipv4_mapped.is_loopback):
        return
    raise ExternalNetworkBlocked(
        f"non-loopback network destination blocked by synthetic CI guard: {host!r}"
    )


@contextmanager
def loopback_network_only():
    """Patch Python's common DNS/socket entry points to allow loopback only."""
    original_getaddrinfo = socket.getaddrinfo
    original_gethostbyname = socket.gethostbyname
    original_gethostbyname_ex = socket.gethostbyname_ex
    original_gethostbyaddr = socket.gethostbyaddr
    original_connect = socket.socket.connect
    original_connect_ex = socket.socket.connect_ex
    original_bind = socket.socket.bind
    original_sendto = socket.socket.sendto
    original_sendmsg = socket.socket.sendmsg
    original_create_connection = socket.create_connection

    def guarded_getaddrinfo(host, port, family=0, type=0, proto=0, flags=0):
        # A passive wildcard lookup is useful for local test servers. Any later
        # connection to the wildcard result is still rejected by connect().
        if host is not None or not (flags & socket.AI_PASSIVE):
            assert_loopback_address(host)
        return original_getaddrinfo(host, port, family, type, proto, flags)

    def guarded_gethostbyname(host):
        assert_loopback_address(host)
        return original_gethostbyname(host)

    def guarded_gethostbyname_ex(host):
        assert_loopback_address(host)
        return original_gethostbyname_ex(host)

    def guarded_gethostbyaddr(host):
        assert_loopback_address(host)
        return original_gethostbyaddr(host)

    def guarded_connect(sock, address):
        if sock.family != socket.AF_UNIX:
            assert_loopback_address(address)
        return original_connect(sock, address)

    def guarded_connect_ex(sock, address):
        if sock.family != socket.AF_UNIX:
            assert_loopback_address(address)
        return original_connect_ex(sock, address)

    def guarded_bind(sock, address):
        if sock.family != socket.AF_UNIX:
            assert_loopback_address(address)
        return original_bind(sock, address)

    def guarded_sendto(sock, data, *args):
        address = args[-1] if args else None
        if address is not None and sock.family != socket.AF_UNIX:
            assert_loopback_address(address)
        return original_sendto(sock, data, *args)

    def guarded_sendmsg(sock, buffers, ancdata=(), flags=0, address=None):
        if address is not None and sock.family != socket.AF_UNIX:
            assert_loopback_address(address)
        return original_sendmsg(sock, buffers, ancdata, flags, address)

    def guarded_create_connection(address, *args, **kwargs):
        assert_loopback_address(address)
        return original_create_connection(address, *args, **kwargs)

    with ExitStack() as stack:
        stack.enter_context(mock.patch.object(socket, "getaddrinfo", guarded_getaddrinfo))
        stack.enter_context(mock.patch.object(socket, "gethostbyname", guarded_gethostbyname))
        stack.enter_context(mock.patch.object(socket, "gethostbyname_ex", guarded_gethostbyname_ex))
        stack.enter_context(mock.patch.object(socket, "gethostbyaddr", guarded_gethostbyaddr))
        stack.enter_context(mock.patch.object(socket.socket, "connect", guarded_connect))
        stack.enter_context(mock.patch.object(socket.socket, "connect_ex", guarded_connect_ex))
        stack.enter_context(mock.patch.object(socket.socket, "bind", guarded_bind))
        stack.enter_context(mock.patch.object(socket.socket, "sendto", guarded_sendto))
        stack.enter_context(mock.patch.object(socket.socket, "sendmsg", guarded_sendmsg))
        stack.enter_context(mock.patch.object(socket, "create_connection", guarded_create_connection))
        yield


@contextmanager
def temporary_sqlite_only(root):
    """Reject SQLite paths outside the runner's disposable temp directory."""
    temp_root = Path(root).resolve()
    original_connect = sqlite3.connect

    def guarded_connect(database, *args, **kwargs):
        if isinstance(database, bytes):
            database = os.fsdecode(database)
        raw_path = str(database)
        if raw_path == ":memory:" or (raw_path.startswith("file:") and ":memory:" in raw_path):
            return original_connect(database, *args, **kwargs)
        path = Path(raw_path)
        if not path.is_absolute():
            path = Path.cwd() / path
        resolved = path.resolve(strict=False)
        try:
            resolved.relative_to(temp_root)
        except ValueError as exc:
            raise RuntimeDatabaseBlocked(
                f"SQLite path outside synthetic CI temp root blocked: {resolved}"
            ) from exc
        return original_connect(database, *args, **kwargs)

    with mock.patch.object(sqlite3, "connect", guarded_connect):
        yield
