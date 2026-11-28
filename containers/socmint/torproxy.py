#!/usr/bin/env python3
"""
LOT 4 — Client HTTP minimal sur SOCKS5h (RFC 1928, ATYP=0x03) 100 % stdlib.
Le nom d'hôte est transmis tel quel au démon Tor : résolution DNS distante,
aucune fuite DNS locale. Utilisé par le worker socmint quand `use_tor=true`.
"""

import socket
import ssl
import struct
import urllib.parse


def _recv_exact(sock, n):
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("Connexion SOCKS5 fermée prématurément")
        buf.extend(chunk)
    return bytes(buf)


def socks5h_request(url, socks_host="127.0.0.1", socks_port=9050, method="GET", timeout=10.0, max_bytes=200_000):
    """Requête HTTP/1.1 sur SOCKS5h. Retourne {"status": int, "body": str} ou None."""
    parsed = urllib.parse.urlparse(str(url or "").strip())
    scheme = (parsed.scheme or "http").lower()
    host = (parsed.hostname or "").lower()
    if scheme not in ("http", "https") or not host:
        return None
    port = parsed.port or (443 if scheme == "https" else 80)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"
    host_bytes = host.encode("ascii", errors="ignore")
    if not host_bytes or len(host_bytes) > 255:
        return None

    sock = None
    try:
        sock = socket.create_connection((socks_host, int(socks_port)), timeout=timeout)
        sock.settimeout(timeout)
        sock.sendall(b"\x05\x01\x00")
        if _recv_exact(sock, 2) != b"\x05\x00":
            return None
        sock.sendall(b"\x05\x01\x00\x03" + bytes([len(host_bytes)]) + host_bytes + struct.pack("!H", port))
        rep = _recv_exact(sock, 4)
        if rep[0] != 0x05 or rep[1] != 0x00:
            return None
        atyp = rep[3]
        if atyp == 0x01:
            _recv_exact(sock, 6)
        elif atyp == 0x03:
            alen = _recv_exact(sock, 1)[0]
            _recv_exact(sock, alen + 2)
        elif atyp == 0x04:
            _recv_exact(sock, 18)

        conn = sock
        if scheme == "https":
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            conn = ctx.wrap_socket(sock, server_hostname=host)

        req = (
            f"{method.upper()} {path} HTTP/1.1\r\n"
            f"Host: {host}\r\n"
            f"User-Agent: Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0\r\n"
            f"Accept: text/html,application/json;q=0.9,*/*;q=0.8\r\n"
            f"Accept-Encoding: identity\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("ascii", errors="ignore")
        conn.sendall(req)

        raw = bytearray()
        while len(raw) < max_bytes + 16384:
            try:
                chunk = conn.recv(8192)
            except socket.timeout:
                break
            if not chunk:
                break
            raw.extend(chunk)
        conn.close()

        sep = raw.find(b"\r\n\r\n")
        if sep == -1:
            return None
        hdr = bytes(raw[:sep]).decode("iso-8859-1", errors="replace").split("\r\n")
        import re
        m = re.match(r"HTTP/\d\.\d\s+(\d{3})", hdr[0] if hdr else "")
        if not m:
            return None
        return {"status": int(m.group(1)), "body": bytes(raw[sep + 4:sep + 4 + max_bytes]).decode("utf-8", errors="replace")}
    except Exception:
        return None
    finally:
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass
