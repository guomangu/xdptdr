#!/usr/bin/env python3
"""
Interface Web locale légère pour piloter Sentinel dVPN (dvpncli) & le Kill Switch.
Écoute sur 0.0.0.0:3845 (exposé uniquement sur 127.0.0.1 par compose.yml).
Aucune dépendance externe (bibliothèque standard Python uniquement).
"""

import base64
import csv
from decimal import Decimal, InvalidOperation
import hashlib
import html
import io
import ipaddress
import json
import os
import re
import secrets
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
import zlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlencode, urlparse, urlsplit

from dns_resolver import MAX_DNS_IPS, resolve_ipv4_host_groups

CLI_BIN = os.environ.get("SENTINEL_CLI_BIN", "dvpncli")
SENTINEL_HOME = os.environ.get("SENTINEL_HOME", "/root/.sentinelcli")
WEB_PORT = int(os.environ.get("SENTINEL_WEB_PORT", "3845"))
AUTO_CONNECT_VPN = os.environ.get("AUTO_CONNECT_VPN", "true").lower() == "true"
SENTINEL_RPC_HOSTS = (
    "sentinel-rpc.polkachu.com",
    "fullrpc-sentinel.busurnode.com",
    "rpc.sentinel.co",
)
VPNGATE_HOSTS = ("www.vpngate.net",)
RPC_ADDRS = ",".join(f"https://{host}:443" for host in SENTINEL_RPC_HOSTS)
VPNGATE_API = "https://www.vpngate.net/api/iphone/"

# These public LCD providers and the official redirect target are listed in
# Sentinel's endpoint documentation. Keep them static: a request parameter or
# environment variable must never choose an arbitrary outbound URL.
SENTINEL_LCD_HOSTS = (
    "lcd.sentinel.co",
    "api-sentinel.busurnode.com",
    "api.sentinel.validatus.com",
    "sentinel-rest.publicnode.com",
    "sentinel-api.polkachu.com",
    "api.sentineldao.com",
    "fullapi-sentinel.busurnode.com",
)
SENTINEL_LCD_BASE_URLS = tuple(
    f"https://{host}" for host in SENTINEL_LCD_HOSTS
    if host != "fullapi-sentinel.busurnode.com"
)
SENTINEL_LCD_ALLOWED_HOSTS = frozenset(SENTINEL_LCD_HOSTS)
SENTINEL_NODE_LIST_PATH = "/sentinel/node/v3/nodes"
SENTINEL_LCD_TIMEOUT_SECONDS = 5
MAX_SENTINEL_PAGE_BYTES = 1_000_000
VPNGATE_FETCH_TIMEOUT_SECONDS = 12
VPNGATE_MAX_COMPRESSED_BYTES = 8 * 1024 * 1024
VPNGATE_MAX_DECOMPRESSED_BYTES = 32 * 1024 * 1024
VPNGATE_READ_CHUNK_BYTES = 64 * 1024
VPNGATE_CACHE_PATH = "/tmp/vpngate_cache.csv"
VPNGATE_OVPN_MAX_PROFILE_BYTES = 256 * 1024
VPNGATE_OVPN_MAX_LINE_BYTES = 4 * 1024
VPNGATE_OVPN_MAX_INLINE_BLOCK_BYTES = 128 * 1024
VPNGATE_OVPN_CONFIG_PATH = "/tmp/osint_free_vpn.ovpn"
VPNGATE_CATALOGUE_FAILURE_KINDS = frozenset({
    "none",
    "timeout",
    "fetch_failed",
    "size_limit",
    "parse_invalid",
    "catalogue_empty",
    "no_eligible_candidate",
    "cleanup_failed",
    "internal_error",
})
VPNGATE_PROFILE_REJECTION_KINDS = frozenset({
    "none",
    "base64_invalid",
    "utf8_invalid",
    "candidate_invalid",
    "remote_invalid",
    "remote_candidate_mismatch",
    "directive_rejected",
    "inline_invalid",
    "size_limit",
    "required_fields_missing",
    "configuration_invalid",
    "internal_error",
    "cleanup_failed",
})


class VPNGateFeedError(RuntimeError):
    """Generic, non-sensitive failure while fetching the VPN Gate feed."""

    def __init__(self, kind="internal_error"):
        self.kind = (
            kind if isinstance(kind, str) and kind in VPNGATE_CATALOGUE_FAILURE_KINDS
            else "internal_error"
        )
        super().__init__("VPN Gate feed unavailable")


class VPNGateProfileError(ValueError):
    """Generic rejection of an untrusted VPN Gate OpenVPN profile."""

    def __init__(self, kind="configuration_invalid"):
        self.kind = (
            kind if isinstance(kind, str) and kind in VPNGATE_PROFILE_REJECTION_KINDS
            else "internal_error"
        )
        super().__init__("VPN Gate profile rejected")


def _validate_vpngate_inline_block(name, lines):
    """Validate one bounded PEM/static-key block without interpreting it as config."""
    if not lines:
        raise VPNGateProfileError("inline_invalid")
    if len("\n".join(lines).encode("utf-8")) > VPNGATE_OVPN_MAX_INLINE_BLOCK_BYTES:
        raise VPNGateProfileError("size_limit")

    if name in {"ca", "cert"}:
        allowed_markers = {"CERTIFICATE"}
    elif name == "key":
        allowed_markers = {"PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY"}
    else:
        allowed_markers = {"OpenVPN Static key V1"}

    output = []
    open_marker = None
    payload = []
    pem_count = 0
    static_key_char_count = 0
    for line in lines:
        if line.startswith("-----BEGIN ") and line.endswith("-----"):
            if open_marker is not None:
                raise VPNGateProfileError("inline_invalid")
            marker = line[len("-----BEGIN "):-5]
            if marker not in allowed_markers:
                raise VPNGateProfileError("inline_invalid")
            open_marker = marker
            payload = []
            output.append(line)
            continue
        if line.startswith("-----END ") and line.endswith("-----"):
            marker = line[len("-----END "):-5]
            if open_marker is None or marker != open_marker:
                raise VPNGateProfileError("inline_invalid")
            if name in {"ca", "cert", "key"}:
                encoded = "".join(payload)
                if not encoded:
                    raise VPNGateProfileError("inline_invalid")
                try:
                    base64.b64decode(encoded, validate=True)
                except Exception:
                    raise VPNGateProfileError("inline_invalid") from None
            elif not payload or any(not re.fullmatch(r"[0-9A-Fa-f]+", item) for item in payload):
                raise VPNGateProfileError("inline_invalid")
            else:
                static_key_char_count = sum(len(item) for item in payload)
            open_marker = None
            payload = []
            pem_count += 1
            output.append(line)
            continue

        if open_marker is None:
            # The static-key format permits comments before its marker. PEM
            # blocks do not; reject anything else rather than preserve it.
            if name in {"tls-auth", "tls-crypt"} and (not line or line.startswith("#")):
                continue
            raise VPNGateProfileError("inline_invalid")
        if name in {"ca", "cert", "key"}:
            if not re.fullmatch(r"[A-Za-z0-9+/=]+", line):
                raise VPNGateProfileError("inline_invalid")
            payload.append(line)
        else:
            if not re.fullmatch(r"[0-9A-Fa-f]+", line):
                raise VPNGateProfileError("inline_invalid")
            payload.append(line)
        output.append(line)

    if open_marker is not None or not pem_count:
        raise VPNGateProfileError("inline_invalid")
    if name != "ca" and pem_count != 1:
        raise VPNGateProfileError("inline_invalid")
    if name in {"tls-auth", "tls-crypt"} and static_key_char_count != 512:
        raise VPNGateProfileError("inline_invalid")
    return output


def _sanitize_vpngate_profile(profile_b64, candidate_ip):
    """Decode and rebuild a minimal, allowlisted config from untrusted VPN Gate data.

    The feed is allowed to supply only the candidate's public IPv4 endpoint, a
    transport selection, a small set of client/TLS settings, and inline crypto
    material. No input line is copied into the resulting config verbatim.
    """
    if not isinstance(candidate_ip, str):
        raise VPNGateProfileError("candidate_invalid")
    try:
        candidate = ipaddress.IPv4Address(candidate_ip)
    except Exception:
        raise VPNGateProfileError("candidate_invalid") from None
    if not candidate.is_global:
        raise VPNGateProfileError("candidate_invalid")

    if not isinstance(profile_b64, str):
        raise VPNGateProfileError("base64_invalid")
    max_encoded = 4 * ((VPNGATE_OVPN_MAX_PROFILE_BYTES + 2) // 3)
    if len(profile_b64) > max_encoded:
        raise VPNGateProfileError("size_limit")
    encoded = profile_b64.strip()
    if not encoded or len(encoded) > max_encoded or not encoded.isascii():
        raise VPNGateProfileError("base64_invalid")
    try:
        raw = base64.b64decode(encoded, validate=True)
    except Exception:
        raise VPNGateProfileError("base64_invalid") from None
    if not raw:
        raise VPNGateProfileError("base64_invalid")
    if len(raw) > VPNGATE_OVPN_MAX_PROFILE_BYTES:
        raise VPNGateProfileError("size_limit")
    try:
        text = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        raise VPNGateProfileError("utf8_invalid") from None

    if "\x00" in text or "\ufeff" in text or "\r" in text.replace("\r\n", ""):
        raise VPNGateProfileError("utf8_invalid")
    text = text.replace("\r\n", "\n")
    lines = text.split("\n")
    if len(lines) > 4096:
        raise VPNGateProfileError("size_limit")

    values = {}
    blocks = {}
    compression_seen = False
    index = 0
    while index < len(lines):
        line = lines[index]
        index += 1
        if len(line.encode("utf-8")) > VPNGATE_OVPN_MAX_LINE_BYTES:
            raise VPNGateProfileError("size_limit")
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", ";")):
            continue
        if any(char in stripped for char in ('"', "'", "\\", "\t")):
            raise VPNGateProfileError("directive_rejected")

        block_open = re.fullmatch(r"<(ca|cert|key|tls-auth|tls-crypt)>", stripped)
        if block_open:
            name = block_open.group(1)
            if name in blocks:
                raise VPNGateProfileError("configuration_invalid")
            block_lines = []
            block_bytes = 0
            close_tag = f"</{name}>"
            while index < len(lines):
                block_line = lines[index]
                index += 1
                if len(block_line.encode("utf-8")) > VPNGATE_OVPN_MAX_LINE_BYTES:
                    raise VPNGateProfileError("size_limit")
                if block_line.strip() == close_tag:
                    break
                if any(ord(char) < 32 and char != "\t" for char in block_line):
                    raise VPNGateProfileError("inline_invalid")
                block_bytes += len(block_line.encode("utf-8")) + 1
                if block_bytes > VPNGATE_OVPN_MAX_INLINE_BLOCK_BYTES:
                    raise VPNGateProfileError("size_limit")
                # Inline material is never parsed as directives. It is later
                # checked for a single expected PEM/static-key structure.
                block_lines.append(block_line.strip())
            else:
                raise VPNGateProfileError("inline_invalid")
            blocks[name] = _validate_vpngate_inline_block(name, block_lines)
            continue

        if stripped.startswith("<") or stripped.startswith("</"):
            raise VPNGateProfileError("inline_invalid")
        if any(char in stripped for char in "#;"):
            # Comments are supported only as whole lines above; OpenVPN's
            # escaping/quote rules are deliberately not emulated here.
            raise VPNGateProfileError("directive_rejected")

        parts = stripped.split()
        key = parts[0].lower()
        args = parts[1:]
        if key in values:
            raise VPNGateProfileError("configuration_invalid")

        if key == "remote":
            if len(args) not in {1, 2, 3}:
                raise VPNGateProfileError("remote_invalid")
            try:
                remote = ipaddress.IPv4Address(args[0])
            except Exception:
                raise VPNGateProfileError("remote_invalid") from None
            if not remote.is_global:
                raise VPNGateProfileError("remote_invalid")
            if remote != candidate:
                raise VPNGateProfileError("remote_candidate_mismatch")
            port = None
            if len(args) >= 2:
                if not args[1].isascii() or not args[1].isdigit():
                    raise VPNGateProfileError("remote_invalid")
                try:
                    port = int(args[1], 10)
                except Exception:
                    raise VPNGateProfileError("remote_invalid") from None
                if not 1 <= port <= 65535:
                    raise VPNGateProfileError("remote_invalid")
            inline_proto = None
            if len(args) == 3:
                proto_map = {
                    "udp": "udp", "udp4": "udp",
                    "tcp": "tcp", "tcp4": "tcp",
                    "tcp-client": "tcp", "tcp4-client": "tcp",
                }
                inline_proto = proto_map.get(args[2].lower())
                if inline_proto is None:
                    raise VPNGateProfileError("remote_invalid")
            values[key] = (str(remote), port, inline_proto)
        elif key == "port":
            if len(args) != 1 or not args[0].isascii() or not args[0].isdigit():
                raise VPNGateProfileError("remote_invalid")
            try:
                port = int(args[0], 10)
            except Exception:
                raise VPNGateProfileError("remote_invalid") from None
            if not 1 <= port <= 65535:
                raise VPNGateProfileError("remote_invalid")
            values[key] = port
        elif key == "proto":
            if len(args) != 1:
                raise VPNGateProfileError("remote_invalid")
            proto_map = {
                "udp": "udp", "udp4": "udp",
                "tcp": "tcp", "tcp4": "tcp",
                "tcp-client": "tcp", "tcp4-client": "tcp",
            }
            proto = proto_map.get(args[0].lower())
            if proto is None:
                raise VPNGateProfileError("remote_invalid")
            values[key] = proto
        elif key in {"client", "tls-client", "nobind", "persist-key", "persist-tun"}:
            if args:
                raise VPNGateProfileError("directive_rejected")
            values[key] = True
        elif key == "dev":
            if args != ["tun"]:
                raise VPNGateProfileError("directive_rejected")
            values[key] = "tun"
        elif key == "remote-cert-tls":
            if [arg.lower() for arg in args] != ["server"]:
                raise VPNGateProfileError("directive_rejected")
            values[key] = "server"
        elif key == "resolv-retry":
            if [arg.lower() for arg in args] != ["infinite"]:
                raise VPNGateProfileError("directive_rejected")
            values[key] = "infinite"
        elif key == "key-direction":
            if len(args) != 1 or args[0] not in {"0", "1"}:
                raise VPNGateProfileError("directive_rejected")
            values[key] = args[0]
        elif key == "cipher":
            allowed = {"AES-128-CBC", "AES-256-CBC", "AES-128-GCM", "AES-256-GCM"}
            cipher = args[0].upper() if len(args) == 1 else ""
            if cipher not in allowed:
                raise VPNGateProfileError("directive_rejected")
            values[key] = cipher
        elif key == "auth":
            allowed = {"SHA1", "SHA256", "SHA384", "SHA512"}
            auth = args[0].upper() if len(args) == 1 else ""
            if auth not in allowed:
                raise VPNGateProfileError("directive_rejected")
            values[key] = auth
        elif key == "verb":
            if len(args) != 1 or args[0] not in {"0", "1", "2", "3", "4"}:
                raise VPNGateProfileError("directive_rejected")
            values[key] = args[0]
        elif key == "redirect-gateway":
            if len(args) > 1 or (args and args[0].lower() != "def1"):
                raise VPNGateProfileError("directive_rejected")
            values[key] = "def1"
        elif key == "comp-lzo":
            if args and [arg.lower() for arg in args] not in (["yes"], ["no"], ["adaptive"]):
                raise VPNGateProfileError("directive_rejected")
            if compression_seen:
                raise VPNGateProfileError("configuration_invalid")
            compression_seen = True
        elif key == "compress":
            if args and [arg.lower() for arg in args] not in (["stub"], ["stub-v2"], ["lzo"], ["lz4"], ["lz4-v2"], ["migrate"]):
                raise VPNGateProfileError("directive_rejected")
            if compression_seen:
                raise VPNGateProfileError("configuration_invalid")
            compression_seen = True
        else:
            # Includes script/plugin hooks, config/include paths and every
            # directive whose semantics are not explicitly reconstructed.
            raise VPNGateProfileError("directive_rejected")

        if key in {"client", "tls-client", "nobind", "persist-key", "persist-tun"} and values[key] is not True:
            raise VPNGateProfileError("configuration_invalid")

    if not {"dev", "remote", "remote-cert-tls"}.issubset(values) or "ca" not in blocks:
        raise VPNGateProfileError("required_fields_missing")
    if "client" not in values and "tls-client" not in values:
        raise VPNGateProfileError("required_fields_missing")
    if "client" in values and "tls-client" in values:
        raise VPNGateProfileError("configuration_invalid")
    remote_ip, remote_port, inline_proto = values["remote"]
    if "proto" in values and inline_proto is not None:
        raise VPNGateProfileError("configuration_invalid")
    if "port" in values and remote_port is not None:
        raise VPNGateProfileError("configuration_invalid")
    remote_port = remote_port if remote_port is not None else values.get("port", 1194)
    remote_proto = values.get("proto") or inline_proto or "udp"
    if ("cert" in blocks) != ("key" in blocks):
        raise VPNGateProfileError("configuration_invalid")
    if "tls-auth" in blocks and "tls-crypt" in blocks:
        raise VPNGateProfileError("configuration_invalid")
    if "key-direction" in values and "tls-auth" not in blocks:
        raise VPNGateProfileError("configuration_invalid")

    config = [
        "client",
        "dev tun",
        f"proto {'tcp-client' if remote_proto == 'tcp' else 'udp'}",
        f"remote {remote_ip} {remote_port}",
        "nobind",
        "persist-key",
        "persist-tun",
        "remote-cert-tls server",
    ]
    if "resolv-retry" in values:
        config.append("resolv-retry infinite")
    if "cipher" in values:
        config.append(f"cipher {values['cipher']}")
    if "auth" in values:
        config.append(f"auth {values['auth']}")
    if "key-direction" in values:
        config.append(f"key-direction {values['key-direction']}")
    # `client` enables option pulling. Ignore all server-pushed routes/DNS and
    # install only our local full-tunnel route policy below.
    config.extend(("route-nopull", "redirect-gateway def1", "dhcp-option DNS 1.1.1.1", "dhcp-option DNS 9.9.9.9"))
    for name in ("ca", "cert", "key", "tls-auth", "tls-crypt"):
        if name in blocks:
            config.append(f"<{name}>")
            config.extend(blocks[name])
            config.append(f"</{name}>")
    return {
        "config": "\n".join(config) + "\n",
        "remote_ip": remote_ip,
        "remote_port": remote_port,
        "remote_proto": remote_proto,
    }


class _SentinelLCDRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Keep Sentinel list redirects on the documented HTTPS LCD allowlist."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        try:
            source = urlsplit(req.full_url)
            target = urlsplit(newurl)
            target_port = target.port
        except (AttributeError, TypeError, ValueError):
            return None

        # Preserve normal redirect behavior for the unrelated VPN Gate feed.
        if source.path != SENTINEL_NODE_LIST_PATH:
            return super().redirect_request(req, fp, code, msg, headers, newurl)

        if (
            source.scheme.lower() != "https"
            or source.hostname is None
            or source.hostname.lower() not in SENTINEL_LCD_ALLOWED_HOSTS
            or target.scheme.lower() != "https"
            or target.hostname is None
            or target.hostname.lower() not in SENTINEL_LCD_ALLOWED_HOSTS
            or target_port not in (None, 443)
            or target.username is not None
            or target.password is not None
            or target.path != SENTINEL_NODE_LIST_PATH
            or target.query != source.query
            or target.fragment
        ):
            return None
        source_host = source.hostname.lower()
        target_host = target.hostname.lower()
        same_host_redirect = source_host == target_host
        documented_lcd_redirect = (
            source_host == "lcd.sentinel.co"
            and target_host == "fullapi-sentinel.busurnode.com"
        )
        if not (same_host_redirect or documented_lcd_redirect):
            return None
        return super().redirect_request(req, fp, code, msg, headers, newurl)


DIRECT_OPENER = urllib.request.build_opener(
    urllib.request.ProxyHandler({}),
    _SentinelLCDRedirectHandler(),
)

VPN_PROC = None
ACTIVE_OVPN_RULE = None  # tuple (ip, proto, port)
ACTIVE_TUNNEL = None
AUTOCONNECT_LOCK = threading.Lock()
AUTOCONNECT_ERROR_KINDS = frozenset({
    "none",
    "catalogue_unavailable",
    "catalogue_empty",
    "profile_rejected",
    "profile_cleanup_failed",
    "profile_write_failed",
    "firewall_rule_failed",
    "openvpn_start_failed",
    "openvpn_exited_early",
    "tun_state_check_failed",
    "tun_timeout",
    "egress_verification_failed",
    "cleanup_failed",
    "internal_error",
})
AUTOCONNECT_STATE = {
    "running": False,
    "attempt": 0,
    "max_attempts": 7,
    "connected": False,
    "active_tunnel": None,
    "error_kind": "none",
    "profile_rejection_kind": "none",
    "catalogue_failure_kind": "none",
    "log": [],
}


def _set_autoconnect_error_kind(kind):
    """Store only a stable, non-sensitive failure category in the public state."""
    AUTOCONNECT_STATE["error_kind"] = (
        kind if isinstance(kind, str) and kind in AUTOCONNECT_ERROR_KINDS
        else "internal_error"
    )


def _set_profile_rejection_kind(kind):
    """Store only an allowlisted parser/cleanup category in public status."""
    AUTOCONNECT_STATE["profile_rejection_kind"] = (
        kind if isinstance(kind, str) and kind in VPNGATE_PROFILE_REJECTION_KINDS
        else "internal_error"
    )


def _set_catalogue_failure_kind(kind):
    """Store only an allowlisted catalogue failure category."""
    AUTOCONNECT_STATE["catalogue_failure_kind"] = (
        kind if isinstance(kind, str) and kind in VPNGATE_CATALOGUE_FAILURE_KINDS
        else "internal_error"
    )


def _project_autoconnect_status(state):
    """Return only validated scalar status fields; never expose internal tunnel state."""
    if not isinstance(state, dict):
        return {
            "running": False,
            "attempt": 0,
            "max_attempts": 1,
            "connected": False,
            "error_kind": "internal_error",
            "profile_rejection_kind": "internal_error",
            "catalogue_failure_kind": "internal_error",
        }

    invalid = False
    running = state.get("running")
    if type(running) is not bool:
        running = False
        invalid = True
    connected = state.get("connected")
    if type(connected) is not bool:
        connected = False
        invalid = True

    max_attempts = state.get("max_attempts")
    if type(max_attempts) is not int or not 1 <= max_attempts <= 15:
        max_attempts = 1
        invalid = True
    attempt = state.get("attempt")
    if type(attempt) is not int or not 0 <= attempt <= max_attempts:
        attempt = 0
        invalid = True

    error_kind = state.get("error_kind")
    if not isinstance(error_kind, str) or error_kind not in AUTOCONNECT_ERROR_KINDS:
        error_kind = "internal_error"
        invalid = True
    profile_kind = state.get("profile_rejection_kind")
    if not isinstance(profile_kind, str) or profile_kind not in VPNGATE_PROFILE_REJECTION_KINDS:
        profile_kind = "internal_error"
        invalid = True
    catalogue_kind = state.get("catalogue_failure_kind", "none")
    if not isinstance(catalogue_kind, str) or catalogue_kind not in VPNGATE_CATALOGUE_FAILURE_KINDS:
        catalogue_kind = "internal_error"
        invalid = True
    if invalid:
        error_kind = "internal_error"

    return {
        "running": running,
        "attempt": attempt,
        "max_attempts": max_attempts,
        "connected": connected,
        "error_kind": error_kind,
        "profile_rejection_kind": profile_kind,
        "catalogue_failure_kind": catalogue_kind,
    }


def run_cmd(args, timeout=15):
    try:
        proc = subprocess.run(
            args,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return {
            "ok": proc.returncode == 0,
            "code": proc.returncode,
            "stdout": proc.stdout.strip(),
            "stderr": proc.stderr.strip(),
        }
    except subprocess.TimeoutExpired:
        return {"ok": False, "code": 124, "stdout": "", "stderr": "Délai dépassé (timeout)"}
    except Exception as exc:
        return {"ok": False, "code": 1, "stdout": "", "stderr": str(exc)}


def get_vpn_interfaces():
    res = run_cmd(["ip", "-o", "link", "show"], timeout=5)
    ifaces = []
    if res["ok"]:
        for line in res["stdout"].splitlines():
            parts = line.split(":")
            if len(parts) >= 2:
                name = parts[1].strip().split("@")[0]
                if re.match(r"^(wg|awg|tun|hyst)\d*", name):
                    state = "UP" if "UP" in line else "DOWN"
                    ifaces.append({"name": name, "state": state})
    return ifaces


def get_killswitch_status():
    res = run_cmd(["iptables", "-S", "OUTPUT"], timeout=5)
    if not res["ok"]:
        return {"active": False, "rules": "", "ok": False}
    active = "-P OUTPUT DROP" in res["stdout"]
    return {"active": active, "rules": res["stdout"], "ok": True}


def get_public_ip():
    res = run_cmd(["curl", "-fsS", "--max-time", "4", "https://api.ipify.org"], timeout=6)
    if res["ok"] and res["stdout"]:
        return {"reachable": True, "ip": res["stdout"]}
    return {"reachable": False, "ip": "Bloqué (Kill Switch actif / Aucun tunnel VPN)"}


def get_keys():
    res = run_cmd([CLI_BIN, "keys", "list", "--home", SENTINEL_HOME, "--keyring.backend", "file"], timeout=10)
    if not res["ok"]:
        res = run_cmd([CLI_BIN, "keys", "list", "--home", SENTINEL_HOME, "--keyring-backend", "file"], timeout=10)
    return res


NODE_PAGE_SIZE = 10
MAX_FREE_NODE_SCAN = 100
MAX_NODE_PRICE_DISPLAY_CHARS = 128
NODE_CURSOR_TTL_SECONDS = 1800
MAX_NODE_CURSOR_STATES = 1024
MAX_NODE_CURSOR_LENGTH = 8192
MAX_NODE_CURSOR_SEEN_KEYS = 10000
MAX_NODE_PAGE_REQUESTS = 100
NODE_CURSOR_ERROR = {
    "ok": False,
    "status": "invalid_cursor",
    "error": "Curseur invalide ou expiré.",
    "output": "Curseur invalide ou expiré.",
}
NODE_PAGE_ERROR_KINDS = frozenset({
    "command_failed",
    "json_missing",
    "json_invalid",
    "schema_invalid",
    "upstream_error",
    "internal_error",
})
NODE_PAGE_FAILURE = {
    "ok": False,
    "status": "page_error",
    "error": "Impossible de lire la liste des nœuds Sentinel.",
    "output": "Impossible de lire la liste des nœuds Sentinel.",
    "error_kind": "internal_error",
}
_NODE_CURSOR_LOCK = threading.Lock()
_NODE_CURSOR_STATES = {}

NODE_PAGE_ERROR_MESSAGES = {
    "command_failed": "Les points de données Sentinel sont indisponibles.",
    "json_missing": "Sentinel n’a pas émis de JSON exploitable.",
    "json_invalid": "Sentinel a émis un JSON invalide.",
    "schema_invalid": "Le JSON de Sentinel ne contient pas la liste de nœuds attendue.",
    "upstream_error": "Le fournisseur a renvoyé une réponse de passerelle.",
}


def _is_safe_gateway_marker_string(value, maximum=256):
    return (
        isinstance(value, str)
        and bool(value.strip())
        and len(value) <= maximum
        and not any(ord(char) < 0x20 or ord(char) == 0x7F for char in value)
    )


def _is_known_cloudflare_error_envelope(payload):
    if not isinstance(payload, dict) or payload.get("cloudflare_error") is not True:
        return False
    error_code = payload.get("error_code")
    if isinstance(error_code, bool) or not (
        (isinstance(error_code, int) and error_code > 0)
        or _is_safe_gateway_marker_string(error_code, maximum=64)
    ):
        return False

    string_markers = ("error_category", "error_name", "ray_id", "what_you_should_do")
    bool_markers = ("retryable", "owner_action_required")
    corroborators = sum(
        1 for key in string_markers
        if _is_safe_gateway_marker_string(payload.get(key))
    )
    corroborators += sum(
        1 for key in bool_markers
        if isinstance(payload.get(key), bool)
    )
    return corroborators >= 2


def _format_node_price(value):
    """Render a decimal in fixed notation while bounding output size."""
    if value == 0:
        return "0"

    sign, digits, exponent = value.as_tuple()
    trailing_zeros = 0
    while trailing_zeros < len(digits) and digits[-(trailing_zeros + 1)] == 0:
        trailing_zeros += 1
    if trailing_zeros:
        digits = digits[:-trailing_zeros]
        exponent += trailing_zeros

    digit_count = len(digits)
    split = digit_count + exponent
    if exponent >= 0:
        rendered_length = digit_count + exponent
    elif split > 0:
        rendered_length = digit_count + 1
    else:
        rendered_length = 2 - exponent
    if sign:
        rendered_length += 1
    if rendered_length > MAX_NODE_PRICE_DISPLAY_CHARS:
        raise ValueError("price is too large to render safely")

    digits_text = "".join(str(digit) for digit in digits)
    if exponent >= 0:
        rendered = digits_text + ("0" * exponent)
    elif split > 0:
        rendered = f"{digits_text[:split]}.{digits_text[split:]}"
    else:
        rendered = f"0.{('0' * -split)}{digits_text}"
    return f"-{rendered}" if sign else rendered


def _read_node_prices(node):
    """Return (free_state, display) without treating absent or malformed prices as free."""
    if not isinstance(node, dict):
        return "unknown", "Tarif inconnu"

    gb_prices = node.get("gigabyte_prices")
    hourly_prices = node.get("hourly_prices")

    parsed_prices = []
    unreadable = False
    schema_complete = True
    display_groups = []
    for label, suffix, prices in (
        ("Go", "/GB", gb_prices),
        ("Heure", "/h", hourly_prices),
    ):
        # A missing schedule is unknown, not an empty/free schedule. Keep the
        # other known prices visible in the non-filtered node listing.
        if not isinstance(prices, list):
            schema_complete = False
            display_groups.append(f"{label}: tarif inconnu")
            continue
        rendered = []
        for price in prices:
            if not isinstance(price, dict):
                unreadable = True
                rendered.append("tarif illisible")
                continue
            raw_value = price.get("base_value")
            denom = price.get("denom")
            if isinstance(raw_value, bool) or raw_value is None or not isinstance(denom, str) or not denom.strip():
                unreadable = True
                rendered.append("tarif illisible")
                continue
            try:
                value = Decimal(str(raw_value).strip())
            except (InvalidOperation, ValueError, TypeError):
                unreadable = True
                rendered.append("tarif illisible")
                continue
            if not value.is_finite() or value < 0:
                unreadable = True
                rendered.append("tarif illisible")
                continue
            try:
                amount = _format_node_price(value)
            except (ArithmeticError, InvalidOperation, TypeError, ValueError):
                unreadable = True
                rendered.append("tarif illisible")
                continue
            parsed_prices.append(value)
            rendered.append(f"{amount} {denom.strip()}{suffix}")
        display_groups.append(f"{label}: {', '.join(rendered) if rendered else 'aucun tarif déclaré'}")

    # At least one explicit quote is required; two empty arrays mean unknown, not free.
    if not parsed_prices or unreadable or not schema_complete:
        return "unknown", "; ".join(display_groups)
    if all(value == 0 for value in parsed_prices):
        return "free", "; ".join(display_groups)
    return "paid", "; ".join(display_groups)


def _normalize_lcd_endpoint(endpoint):
    """Return a canonical allowlisted HTTPS origin, or None for any other URL."""
    try:
        parsed = urlsplit(str(endpoint))
        port = parsed.port
    except (TypeError, ValueError):
        return None
    if (
        parsed.scheme.lower() != "https"
        or parsed.hostname is None
        or parsed.hostname.lower() not in SENTINEL_LCD_ALLOWED_HOSTS
        or port not in (None, 443)
        or parsed.username is not None
        or parsed.password is not None
        or parsed.path not in ("", "/")
        or parsed.query
        or parsed.fragment
    ):
        return None
    return f"https://{parsed.hostname.lower()}"


def _response_lcd_endpoint(response, request_url):
    """Validate the final response URL and return only its allowlisted origin."""
    try:
        geturl = getattr(response, "geturl", None)
        final_url = geturl() if callable(geturl) else request_url
        parsed = urlsplit(final_url)
        requested = urlsplit(request_url)
        port = parsed.port
    except (AttributeError, TypeError, ValueError):
        return None
    if (
        parsed.scheme.lower() != "https"
        or parsed.hostname is None
        or parsed.hostname.lower() not in SENTINEL_LCD_ALLOWED_HOSTS
        or port not in (None, 443)
        or parsed.username is not None
        or parsed.password is not None
        or parsed.path != SENTINEL_NODE_LIST_PATH
        or parsed.query != requested.query
        or parsed.fragment
    ):
        return None
    return f"https://{parsed.hostname.lower()}"


def _valid_node_cursor_token(cursor):
    return (
        isinstance(cursor, str)
        and 0 < len(cursor) <= MAX_NODE_CURSOR_LENGTH
        and not any(ord(char) < 0x20 or ord(char) == 0x7F for char in cursor)
        and re.fullmatch(r"[A-Za-z0-9_-]+", cursor) is not None
    )


def _node_cursor_state_expired(state, now):
    if not isinstance(state, dict):
        return True
    expires_at = state.get("expires_at")
    return not isinstance(expires_at, (int, float)) or expires_at <= now


def _store_node_cursor(endpoint, offset, page_key, seen_key_hashes):
    if len(seen_key_hashes) > MAX_NODE_CURSOR_SEEN_KEYS:
        return None
    now = time.monotonic()
    with _NODE_CURSOR_LOCK:
        expired = [
            token for token, state in _NODE_CURSOR_STATES.items()
            if _node_cursor_state_expired(state, now)
        ]
        for token in expired:
            _NODE_CURSOR_STATES.pop(token, None)
        while len(_NODE_CURSOR_STATES) >= MAX_NODE_CURSOR_STATES:
            oldest = min(
                _NODE_CURSOR_STATES,
                key=lambda token: (
                    _NODE_CURSOR_STATES[token].get("created_at", 0)
                    if isinstance(_NODE_CURSOR_STATES[token], dict)
                    and isinstance(_NODE_CURSOR_STATES[token].get("created_at"), (int, float))
                    else 0
                ),
            )
            _NODE_CURSOR_STATES.pop(oldest, None)
        token = secrets.token_urlsafe(32)
        while token in _NODE_CURSOR_STATES:
            token = secrets.token_urlsafe(32)
        _NODE_CURSOR_STATES[token] = {
            "version": 1,
            "endpoint": endpoint,
            "offset": offset,
            "page_key": page_key,
            "seen_key_hashes": tuple(sorted(seen_key_hashes)),
            "created_at": now,
            "expires_at": now + NODE_CURSOR_TTL_SECONDS,
        }
    return token


def _consume_node_cursor(cursor):
    if not _valid_node_cursor_token(cursor):
        return None
    now = time.monotonic()
    with _NODE_CURSOR_LOCK:
        expired = [
            token for token, state in _NODE_CURSOR_STATES.items()
            if _node_cursor_state_expired(state, now)
        ]
        for token in expired:
            _NODE_CURSOR_STATES.pop(token, None)
        state = _NODE_CURSOR_STATES.pop(cursor, None)
    if (
        not isinstance(state, dict)
        or isinstance(state.get("version"), bool)
        or state.get("version") != 1
    ):
        return None

    endpoint = state.get("endpoint")
    normalized_endpoint = _normalize_lcd_endpoint(endpoint)
    offset = state.get("offset")
    page_key = state.get("page_key")
    seen_hashes = state.get("seen_key_hashes")
    page_key_hash = None
    if page_key is not None:
        try:
            page_key_hash = hashlib.sha256(page_key.encode("utf-8")).hexdigest()
        except (AttributeError, UnicodeEncodeError):
            return None
    if (
        normalized_endpoint is None
        or normalized_endpoint != endpoint
        or isinstance(offset, bool)
        or not isinstance(offset, int)
        or offset < MAX_FREE_NODE_SCAN
        or offset % MAX_FREE_NODE_SCAN != 0
        or (page_key is not None and (
            not isinstance(page_key, str)
            or not page_key
            or len(page_key) > MAX_NODE_CURSOR_LENGTH
            or any(ord(char) < 0x20 or ord(char) == 0x7F for char in page_key)
        ))
        or not isinstance(seen_hashes, (tuple, list))
        or len(seen_hashes) > MAX_NODE_CURSOR_SEEN_KEYS
        or any(not isinstance(item, str) or re.fullmatch(r"[0-9a-f]{64}", item) is None for item in seen_hashes)
        or len(set(seen_hashes)) != len(seen_hashes)
        or (page_key is not None and page_key_hash not in seen_hashes)
    ):
        return None
    return {
        "endpoint": normalized_endpoint,
        "offset": offset,
        "page_key": page_key,
        "seen_key_hashes": set(seen_hashes),
    }


def _query_nodes_page(limit, offset, page_key=None, endpoint=None):
    """Read one bounded LCD page; return pagination and its selected origin."""
    try:
        page_limit = int(limit)
        page_offset = int(offset)
    except (TypeError, ValueError):
        return None, None, None, "schema_invalid", None
    if page_limit < 1 or page_limit > NODE_PAGE_SIZE or page_offset < 0:
        return None, None, None, "schema_invalid", None
    if page_key is not None and (
        not isinstance(page_key, str)
        or len(page_key) > MAX_NODE_CURSOR_LENGTH
        or any(ord(char) < 0x20 or ord(char) == 0x7F for char in page_key)
    ):
        return None, None, None, "schema_invalid", None

    pinned_endpoint = _normalize_lcd_endpoint(endpoint) if endpoint is not None else None
    if endpoint is not None and pinned_endpoint is None:
        return None, None, None, "schema_invalid", None
    candidate_endpoints = (pinned_endpoint,) if pinned_endpoint else SENTINEL_LCD_BASE_URLS

    query = {
        "status": "1",
        "pagination.limit": str(page_limit),
    }
    if page_key:
        # Cosmos REST recommends passing pagination.next_key back as key.
        query["pagination.key"] = page_key
    else:
        query["pagination.offset"] = str(page_offset)

    last_error_kind = "command_failed"
    last_schema_error = None
    saw_upstream_error = False
    for base_url in candidate_endpoints:
        request_url = f"{base_url}{SENTINEL_NODE_LIST_PATH}?{urlencode(query)}"
        request = urllib.request.Request(
            request_url,
            headers={"Accept": "application/json"},
        )
        try:
            with DIRECT_OPENER.open(request, timeout=SENTINEL_LCD_TIMEOUT_SECONDS) as response:
                status = getattr(response, "status", None)
                if status is None:
                    status = response.getcode()
                content_type = str(response.headers.get("Content-Type", "")).split(";", 1)[0].strip().lower()
                response_endpoint = _response_lcd_endpoint(response, request_url)
                raw = response.read(MAX_SENTINEL_PAGE_BYTES + 1)
        except urllib.error.HTTPError:
            last_error_kind = "command_failed"
            continue
        except (urllib.error.URLError, TimeoutError, OSError):
            last_error_kind = "command_failed"
            continue
        except Exception:
            # Provider/transport implementation details are not user-facing.
            last_error_kind = "internal_error"
            last_schema_error = last_error_kind
            continue

        if not isinstance(status, int) or status < 200 or status >= 300:
            last_error_kind = "command_failed"
            continue
        if response_endpoint is None:
            last_error_kind = "schema_invalid"
            last_schema_error = last_error_kind
            continue
        if content_type != "application/json" and not content_type.endswith("+json"):
            last_error_kind = "json_missing"
            last_schema_error = last_error_kind
            continue
        if len(raw) > MAX_SENTINEL_PAGE_BYTES:
            last_error_kind = "json_invalid"
            last_schema_error = last_error_kind
            continue
        try:
            payload = json.loads(raw)
        except (json.JSONDecodeError, UnicodeDecodeError, TypeError, RecursionError):
            last_error_kind = "json_invalid"
            last_schema_error = last_error_kind
            continue

        if _is_known_cloudflare_error_envelope(payload):
            saw_upstream_error = True
            last_error_kind = "upstream_error"
            continue

        nodes = payload.get("nodes") if isinstance(payload, dict) else None
        pagination = payload.get("pagination") if isinstance(payload, dict) else None
        next_key = pagination.get("next_key") if isinstance(pagination, dict) else None
        if (
            not isinstance(nodes, list)
            or not isinstance(pagination, dict)
            or len(nodes) > page_limit
            or any(not isinstance(node, dict) for node in nodes)
            or (next_key is not None and not isinstance(next_key, str))
        ):
            last_error_kind = "schema_invalid"
            last_schema_error = last_error_kind
            continue
        if next_key and (
            len(next_key) > MAX_NODE_CURSOR_LENGTH
            or any(ord(char) < 0x20 or ord(char) == 0x7F for char in next_key)
        ):
            last_error_kind = "schema_invalid"
            last_schema_error = last_error_kind
            continue
        try:
            if next_key:
                next_key.encode("utf-8")
        except UnicodeEncodeError:
            last_error_kind = "schema_invalid"
            last_schema_error = last_error_kind
            continue
        return nodes, next_key or None, None, None, response_endpoint

    error_kind = "upstream_error" if saw_upstream_error else (last_schema_error or last_error_kind)
    return None, None, None, error_kind, None


def _node_table(rows):
    lines = [
        f"{'ADRESSE DU NŒUD':<52} | {'TARIF':<56} | ENDPOINT",
        "-" * 130,
    ]
    for addr, price_str, remotes in rows:
        lines.append(f"{addr:<52} | {price_str:<56} | {remotes}")
    return "\n".join(lines)


def _query_nodes_cursor_error():
    return NODE_CURSOR_ERROR.copy()


def _query_nodes_page_failure(error_kind="internal_error"):
    response = NODE_PAGE_FAILURE.copy()
    response["error_kind"] = (
        error_kind
        if isinstance(error_kind, str) and error_kind in NODE_PAGE_ERROR_KINDS
        else "internal_error"
    )
    return response


def _query_nodes_impl(free_only=True, limit=10, cursor=None):
    """Query active nodes in bounded segments, continuing only with a valid cursor."""
    cursor_state = None
    if cursor == "":
        cursor = None
    if cursor is not None:
        if not free_only:
            return _query_nodes_cursor_error()
        try:
            cursor_state = _consume_node_cursor(cursor)
        except Exception:
            return _query_nodes_page_failure("internal_error")
        if cursor_state is None:
            return _query_nodes_cursor_error()

    try:
        requested_limit = int(limit)
    except (TypeError, ValueError, OverflowError):
        requested_limit = NODE_PAGE_SIZE
    page_size = min(max(requested_limit, 1), NODE_PAGE_SIZE)
    max_nodes = MAX_FREE_NODE_SCAN if free_only else page_size
    rows = []
    checked = 0
    unknown_prices = 0
    offset = cursor_state["offset"] if cursor_state else 0
    page_key = cursor_state["page_key"] if cursor_state else None
    endpoint = cursor_state["endpoint"] if cursor_state else None
    seen_key_hashes = cursor_state["seen_key_hashes"] if cursor_state else set()
    page_requests = 0
    truncated = False
    next_cursor = None

    while checked < max_nodes:
        if page_requests >= MAX_NODE_PAGE_REQUESTS:
            return _query_nodes_page_failure("schema_invalid")
        page_requests += 1
        request_size = min(NODE_PAGE_SIZE, max_nodes - checked)
        try:
            items, next_key, _page_total, error_kind, selected_endpoint = _query_nodes_page(
                request_size, offset, page_key, endpoint
            )
        except Exception:
            return _query_nodes_page_failure("internal_error")
        if error_kind is not None:
            return _query_nodes_page_failure(error_kind)
        if items is None:
            return _query_nodes_page_failure("schema_invalid")

        if (
            not isinstance(items, list)
            or len(items) > request_size
            or any(not isinstance(item, dict) for item in items)
            or (next_key is not None and not isinstance(next_key, str))
        ):
            return _query_nodes_page_failure("schema_invalid")

        normalized_endpoint = _normalize_lcd_endpoint(selected_endpoint)
        if normalized_endpoint is None or (endpoint is not None and normalized_endpoint != endpoint):
            return _query_nodes_page_failure("schema_invalid")
        endpoint = normalized_endpoint

        next_offset = offset + len(items)
        has_more = bool(next_key)
        may_have_more = has_more or len(items) == request_size
        if may_have_more and not next_key and next_offset <= offset:
            return _query_nodes_page_failure("schema_invalid")

        try:
            for item in items:
                node = item
                price_state, price_display = _read_node_prices(node)
                if free_only:
                    if price_state == "unknown":
                        unknown_prices += 1
                        continue
                    if price_state != "free":
                        continue
                remote_addrs = node.get("remote_addrs")
                if not isinstance(remote_addrs, (list, tuple)):
                    remote_addrs = []
                rows.append((str(node.get("address") or "Adresse indisponible"), price_display,
                             ", ".join(str(addr) for addr in remote_addrs[:2])))
        except Exception:
            return _query_nodes_page_failure("internal_error")

        if free_only and next_key:
            try:
                key_hash = hashlib.sha256(next_key.encode("utf-8")).hexdigest()
            except UnicodeEncodeError:
                return _query_nodes_page_failure("schema_invalid")
            if key_hash in seen_key_hashes:
                return _query_nodes_page_failure("schema_invalid")
            seen_key_hashes.add(key_hash)

        checked += len(items)
        if not free_only:
            break
        if checked >= max_nodes:
            if checked != max_nodes:
                return _query_nodes_page_failure("schema_invalid")
            if has_more:
                try:
                    next_cursor = _store_node_cursor(
                        endpoint, next_offset, next_key or None, seen_key_hashes
                    )
                except Exception:
                    return _query_nodes_page_failure("internal_error")
                if next_cursor is None:
                    return _query_nodes_page_failure("internal_error")
                truncated = True
            elif len(items) == request_size:
                # A full final page without total/next_key cannot prove that the
                # catalogue ended or that a continuation is valid.
                return _query_nodes_page_failure("schema_invalid")
            break
        if not may_have_more:
            break

        page_key = next_key or None
        offset = next_offset

    if free_only and not rows:
        output = (
            f"Aucun nœud avec tarif explicitement nul vérifié parmi {checked} nœuds consultés. "
            f"Tarifs inconnus: {unknown_prices}; aucun nœud n’est affiché."
        )
        if truncated:
            output += f" Recherche bornée à {MAX_FREE_NODE_SCAN} nœuds; suite disponible via next_cursor."
        result = {
            "ok": True,
            "status": "no_verified_free_nodes",
            "output": output,
            "nodes_checked": checked,
            "unknown_price_count": unknown_prices,
            "verified_free_node_count": 0,
            "truncated": truncated,
        }
        if next_cursor is not None:
            result["next_cursor"] = next_cursor
        return result

    if free_only:
        message = f"Nœuds gratuits vérifiés: {len(rows)} sur {checked} nœuds consultés."
        if unknown_prices:
            message += f" Tarifs inconnus ignorés: {unknown_prices}."
        if truncated:
            message += f" Recherche bornée à {MAX_FREE_NODE_SCAN} nœuds; suite disponible via next_cursor."
        result = {
            "ok": True,
            "status": "free_found",
            "output": message + "\n\n" + _node_table(rows),
            "nodes_checked": checked,
            "unknown_price_count": unknown_prices,
            "verified_free_node_count": len(rows),
            "truncated": truncated,
        }
        if next_cursor is not None:
            result["next_cursor"] = next_cursor
        return result

    if not rows:
        return {"ok": True, "status": "ok", "output": "Aucun nœud actif sur cette page.", "nodes_checked": checked}
    return {"ok": True, "status": "ok", "output": _node_table(rows), "nodes_checked": checked}


def query_nodes(free_only=True, limit=10, cursor=None):
    try:
        return _query_nodes_impl(free_only=free_only, limit=limit, cursor=cursor)
    except Exception:
        return _query_nodes_page_failure("internal_error")


def connect_node(node_or_session_id):
    global VPN_PROC
    if not re.match(r"^[a-zA-Z0-9_\-:.]+$", node_or_session_id):
        return {"ok": False, "output": "Identifiant de session ou adresse de nœud invalide."}

    # Arrêter une éventuelle connexion précédente
    if VPN_PROC is not None and VPN_PROC.poll() is None:
        VPN_PROC.terminate()
        try:
            VPN_PROC.wait(timeout=5)
        except subprocess.TimeoutExpired:
            VPN_PROC.kill()

    cmd = [
        CLI_BIN, "connect", node_or_session_id,
        "--home", SENTINEL_HOME,
        "--rpc.addrs", RPC_ADDRS,
        "--keyring.backend", "file",
    ]
    try:
        VPN_PROC = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        time.sleep(2)
        if VPN_PROC.poll() is not None:
            out = VPN_PROC.stdout.read() if VPN_PROC.stdout else ""
            return {"ok": False, "output": out.strip() or f"Processus terminé (code {VPN_PROC.returncode})."}
        return {"ok": True, "output": f"Connexion démarrée en arrière-plan (PID {VPN_PROC.pid}) pour '{node_or_session_id}'."}
    except Exception as exc:
        return {"ok": False, "output": str(exc)}


def _remove_ovpn_rule():
    global ACTIVE_OVPN_RULE
    if not ACTIVE_OVPN_RULE:
        return True
    ip, proto, port = ACTIVE_OVPN_RULE
    try:
        result = run_cmd(
            ["iptables", "-D", "OUTPUT", "-d", ip, "-p", proto, "--dport", str(port), "-j", "ACCEPT"],
            timeout=5,
        )
    except Exception:
        result = None
    if not isinstance(result, dict) or result.get("ok") is not True:
        _set_autoconnect_error_kind("cleanup_failed")
        return False
    ACTIVE_OVPN_RULE = None
    return True


def _add_ovpn_rule(ip, proto, port):
    global ACTIVE_OVPN_RULE
    if not _remove_ovpn_rule():
        return False
    try:
        result = run_cmd(
            ["iptables", "-A", "OUTPUT", "-d", ip, "-p", proto, "--dport", str(port), "-j", "ACCEPT"],
            timeout=5,
        )
    except Exception:
        result = None
    if not isinstance(result, dict) or result.get("ok") is not True:
        _set_autoconnect_error_kind("firewall_rule_failed")
        return False
    ACTIVE_OVPN_RULE = (ip, proto, str(port))
    return True


def _remove_vpngate_profile_file():
    """Remove only the fixed VPN Gate profile path; unlink never follows symlinks."""
    try:
        os.unlink(VPNGATE_OVPN_CONFIG_PATH)
    except FileNotFoundError:
        return True
    except OSError:
        return False
    return True


def _write_vpngate_profile_file(config_text):
    """Atomically write only rebuilt config with owner-only permissions."""
    temp_path = None
    fd = None
    try:
        directory = os.path.dirname(VPNGATE_OVPN_CONFIG_PATH) or "."
        fd, temp_path = tempfile.mkstemp(prefix=".vpngate-profile-", dir=directory)
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as profile_file:
            fd = None
            profile_file.write(config_text)
            profile_file.flush()
            os.fsync(profile_file.fileno())
        os.replace(temp_path, VPNGATE_OVPN_CONFIG_PATH)
        temp_path = None
        return True
    except Exception:
        return False
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
        if temp_path is not None:
            try:
                os.unlink(temp_path)
            except OSError:
                pass


def _stop_vpngate_openvpn_process():
    global VPN_PROC
    process = VPN_PROC
    if process is None:
        return True
    try:
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=4)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=4)
        if process.poll() is None:
            return False
        VPN_PROC = None
        return True
    except Exception:
        # A failed stop remains represented so a later cleanup can retry it.
        return False


def disconnect_vpn():
    global VPN_PROC, ACTIVE_TUNNEL
    process_stopped = _stop_vpngate_openvpn_process()
    run_cmd(["pkill", "-TERM", "-f", "dvpncli connect"], timeout=5)
    run_cmd(["pkill", "-TERM", "-f", "openvpn --config /tmp/osint_free_vpn.ovpn"], timeout=5)
    rule_removed = _remove_ovpn_rule()
    profile_removed = _remove_vpngate_profile_file()
    ACTIVE_TUNNEL = None
    AUTOCONNECT_STATE["connected"] = False
    AUTOCONNECT_STATE["active_tunnel"] = None
    cleanup_ok = process_stopped and rule_removed and profile_removed
    if not cleanup_ok:
        _set_autoconnect_error_kind("cleanup_failed")
    return {
        "ok": cleanup_ok,
        "output": "Tunnel VPN déconnecté; profil temporaire supprimé." if cleanup_ok else "Nettoyage temporaire impossible.",
    }


def _vpngate_remaining(deadline):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise VPNGateFeedError("timeout")
    return remaining


_VPNGATE_FETCH_DRIVER = r'''import sys
import urllib.request

url, max_bytes, chunk_size, timeout = sys.argv[1:5]
max_bytes = int(max_bytes)
chunk_size = int(chunk_size)

class RejectRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None

try:
    request = urllib.request.Request(
        url,
        headers={"User-Agent": "OSINT-Sentinel/1.0", "Accept-Encoding": "gzip"},
    )
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        RejectRedirects(),
    )
    with opener.open(request, timeout=float(timeout)) as response:
        encoding = response.headers.get("Content-Encoding", "").strip().lower()
        sys.stdout.buffer.write(b"\x01" if encoding == "gzip" else b"\x00")
        total = 0
        while True:
            chunk = response.read1(min(chunk_size, max_bytes - total + 1))
            if not chunk:
                break
            if total + len(chunk) > max_bytes:
                sys.exit(2)
            sys.stdout.buffer.write(chunk)
            total += len(chunk)
        sys.stdout.buffer.flush()
except Exception:
    sys.exit(1)
'''


def _fetch_vpngate_payload(deadline):
    try:
        remaining = _vpngate_remaining(deadline)
    except VPNGateFeedError:
        raise
    except Exception:
        raise VPNGateFeedError("internal_error") from None
    try:
        result = subprocess.run(
            [
                sys.executable,
                "-c",
                _VPNGATE_FETCH_DRIVER,
                VPNGATE_API,
                str(VPNGATE_MAX_COMPRESSED_BYTES),
                str(VPNGATE_READ_CHUNK_BYTES),
                str(remaining),
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=remaining,
            check=False,
        )
    except subprocess.TimeoutExpired:
        raise VPNGateFeedError("timeout") from None
    except Exception:
        raise VPNGateFeedError("fetch_failed") from None

    if time.monotonic() >= deadline:
        raise VPNGateFeedError("timeout")
    if result.returncode == 2:
        raise VPNGateFeedError("size_limit")
    if result.returncode != 0:
        raise VPNGateFeedError("fetch_failed")
    if not isinstance(result.stdout, bytes):
        raise VPNGateFeedError("internal_error")
    if len(result.stdout) > VPNGATE_MAX_COMPRESSED_BYTES + 1:
        raise VPNGateFeedError("size_limit")
    if not result.stdout:
        raise VPNGateFeedError("parse_invalid")
    encoding_flag, body = result.stdout[:1], result.stdout[1:]
    if len(body) > VPNGATE_MAX_COMPRESSED_BYTES:
        raise VPNGateFeedError("size_limit")
    if encoding_flag not in (b"\x00", b"\x01"):
        raise VPNGateFeedError("parse_invalid")
    return body, "gzip" if encoding_flag == b"\x01" else ""


def _decode_vpngate_body(body, content_encoding, deadline):
    if time.monotonic() >= deadline:
        raise VPNGateFeedError("timeout")
    if not isinstance(body, bytes):
        raise VPNGateFeedError("internal_error")
    if len(body) > VPNGATE_MAX_COMPRESSED_BYTES:
        raise VPNGateFeedError("size_limit")
    is_gzip = content_encoding == "gzip" or body.startswith(b"\x1f\x8b")
    if not is_gzip:
        if len(body) > VPNGATE_MAX_DECOMPRESSED_BYTES:
            raise VPNGateFeedError("size_limit")
        try:
            return body.decode("utf-8")
        except UnicodeDecodeError:
            raise VPNGateFeedError("parse_invalid") from None

    decoder = zlib.decompressobj(16 + zlib.MAX_WBITS)
    decoded = bytearray()
    try:
        for offset in range(0, len(body), VPNGATE_READ_CHUNK_BYTES):
            if time.monotonic() >= deadline:
                raise VPNGateFeedError("timeout")
            pending = body[offset:offset + VPNGATE_READ_CHUNK_BYTES]
            while pending:
                remaining = VPNGATE_MAX_DECOMPRESSED_BYTES - len(decoded)
                output = decoder.decompress(
                    pending,
                    remaining + 1,
                )
                if len(output) > remaining:
                    raise VPNGateFeedError("size_limit")
                decoded.extend(output)
                next_pending = decoder.unconsumed_tail
                if next_pending and len(next_pending) == len(pending) and not output:
                    raise VPNGateFeedError("parse_invalid")
                pending = next_pending
        while True:
            remaining = VPNGATE_MAX_DECOMPRESSED_BYTES - len(decoded)
            output = decoder.decompress(b"", remaining + 1)
            if len(output) > remaining:
                raise VPNGateFeedError("size_limit")
            if not output:
                break
            decoded.extend(output)
    except VPNGateFeedError:
        raise
    except Exception:
        raise VPNGateFeedError("parse_invalid") from None

    if time.monotonic() >= deadline:
        raise VPNGateFeedError("timeout")
    if not decoder.eof or decoder.unused_data:
        raise VPNGateFeedError("parse_invalid")
    try:
        return decoded.decode("utf-8")
    except UnicodeDecodeError:
        raise VPNGateFeedError("parse_invalid") from None


def fetch_ranked_free_tunnels(country="", exclude_ips=None):
    try:
        return _fetch_ranked_free_tunnels(country, exclude_ips)
    except Exception:
        # Upstream content and transport errors must not leak into UI/API logs.
        return []


def _fetch_ranked_free_tunnels(country="", exclude_ips=None):
    """Récupère les tunnels gratuits (VPN Gate) avec cache local 10 min et les classe du plus performant au moins performant."""
    exclude_ips = set(exclude_ips or [])
    cache_path = VPNGATE_CACHE_PATH
    text = None
    fetched = False

    if os.path.exists(cache_path) and (time.time() - os.path.getmtime(cache_path)) < 600:
        try:
            if os.path.getsize(cache_path) <= VPNGATE_MAX_DECOMPRESSED_BYTES:
                with open(cache_path, "rb") as f:
                    cached = f.read(VPNGATE_MAX_DECOMPRESSED_BYTES + 1)
                if len(cached) <= VPNGATE_MAX_DECOMPRESSED_BYTES and len(cached) > 500:
                    text = cached.decode("utf-8")
        except Exception:
            text = None

    if text is None:
        deadline = time.monotonic() + VPNGATE_FETCH_TIMEOUT_SECONDS
        try:
            raw, encoding = _fetch_vpngate_payload(deadline)
            text = _decode_vpngate_body(raw, encoding, deadline)
            fetched = True
        except VPNGateFeedError:
            raise
        except Exception:
            raise VPNGateFeedError("internal_error") from None

    lines = [l for l in text.splitlines() if l and not l.startswith("*")]
    if not lines:
        raise VPNGateFeedError("parse_invalid")
    if lines[0].startswith("#"):
        lines[0] = lines[0][1:]

    reader = csv.DictReader(io.StringIO("\n".join(lines)))
    required_fields = {"IP", "OpenVPN_ConfigData_Base64"}
    if not reader.fieldnames or not required_fields.issubset(reader.fieldnames):
        raise VPNGateFeedError("parse_invalid")

    seen_ips = set()
    candidates = []
    row_count = 0
    country_filter = country.strip().upper()

    try:
        for row in reader:
            row_count += 1
            ip = (row.get("IP") or "").strip()
            b64 = (row.get("OpenVPN_ConfigData_Base64") or "").strip()
            if not ip or not b64 or ip in seen_ips or ip in exclude_ips:
                continue
            if not re.match(r"^(?:\d{1,3}\.){3}\d{1,3}$", ip):
                continue
            cc = (row.get("CountryShort") or "").strip().upper()
            if country_filter and country_filter != "ALL" and cc != country_filter:
                continue

            try:
                speed_bps = float(row.get("Speed") or 0)
            except ValueError:
                speed_bps = 0.0
            try:
                ping_ms = float(row.get("Ping") or 999)
                if ping_ms <= 0:
                    ping_ms = 50.0
            except ValueError:
                ping_ms = 250.0
            try:
                vg_score = float(row.get("Score") or 0)
            except ValueError:
                vg_score = 0.0

            speed_mbps = round(speed_bps / 1_000_000.0, 1)
            if speed_mbps <= 0.5:
                continue

            # Score composite de performance : favorise le débit élevé (Mbps), la faible latence (ms) et la fiabilité
            perf_score = (speed_mbps * 120.0) / max(ping_ms, 10.0) + (vg_score / 100_000.0)
            seen_ips.add(ip)
            candidates.append({
                "hostname": (row.get("HostName") or "").strip(),
                "ip": ip,
                "country": (row.get("CountryLong") or cc).strip(),
                "country_code": cc,
                "speed_mbps": speed_mbps,
                "ping_ms": int(ping_ms),
                "vpngate_score": int(vg_score),
                "perf_score": round(perf_score, 2),
                "ovpn_b64": b64,
            })
    except csv.Error:
        raise VPNGateFeedError("parse_invalid") from None
    except VPNGateFeedError:
        raise
    except Exception:
        raise VPNGateFeedError("internal_error") from None

    candidates.sort(key=lambda c: c["perf_score"], reverse=True)
    if fetched:
        try:
            with open(cache_path, "w", encoding="utf-8") as f:
                f.write(text)
        except Exception:
            pass
    if row_count == 0:
        raise VPNGateFeedError("catalogue_empty")
    if not candidates:
        raise VPNGateFeedError("no_eligible_candidate")
    return candidates


def _autoconnect_log(msg):
    ts = time.strftime("%H:%M:%S")
    line = f"[{ts}] {msg}"
    print(f"[autoconnect] {line}", flush=True)
    AUTOCONNECT_STATE["log"].append(line)
    if len(AUTOCONNECT_STATE["log"]) > 60:
        AUTOCONNECT_STATE["log"] = AUTOCONNECT_STATE["log"][-60:]


def _cleanup_vpngate_attempt(*, stop_process=False, remove_rule=False, remove_profile=False):
    """Best-effort cleanup with a boolean result and no sensitive diagnostics."""
    clean = True
    if stop_process:
        try:
            if not _stop_vpngate_openvpn_process():
                clean = False
        except Exception:
            clean = False
    if remove_rule:
        try:
            if not _remove_ovpn_rule():
                clean = False
        except Exception:
            clean = False
    if remove_profile:
        try:
            if not _remove_vpngate_profile_file():
                clean = False
        except Exception:
            clean = False
    return clean


def _finish_vpngate_failure(kind, *, stop_process=False, remove_rule=False, remove_profile=False):
    if _cleanup_vpngate_attempt(
        stop_process=stop_process,
        remove_rule=remove_rule,
        remove_profile=remove_profile,
    ):
        _set_autoconnect_error_kind(kind)
    else:
        _set_autoconnect_error_kind("cleanup_failed")


def _finish_vpngate_profile_rejection(kind):
    safe_kind = (
        kind if isinstance(kind, str) and kind in VPNGATE_PROFILE_REJECTION_KINDS
        else "internal_error"
    )
    _finish_vpngate_failure(
        "profile_rejected", stop_process=True,
        remove_rule=True, remove_profile=True,
    )
    if AUTOCONNECT_STATE.get("error_kind") == "cleanup_failed":
        _set_profile_rejection_kind("cleanup_failed")
    else:
        _set_profile_rejection_kind(safe_kind)


def _connect_vpngate_profile(safe_profile):
    global VPN_PROC
    ovpn_path = VPNGATE_OVPN_CONFIG_PATH
    try:
        if not _write_vpngate_profile_file(safe_profile["config"]):
            _finish_vpngate_failure("profile_write_failed", remove_profile=True)
            return False, "Impossible de préparer le profil VPN Gate."
    except Exception:
        _finish_vpngate_failure("profile_write_failed", remove_profile=True)
        return False, "Impossible de préparer le profil VPN Gate."

    remote_ip = safe_profile["remote_ip"]
    remote_port = safe_profile["remote_port"]
    remote_proto = safe_profile["remote_proto"]

    # Autorisation chirurgicale dans le Kill Switch uniquement pour cet endpoint VPN
    try:
        rule_added = _add_ovpn_rule(remote_ip, remote_proto, remote_port)
    except Exception:
        rule_added = False
        _set_autoconnect_error_kind("firewall_rule_failed")
    if not rule_added:
        if not _cleanup_vpngate_attempt(remove_profile=True):
            _set_autoconnect_error_kind("cleanup_failed")
        elif AUTOCONNECT_STATE.get("error_kind") not in {
            "firewall_rule_failed", "cleanup_failed"
        }:
            _set_autoconnect_error_kind("firewall_rule_failed")
        return False, "Impossible d'autoriser le tunnel dans le pare-feu."

    cmd = [
        "openvpn",
        "--config", ovpn_path,
        "--data-ciphers", "AES-256-GCM:AES-128-GCM:AES-128-CBC:AES-256-CBC:CHACHA20-POLY1305",
        "--data-ciphers-fallback", "AES-128-CBC",
        "--tls-cipher", "DEFAULT:@SECLEVEL=0",
        "--connect-retry-max", "1",
        "--connect-timeout", "8",
        "--resolv-retry", "1",
        "--nobind",
        "--verb", "2",
    ]
    try:
        VPN_PROC = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except Exception:
        VPN_PROC = None
        _finish_vpngate_failure(
            "openvpn_start_failed", remove_rule=True, remove_profile=True
        )
        return False, "OpenVPN n'a pas pu démarrer."

    # Attendre l'interface tun* (jusqu'à 12s)
    tun_ready = False
    try:
        for _ in range(12):
            if VPN_PROC.poll() is not None:
                VPN_PROC = None
                _finish_vpngate_failure(
                    "openvpn_exited_early", remove_rule=True, remove_profile=True
                )
                return False, "OpenVPN s'est arrêté avant d'établir le tunnel."
            if any(i["name"].startswith("tun") and i["state"] == "UP" for i in get_vpn_interfaces()):
                tun_ready = True
                break
            time.sleep(1)
    except Exception:
        _finish_vpngate_failure(
            "tun_state_check_failed", stop_process=True,
            remove_rule=True, remove_profile=True,
        )
        return False, "Impossible de vérifier l'état du tunnel VPN Gate."

    if not tun_ready:
        _finish_vpngate_failure(
            "tun_timeout", stop_process=True,
            remove_rule=True, remove_profile=True,
        )
        return False, "Délai de connexion OpenVPN dépassé."

    # OpenVPN parsed the configuration before opening the tunnel. Keep no
    # reusable profile file once that point has been reached.
    if not _remove_vpngate_profile_file():
        _finish_vpngate_failure(
            "profile_cleanup_failed", stop_process=True, remove_rule=True
        )
        return False, "Impossible de nettoyer le profil VPN Gate temporaire."

    # Vérifier la connectivité réelle et la nouvelle IP publique à travers le tunnel
    time.sleep(1)
    try:
        ip_info = get_public_ip()
        if (
            not isinstance(ip_info, dict)
            or ip_info.get("reachable") is not True
            or not isinstance(ip_info.get("ip"), str)
            or not ip_info["ip"].strip()
            or len(ip_info["ip"]) > 128
        ):
            raise ValueError()
    except Exception:
        _finish_vpngate_failure(
            "egress_verification_failed", stop_process=True,
            remove_rule=True, remove_profile=True,
        )
        return False, "Vérification de la connectivité du tunnel impossible."

    _set_autoconnect_error_kind("none")
    return True, ip_info["ip"].strip()


def _try_ovpn_candidate(cand):
    """Validate candidate input and leave no partial profile/process on errors."""
    _set_autoconnect_error_kind("none")
    _set_profile_rejection_kind("none")
    if not _remove_vpngate_profile_file():
        _set_autoconnect_error_kind("profile_cleanup_failed")
        return False, "Impossible de nettoyer le profil VPN Gate précédent."
    try:
        if not isinstance(cand, dict) or not {"ovpn_b64", "ip"}.issubset(cand):
            raise VPNGateProfileError("required_fields_missing")
        safe_profile = _sanitize_vpngate_profile(cand["ovpn_b64"], cand["ip"])
    except VPNGateProfileError as exc:
        # Never echo the profile, decode exception, candidate, or subprocess output.
        _finish_vpngate_profile_rejection(exc.kind)
        return False, "Profil VPN Gate invalide ou connexion impossible."
    except Exception:
        # Unexpected parser failures are observable only as a stable enum.
        _finish_vpngate_profile_rejection("internal_error")
        return False, "Profil VPN Gate invalide ou connexion impossible."
    try:
        return _connect_vpngate_profile(safe_profile)
    except Exception:
        _finish_vpngate_failure(
            "internal_error", stop_process=True,
            remove_rule=True, remove_profile=True,
        )
        return False, "Profil VPN Gate invalide ou connexion impossible."


def _run_autoconnect_worker(country="", max_attempts=7):
    global ACTIVE_TUNNEL
    with AUTOCONNECT_LOCK:
        prev_ip = ACTIVE_TUNNEL["ip"] if ACTIVE_TUNNEL else None
        AUTOCONNECT_STATE.update({
            "running": True,
            "attempt": 0,
            "max_attempts": max_attempts,
            "connected": False,
            "active_tunnel": None,
            "error_kind": "none",
            "profile_rejection_kind": "none",
            "catalogue_failure_kind": "none",
            "log": [],
        })
        try:
            try:
                cleanup = disconnect_vpn()
            except Exception:
                _set_autoconnect_error_kind("cleanup_failed")
                _set_catalogue_failure_kind("cleanup_failed")
                _autoconnect_log("Nettoyage préalable impossible; connexion arrêtée.")
                return
            if not isinstance(cleanup, dict) or cleanup.get("ok") is not True:
                _set_autoconnect_error_kind("cleanup_failed")
                _set_catalogue_failure_kind("cleanup_failed")
                _autoconnect_log("Nettoyage préalable impossible; connexion arrêtée.")
                return
            _autoconnect_log("Recherche des tunnels gratuits les plus performants (classement débit/latence)...")
            try:
                candidates = _fetch_ranked_free_tunnels(
                    country=country,
                    exclude_ips=[prev_ip] if prev_ip else [],
                )
            except VPNGateFeedError as exc:
                _set_catalogue_failure_kind(exc.kind)
                if exc.kind in {"catalogue_empty", "no_eligible_candidate"}:
                    _set_autoconnect_error_kind("catalogue_empty")
                    _autoconnect_log("Aucun tunnel gratuit disponible pour ce filtre.")
                elif exc.kind == "cleanup_failed":
                    _set_autoconnect_error_kind("cleanup_failed")
                    _autoconnect_log("Nettoyage préalable impossible; connexion arrêtée.")
                else:
                    _set_autoconnect_error_kind("catalogue_unavailable")
                    _autoconnect_log("Catalogue VPN Gate indisponible; détails masqués.")
                return
            except Exception:
                _set_catalogue_failure_kind("internal_error")
                _set_autoconnect_error_kind("catalogue_unavailable")
                _autoconnect_log("Catalogue VPN Gate indisponible; détails masqués.")
                return
            if not candidates:
                _set_catalogue_failure_kind("catalogue_empty")
                _set_autoconnect_error_kind("catalogue_empty")
                _autoconnect_log("Aucun tunnel gratuit disponible pour ce filtre.")
                return

            top_n = candidates[:max_attempts]
            _autoconnect_log(f"{len(candidates)} tunnels gratuits trouvés. Test du Top {len(top_n)} du plus rapide au moins rapide :")

            for idx, cand in enumerate(top_n, 1):
                AUTOCONNECT_STATE["attempt"] = idx
                _autoconnect_log(f"Essai {idx}/{len(top_n)} du tunnel VPN Gate...")
                ok, info = _try_ovpn_candidate(cand)
                if ok:
                    ACTIVE_TUNNEL = {
                        "provider": "VPN Gate (Gratuit · OpenVPN)",
                        "hostname": cand["hostname"],
                        "ip": cand["ip"],
                        "public_ip": info,
                        "country": cand["country"],
                        "country_code": cand["country_code"],
                        "speed_mbps": cand["speed_mbps"],
                        "ping_ms": cand["ping_ms"],
                        "perf_score": cand["perf_score"],
                        "attempt": idx,
                    }
                    AUTOCONNECT_STATE["connected"] = True
                    AUTOCONNECT_STATE["active_tunnel"] = ACTIVE_TUNNEL
                    _set_autoconnect_error_kind("none")
                    _autoconnect_log(f"Tunnel VPN Gate #{idx} connecté; egress vérifié.")
                    return
                else:
                    if AUTOCONNECT_STATE.get("error_kind") == "none":
                        _set_autoconnect_error_kind("internal_error")
                    _autoconnect_log(f"Échec générique de l’essai {idx}/{len(top_n)}.")

            _autoconnect_log(f"❌ Les {len(top_n)} tentatives ont échoué. Kill Switch toujours actif (aucune fuite IP).")
        except Exception:
            if AUTOCONNECT_STATE.get("attempt", 0) == 0:
                _set_catalogue_failure_kind("internal_error")
            _set_autoconnect_error_kind("internal_error")
            _autoconnect_log("❌ Échec générique de l’auto-connexion VPN Gate.")
        finally:
            AUTOCONNECT_STATE["running"] = False


def start_autoconnect(country="", max_attempts=7):
    if AUTOCONNECT_STATE["running"]:
        return {"ok": True, "started": False, "message": "Connexion automatique déjà en cours...", "state": AUTOCONNECT_STATE}
    max_attempts = max(1, min(int(max_attempts or 7), 15))
    t = threading.Thread(target=_run_autoconnect_worker, args=(country, max_attempts), daemon=True)
    t.start()
    return {"ok": True, "started": True, "message": f"Connexion automatique lancée (jusqu'à {max_attempts} essais).", "state": AUTOCONNECT_STATE}


def _resolve_ipv4_hosts(hosts, port):
    """Resolve one host class through the killable bounded DNS helper."""
    try:
        return resolve_ipv4_host_groups({"hosts": hosts}, port).get("hosts", [])
    except Exception:
        # A resolver failure must not leak its details or create partial rules.
        return []


def _validate_dns_group_result(resolved, groups):
    """Validate the complete grouped resolver result or discard it atomically."""
    group_names = tuple(groups)
    if not isinstance(resolved, dict) or set(resolved) != set(group_names):
        return None
    output = {}
    total = 0
    for group in group_names:
        addresses = resolved.get(group)
        if not isinstance(addresses, list) or (groups[group] and not addresses):
            return None
        validated = []
        seen = set()
        for raw_address in addresses:
            if not isinstance(raw_address, str):
                return None
            try:
                address = ipaddress.IPv4Address(raw_address)
            except Exception:
                return None
            canonical = str(address)
            if not address.is_global or canonical != raw_address or canonical in seen:
                return None
            seen.add(canonical)
            validated.append(canonical)
            total += 1
            if total > MAX_DNS_IPS:
                return None
        output[group] = validated
    return output


def _killswitch_failure_response(status=None):
    """Return a safe failure result, including policy state only when queryable."""
    try:
        if status is None:
            status = get_killswitch_status()
        state_known = bool(status.get("ok", True))
        active = bool(status.get("active")) if state_known else False
    except Exception:
        active = False
        state_known = False
    return {
        "ok": False,
        "active": active,
        "state_known": state_known,
        "error": "Impossible d'appliquer le kill switch.",
    }


def set_killswitch(enable=True):
    try:
        if enable:
            # One child/deadline covers every static destination class. Any
            # lookup failure discards all addresses but does not skip OUTPUT DROP.
            dns_groups = {
                "rpc": SENTINEL_RPC_HOSTS,
                "vpngate": VPNGATE_HOSTS,
                "lcd": SENTINEL_LCD_HOSTS,
            }
            try:
                resolved = resolve_ipv4_host_groups(
                    dns_groups,
                    443,
                )
                validated = _validate_dns_group_result(resolved, dns_groups)
                if validated is None:
                    validated = {name: [] for name in dns_groups}
                sentinel_rpc_ips = validated["rpc"]
                vpngate_ips = validated["vpngate"]
                lcd_ips = validated["lcd"]
            except Exception:
                sentinel_rpc_ips = []
                vpngate_ips = []
                lcd_ips = []
            cmds = [
                ["iptables", "-P", "OUTPUT", "DROP"],
                ["iptables", "-F", "OUTPUT"],
                ["iptables", "-A", "OUTPUT", "-o", "lo", "-j", "ACCEPT"],
                ["iptables", "-A", "OUTPUT", "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT"],
                ["iptables", "-A", "OUTPUT", "-o", "wg+", "-j", "ACCEPT"],
                ["iptables", "-A", "OUTPUT", "-o", "awg+", "-j", "ACCEPT"],
                ["iptables", "-A", "OUTPUT", "-o", "tun+", "-j", "ACCEPT"],
                ["iptables", "-A", "OUTPUT", "-o", "hyst+", "-j", "ACCEPT"],
                ["iptables", "-A", "OUTPUT", "-d", "10.0.0.0/8", "-j", "ACCEPT"],
                ["iptables", "-A", "OUTPUT", "-d", "172.16.0.0/12", "-j", "ACCEPT"],
                ["iptables", "-A", "OUTPUT", "-d", "192.168.0.0/16", "-j", "ACCEPT"],
            ]
            for ip in sentinel_rpc_ips:
                for port in (26657, 9090, 443):
                    cmds.append(["iptables", "-A", "OUTPUT", "-d", ip, "-p", "tcp", "--dport", str(port), "-j", "ACCEPT"])
            for ip in vpngate_ips:
                cmds.append(["iptables", "-A", "OUTPUT", "-d", ip, "-p", "tcp", "--dport", "443", "-j", "ACCEPT"])
            for ip in lcd_ips:
                cmds.append(["iptables", "-A", "OUTPUT", "-d", ip, "-p", "tcp", "--dport", "443", "-j", "ACCEPT"])
        else:
            cmds = [
                ["iptables", "-F", "OUTPUT"],
                ["iptables", "-P", "OUTPUT", "ACCEPT"],
            ]
        for c in cmds:
            result = run_cmd(c, timeout=5)
            if not isinstance(result, dict) or not result.get("ok"):
                return _killswitch_failure_response()
        status = get_killswitch_status()
        if not status.get("ok", True) or (enable and not status.get("active")):
            return _killswitch_failure_response(status)
        status["ok"] = True
        return status
    except Exception:
        return _killswitch_failure_response()


HTML_PAGE = """<!DOCTYPE html>
<html lang="fr">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Sentinel dVPN — Contrôle OSINT</title>
<style>
  :root {
    --bg: #0f172a; --card: #1e293b; --border: #334155;
    --text: #e2e8f0; --muted: #94a3b8;
    --ok: #22c55e; --warn: #f59e0b; --err: #ef4444; --accent: #38bdf8;
  }
  * { box-sizing: border-box; }
  body { margin: 0; font-family: system-ui, -apple-system, sans-serif; background: var(--bg); color: var(--text); padding: 24px; }
  .wrap { max-width: 1080px; margin: 0 auto; }
  header { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 12px; margin-bottom: 24px; border-bottom: 1px solid var(--border); padding-bottom: 16px; }
  h1 { margin: 0; font-size: 1.4rem; }
  .links a { color: var(--accent); text-decoration: none; margin-left: 14px; font-size: 0.92rem; }
  .links a:hover { text-decoration: underline; }
  .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 280px), 1fr)); gap: 16px; margin-bottom: 20px; }
  .card { background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 18px; }
  .card h2 { margin: 0 0 12px 0; font-size: 1.05rem; color: var(--accent); }
  .badge { display: inline-block; padding: 4px 10px; border-radius: 999px; font-size: 0.82rem; font-weight: 600; }
  .b-ok { background: rgba(34,197,94,.18); color: var(--ok); }
  .b-err { background: rgba(239,68,68,.18); color: var(--err); }
  .b-warn { background: rgba(245,158,11,.18); color: var(--warn); }
  .row { display: flex; gap: 10px; flex-wrap: wrap; align-items: center; margin-top: 10px; }
  input[type=text] { flex: 1; min-width: min(220px, 100%); max-width: 100%; background: #0b1220; border: 1px solid var(--border); color: var(--text); padding: 9px 12px; border-radius: 6px; font-family: monospace; }
  button { background: var(--accent); color: #0f172a; border: none; padding: 9px 14px; border-radius: 6px; font-weight: 600; cursor: pointer; }
  button.sec { background: #334155; color: var(--text); }
  button.danger { background: var(--err); color: #fff; }
  button:disabled { opacity: 0.5; cursor: wait; }
  pre { background: #0b1220; border: 1px solid var(--border); border-radius: 8px; padding: 12px; overflow-x: auto; font-size: 0.82rem; max-height: 320px; white-space: pre-wrap; word-break: break-word; }
  label { font-size: 0.9rem; color: var(--muted); display: flex; align-items: center; gap: 6px; }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <h1>🛡️ Sentinel dVPN — Passerelle OSINT Isolée</h1>
    <div class="links">
      <a href="http://127.0.0.1:8090" target="_blank">🛰️ Hub Central (8090)</a>
      <a href="http://127.0.0.1:5001" target="_blank">🕷️ SpiderFoot (5001)</a>
      <a href="http://127.0.0.1:8080" target="_blank">🔍 SearXNG (8080)</a>
      <a href="http://127.0.0.1:9000" target="_blank">🐳 Portainer (9000)</a>
    </div>
  </header>

  <div class="grid">
    <div class="card">
      <h2>État du Tunnel VPN</h2>
      <div id="vpn-status">Chargement...</div>
      <p id="autoconnect-error" role="status" aria-live="polite" hidden></p>
      <div class="row">
        <button class="sec" onclick="refreshStatus()">Actualiser</button>
        <button class="danger" onclick="disconnectVpn()">Déconnecter</button>
      </div>
    </div>

    <div class="card">
      <h2>Kill Switch (iptables)</h2>
      <div id="ks-status">Chargement...</div>
      <div class="row">
        <button onclick="toggleKillswitch(true)">Activer Kill Switch</button>
        <button class="sec" onclick="toggleKillswitch(false)">Désactiver (temporaire)</button>
      </div>
    </div>

    <div class="card">
      <h2>IP Publique Sortante</h2>
      <div id="ip-status">Vérification...</div>
      <p style="font-size:0.82rem;color:var(--muted);margin-bottom:0;">
        Partagée avec SpiderFoot via le namespace réseau du Pod.
      </p>
    </div>
  </div>

  <div class="card" style="margin-bottom: 20px;">
    <h2>Connexion à un nœud Sentinel dVPN</h2>
    <div class="row">
      <input type="text" id="node-addr" placeholder="Adresse du nœud (ex: sentnode1...)">
      <button onclick="connectNode()">Connecter</button>
    </div>
    <pre id="action-log" style="margin-top:12px;">Prêt.</pre>
  </div>

  <div class="card" style="margin-bottom: 20px;">
    <h2>Nœuds Communautaires Sentinel</h2>
    <div class="row">
      <label><input type="checkbox" id="free-only" checked> Filtrer les nœuds gratuits (0 udvpn)</label>
      <button onclick="loadNodes()">Lister les nœuds</button>
    </div>
    <pre id="nodes-output" style="margin-top:12px;">Cliquez sur « Lister les nœuds » pour interroger le réseau Sentinel.</pre>
  </div>

  <div class="card">
    <h2>Portefeuille local (Keys)</h2>
    <pre id="keys-output">Chargement...</pre>
  </div>
</div>

<script>
const AUTOCONNECT_ERROR_MESSAGES = Object.freeze({
  none: '',
  catalogue_unavailable: 'Le catalogue VPN Gate est temporairement indisponible.',
  catalogue_empty: 'Aucun tunnel gratuit n’est disponible pour ce filtre.',
  profile_rejected: 'Le profil VPN proposé a été rejeté.',
  profile_cleanup_failed: 'Impossible de nettoyer le profil VPN temporaire.',
  profile_write_failed: 'Impossible de préparer le profil VPN temporaire.',
  firewall_rule_failed: 'Le pare-feu n’a pas autorisé le tunnel.',
  openvpn_start_failed: 'OpenVPN n’a pas pu démarrer.',
  openvpn_exited_early: 'OpenVPN s’est arrêté avant l’établissement du tunnel.',
  tun_state_check_failed: 'Impossible de vérifier l’interface du tunnel.',
  tun_timeout: 'Le tunnel ne s’est pas établi dans le délai prévu.',
  egress_verification_failed: 'La connectivité via le tunnel n’a pas pu être vérifiée.',
  cleanup_failed: 'Le nettoyage sécurisé du tunnel a échoué.',
  internal_error: 'La connexion a échoué; les détails sont masqués.'
});

function renderAutoconnectError(kind) {
  const status = document.getElementById('autoconnect-error');
  const message = Object.prototype.hasOwnProperty.call(AUTOCONNECT_ERROR_MESSAGES, kind)
    ? AUTOCONNECT_ERROR_MESSAGES[kind]
    : AUTOCONNECT_ERROR_MESSAGES.internal_error;
  status.textContent = message;
  status.hidden = !message;
}

async function api(path, opts) {
  const r = await fetch(path, opts);
  return await r.json();
}

async function refreshStatus() {
  const data = await api('/api/status');
  renderAutoconnectError(data.autoconnect && data.autoconnect.error_kind);
  const ifaces = data.interfaces || [];
  document.getElementById('vpn-status').innerHTML = ifaces.length
    ? ifaces.map(i => `<span class="badge b-ok">${i.name} (${i.state})</span>`).join(' ')
    : '<span class="badge b-warn">Aucun tunnel actif</span>';

  document.getElementById('ks-status').innerHTML = data.killswitch.active
    ? '<span class="badge b-ok">ACTIF (OUTPUT DROP)</span>'
    : '<span class="badge b-err">DÉSACTIVÉ</span>';

  document.getElementById('ip-status').innerHTML = data.public_ip.reachable
    ? `<span class="badge b-ok">${data.public_ip.ip}</span>`
    : `<span class="badge b-warn">${data.public_ip.ip}</span>`;

  document.getElementById('keys-output').textContent =
    data.keys.stdout || data.keys.stderr || 'Aucune clé trouvée.';
}

async function loadNodes() {
  const free = document.getElementById('free-only').checked ? '1' : '0';
  document.getElementById('nodes-output').textContent = 'Interrogation du réseau Sentinel...';
  const data = await api('/api/nodes?free=' + free);
  document.getElementById('nodes-output').textContent = data.output || 'Aucun résultat.';
}

async function connectNode() {
  const addr = document.getElementById('node-addr').value.trim();
  if (!addr) return;
  document.getElementById('action-log').textContent = 'Connexion à ' + addr + '...';
  const data = await api('/api/connect', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({address: addr})
  });
  document.getElementById('action-log').textContent = data.output || (data.ok ? 'Connecté.' : 'Échec.');
  refreshStatus();
}

async function disconnectVpn() {
  document.getElementById('action-log').textContent = 'Déconnexion...';
  const data = await api('/api/disconnect', {method: 'POST'});
  document.getElementById('action-log').textContent = data.output || 'Déconnecté.';
  refreshStatus();
}

async function toggleKillswitch(enable) {
  await api('/api/killswitch', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({enable})
  });
  refreshStatus();
}

refreshStatus();
</script>
</body>
</html>
"""


class Handler(BaseHTTPRequestHandler):
    def _send_json(self, payload, status=200):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _send_html(self, content, status=200):
        body = content.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parsed = urlparse(self.path)
        if parsed.path == "/health":
            self._send_json({"ok": True, "service": "sentinel-webui"})
        elif parsed.path == "/":
            self._send_html(HTML_PAGE)
        elif parsed.path == "/api/status":
            self._send_json({
                "cli": CLI_BIN,
                "interfaces": get_vpn_interfaces(),
                "killswitch": get_killswitch_status(),
                "public_ip": get_public_ip(),
                "keys": get_keys(),
                "autoconnect": _project_autoconnect_status(AUTOCONNECT_STATE),
            })
        elif parsed.path == "/api/autoconnect/status":
            self._send_json(_project_autoconnect_status(AUTOCONNECT_STATE))
        elif parsed.path == "/api/nodes":
            qs = parse_qs(parsed.query, keep_blank_values=True)
            free_only = qs.get("free", ["1"])[0] == "1"
            cursor_values = qs.get("cursor", [])
            if len(cursor_values) > 1:
                self._send_json(_query_nodes_cursor_error())
            else:
                cursor = cursor_values[0] if cursor_values else None
                self._send_json(query_nodes(free_only=free_only, cursor=cursor))
        else:
            self._send_json({"error": "Not found"}, status=404)

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length).decode("utf-8") if length > 0 else "{}"
        try:
            body = json.loads(raw) if raw else {}
        except json.JSONDecodeError:
            body = {}

        if self.path == "/api/autoconnect":
            country = str(body.get("country", "")).strip()
            max_attempts = int(body.get("max_attempts", 7))
            result = start_autoconnect(country=country, max_attempts=max_attempts)
            if isinstance(result, dict) and "state" in result:
                result = dict(result)
                result["state"] = _project_autoconnect_status(result["state"])
            self._send_json(result)
        elif self.path == "/api/connect":
            self._send_json(connect_node(str(body.get("address", "")).strip()))
        elif self.path == "/api/disconnect":
            self._send_json(disconnect_vpn())
        elif self.path == "/api/killswitch":
            self._send_json(set_killswitch(bool(body.get("enable", True))))
        else:
            self._send_json({"error": "Not found"}, status=404)

    def log_message(self, fmt, *args):
        message = re.sub(r"(?i)([?&]cursor=)[^&\s\"']*", r"\1[redacted]", fmt % args)
        print(f"[sentinel-webui] {self.address_string()} - {message}", flush=True)


if __name__ == "__main__":
    def _handle_sigterm(signum, frame):
        print("[sentinel-webui] Arrêt propre (SIGTERM).", flush=True)
        disconnect_vpn()
        sys.exit(0)

    signal.signal(signal.SIGTERM, _handle_sigterm)
    signal.signal(signal.SIGINT, _handle_sigterm)

    if AUTO_CONNECT_VPN:
        print("[sentinel-webui] AUTO_CONNECT_VPN=true : lancement automatique du meilleur tunnel gratuit (7 essais)...", flush=True)
        start_autoconnect(country="", max_attempts=7)

    server = ThreadingHTTPServer(("0.0.0.0", WEB_PORT), Handler)
    print(f"[sentinel-webui] Listening on 0.0.0.0:{WEB_PORT} (CLI={CLI_BIN})", flush=True)
    server.serve_forever()
