#!/usr/bin/env python3
"""Bounded, fail-closed resolver for the Sentinel kill-switch host allowlists.

Each public call starts one child process for all host groups. The parent owns
the monotonic deadline and bounds stdout while reading it, so a blocking libc
resolver or unexpectedly large child output cannot hold the caller indefinitely
or grow its buffer without limit.
"""

from __future__ import annotations

import ipaddress
import json
import math
import os
import re
import selectors
import socket
import subprocess
import sys
import time
from collections.abc import Iterable, Mapping

# One absolute monotonic budget for the entire RPC/VPNGate/LCD batch.
DEFAULT_RESOLUTION_TIMEOUT_SECONDS = 3.0
MAX_RESOLUTION_TIMEOUT_SECONDS = 10.0
MAX_DNS_HOST_GROUPS = 8
MAX_DNS_HOSTS = 64
MAX_DNS_IPS = 128
MAX_DNS_GROUP_NAME_LENGTH = 16
MAX_DNS_HOSTNAME_LENGTH = 253
READ_CHUNK_BYTES = 256

_GROUP_RE = re.compile(r"^[a-z][a-z0-9_]{0,15}$")
_HOST_LABEL_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")


def _empty_result(group_names: Iterable[str]) -> dict[str, list[str]]:
    return {name: [] for name in group_names}


def _valid_hostname(host: object) -> bool:
    if not isinstance(host, str) or not host or len(host) > MAX_DNS_HOSTNAME_LENGTH:
        return False
    if not host.isascii() or host.endswith("."):
        return False
    labels = host.split(".")
    return all(_HOST_LABEL_RE.fullmatch(label) for label in labels)


def _normalize_groups(groups: object):
    """Return validated groups and safe group names, or None without details."""
    if not isinstance(groups, Mapping) or not groups or len(groups) > MAX_DNS_HOST_GROUPS:
        return None
    normalized: dict[str, list[str]] = {}
    host_count = 0
    for name, hosts in groups.items():
        if not isinstance(name, str) or not _GROUP_RE.fullmatch(name):
            return None
        if isinstance(hosts, (str, bytes)):
            return None
        try:
            host_list = []
            for host in hosts:
                if host_count + len(host_list) >= MAX_DNS_HOSTS or not _valid_hostname(host):
                    return None
                host_list.append(host)
        except Exception:
            return None
        host_count += len(host_list)
        normalized[name] = list(dict.fromkeys(host_list))
    return normalized


def _resolve_groups_in_worker_impl(groups: Mapping[str, list[str]], port: int, max_ips: int):
    """Resolve all groups atomically; any lookup or validation error fails all."""
    resolved: dict[str, list[str]] = {}
    total = 0
    for group, hosts in groups.items():
        group_ips: set[str] = set()
        try:
            for host in hosts:
                records = socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_STREAM)
                if not records:
                    raise ValueError
                for record in records:
                    address = ipaddress.IPv4Address(record[4][0])
                    if not address.is_global:
                        raise ValueError
                    group_ips.add(str(address))
                    if len(group_ips) + total > max_ips:
                        raise ValueError
        except Exception:
            # Never expose a resolver exception or a host/address from it.
            raise ValueError("DNS resolution failed") from None
        if hosts and not group_ips:
            raise ValueError("DNS resolution failed") from None
        ips = sorted(group_ips)
        total += len(ips)
        resolved[group] = ips
    return resolved


def _resolve_groups_in_worker(groups: Mapping[str, list[str]], port: int, max_ips: int):
    """Hide every resolver/parsing exception behind one safe error category."""
    try:
        return _resolve_groups_in_worker_impl(groups, port, max_ips)
    except Exception:
        raise ValueError("DNS resolution failed") from None


def _encode_worker_result(result: Mapping[str, list[str]], max_ips: int) -> bytes:
    lines = []
    count = 0
    for group in sorted(result):
        for value in result[group]:
            address = ipaddress.IPv4Address(value)
            if not address.is_global or str(address) != value:
                raise ValueError("invalid resolver result")
            count += 1
            if count > max_ips:
                raise ValueError("too many IPv4 results")
            lines.append(f"{group} {address}")
    if not lines:
        return b""
    return ("\n".join(lines) + "\n").encode("ascii")


def _worker_command(port: int, max_ips: int, groups_json: str) -> list[str]:
    """Build the only child command used by the bounded parent."""
    return [sys.executable, os.path.abspath(__file__), "--worker", str(port), str(max_ips), groups_json]


def _kill_and_reap(process) -> None:
    try:
        if process.poll() is None:
            process.kill()
    except Exception:
        try:
            process.terminate()
        except Exception:
            pass
    try:
        process.wait(timeout=0.5)
    except Exception:
        pass


def _read_bounded_output(process, deadline: float, max_output_bytes: int):
    """Read stdout incrementally; return bytes or None on timeout/overflow."""
    stream = process.stdout
    if stream is None:
        return None
    selector = selectors.DefaultSelector()
    buffer = bytearray()
    try:
        os.set_blocking(stream.fileno(), False)
        selector.register(stream, selectors.EVENT_READ)
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return None
            events = selector.select(remaining)
            if not events:
                return None
            for key, _mask in events:
                chunk = os.read(key.fileobj.fileno(), min(READ_CHUNK_BYTES, max_output_bytes - len(buffer) + 1))
                if not chunk:
                    try:
                        remaining = deadline - time.monotonic()
                        if remaining <= 0:
                            return None
                        if process.wait(timeout=remaining) != 0:
                            return None
                    except Exception:
                        return None
                    return bytes(buffer)
                if len(buffer) + len(chunk) > max_output_bytes:
                    return None
                buffer.extend(chunk)
    except Exception:
        return None
    finally:
        try:
            selector.close()
        except Exception:
            pass


def _parse_worker_output(data: bytes, groups: Mapping[str, list[str]], max_ips: int):
    """Validate the entire bounded child response or reject it atomically."""
    max_line_bytes = MAX_DNS_GROUP_NAME_LENGTH + 1 + 15 + 1
    max_output_bytes = max_ips * max_line_bytes
    if not isinstance(data, bytes) or len(data) > max_output_bytes:
        return None
    if not data:
        if any(hosts for hosts in groups.values()):
            return None
        return _empty_result(groups)
    if not data.endswith(b"\n"):
        return None
    try:
        text = data.decode("ascii", errors="strict")
    except Exception:
        return None

    result = _empty_result(groups)
    seen: set[tuple[str, str]] = set()
    count = 0
    for line in text[:-1].split("\n"):
        parts = line.split(" ")
        if len(parts) != 2 or parts[0] not in result or not groups[parts[0]]:
            return None
        group, raw_address = parts
        try:
            address = ipaddress.IPv4Address(raw_address)
        except Exception:
            return None
        canonical = str(address)
        if not address.is_global or canonical != raw_address or (group, canonical) in seen:
            return None
        count += 1
        if count > max_ips:
            return None
        result[group].append(canonical)
        seen.add((group, canonical))

    for group, hosts in groups.items():
        if hosts and not result[group]:
            return None
    return {group: sorted(ips) for group, ips in result.items()}


def resolve_ipv4_host_groups(
    groups: Mapping[str, Iterable[str]],
    port: int,
    *,
    timeout: float = DEFAULT_RESOLUTION_TIMEOUT_SECONDS,
    max_ips: int = MAX_DNS_IPS,
) -> dict[str, list[str]]:
    """Resolve all named host groups under one killable deadline.

    Any invalid input, lookup error, timeout, non-zero child exit, excessive or
    malformed output returns empty lists for every safe group name. The helper
    never returns partial DNS results or child error text.
    """
    try:
        safe_names = [
            name for name in groups.keys()
            if isinstance(name, str) and _GROUP_RE.fullmatch(name)
        ] if isinstance(groups, Mapping) else []
        empty = _empty_result(safe_names)
        normalized = _normalize_groups(groups)
    except Exception:
        return {}
    if normalized is None:
        return empty
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        return empty
    if isinstance(max_ips, bool) or not isinstance(max_ips, int) or not 1 <= max_ips <= MAX_DNS_IPS:
        return empty
    if isinstance(timeout, bool):
        return empty
    try:
        timeout_value = float(timeout)
    except Exception:
        return empty
    if not math.isfinite(timeout_value) or not 0 < timeout_value <= MAX_RESOLUTION_TIMEOUT_SECONDS:
        return empty
    if not any(normalized.values()):
        return empty

    max_output_bytes = max_ips * (MAX_DNS_GROUP_NAME_LENGTH + 1 + 15 + 1)
    deadline = time.monotonic() + timeout_value
    process = None
    try:
        groups_json = json.dumps(normalized, separators=(",", ":"), ensure_ascii=True)
        command = _worker_command(port, max_ips, groups_json)
        process = subprocess.Popen(
            command,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            close_fds=True,
            bufsize=0,
        )
        if time.monotonic() >= deadline:
            _kill_and_reap(process)
            return empty
        output = _read_bounded_output(process, deadline, max_output_bytes)
        if output is None:
            _kill_and_reap(process)
            return empty
        result = _parse_worker_output(output, normalized, max_ips)
        if result is None:
            _kill_and_reap(process)
            return empty
        return result
    except Exception:
        if process is not None:
            _kill_and_reap(process)
        return empty
    finally:
        if process is not None:
            try:
                if process.stdout is not None:
                    process.stdout.close()
            except Exception:
                pass


def resolve_ipv4_hosts(
    hosts: Iterable[str],
    port: int,
    *,
    timeout: float = DEFAULT_RESOLUTION_TIMEOUT_SECONDS,
    max_ips: int = MAX_DNS_IPS,
) -> list[str]:
    """Convenience wrapper for a single host group."""
    result = resolve_ipv4_host_groups({"hosts": hosts}, port, timeout=timeout, max_ips=max_ips)
    return result.get("hosts", [])


def _parse_cli_groups(arguments: list[str]):
    if not arguments or len(arguments) % 2:
        return None
    groups = {}
    for index in range(0, len(arguments), 2):
        name, raw_hosts = arguments[index], arguments[index + 1]
        if not isinstance(name, str) or not _GROUP_RE.fullmatch(name):
            return None
        groups[name] = raw_hosts.split()
    return groups


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    try:
        if len(args) == 4 and args[0] == "--worker":
            port = int(args[1], 10)
            max_ips = int(args[2], 10)
            groups = json.loads(args[3])
            normalized = _normalize_groups(groups)
            if normalized is None or not 1 <= port <= 65535 or not 1 <= max_ips <= MAX_DNS_IPS:
                return 2
            result = _resolve_groups_in_worker(normalized, port, max_ips)
            encoded = _encode_worker_result(result, max_ips)
            if len(encoded) > max_ips * (MAX_DNS_GROUP_NAME_LENGTH + 1 + 15 + 1):
                return 2
            sys.stdout.buffer.write(encoded)
            sys.stdout.buffer.flush()
            return 0
        if len(args) >= 4 and args[0] == "--resolve":
            port = int(args[1], 10)
            max_ips = int(args[2], 10)
            groups = _parse_cli_groups(args[3:])
            if groups is None:
                return 2
            result = resolve_ipv4_host_groups(groups, port, max_ips=max_ips)
            lines = [f"{group} {address}" for group, addresses in sorted(result.items()) for address in addresses]
            sys.stdout.write("\n".join(lines) + ("\n" if lines else ""))
            sys.stdout.flush()
            return 0
    except Exception:
        return 2
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
