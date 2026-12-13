#!/usr/bin/env python3
"""
Scellement cryptographique SHA-256 / HMAC-SHA256 pour le Coffre OSINT (Lot 5).
100 % bibliothèque standard Python 3.11.
"""

import hashlib
import hmac
import json
import os
import re
import stat
from datetime import datetime, timezone
from pathlib import Path


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def get_or_create_secret_key(data_dir: Path, secret_key_path: Path) -> bytes:
    """Génère ou lit la clé secrète HMAC 32 octets (permissions 0600)."""
    # Import local avoids coupling the schema/storage module back to this crypto
    # module during application startup.
    import vault_storage

    data_root = vault_storage.ensure_private_dir(data_dir)
    key_path = vault_storage.resolve_under_root(data_root, secret_key_path, allow_absolute=True)
    try:
        fd = os.open(key_path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except FileNotFoundError:
        fd = None
    if fd is not None:
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode):
                raise ValueError("vault HMAC key path is not a regular file")
            os.fchmod(fd, 0o600)
            raw_bytes = os.read(fd, 66)
        finally:
            os.close(fd)
        try:
            raw = raw_bytes.decode("ascii")
        except UnicodeDecodeError as exc:
            raise ValueError("vault HMAC key is malformed; key preserved for recovery") from exc
        if raw.endswith("\n"):
            raw = raw[:-1]
        if not re.fullmatch(r"[0-9a-fA-F]{64}", raw):
            raise ValueError("vault HMAC key is malformed; key preserved for recovery")
        return raw.encode("ascii")
    new_hex = os.urandom(32).hex()
    if not vault_storage.atomic_create_private(key_path, new_hex + "\n", root=data_root):
        # Another process won the first-create race; always return the on-disk key.
        return get_or_create_secret_key(data_root, key_path)
    return new_hex.encode("utf-8")


def compute_hmac_seal(sha256_content: str, utc_timestamp: str, vpn_ip: str, target: str, key: bytes) -> str:
    """Calcule le scellement HMAC-SHA256 sur (sha256_contenu + utc_timestamp + vpn_ip + target)."""
    msg = f"{sha256_content}|{utc_timestamp}|{vpn_ip}|{target}".encode("utf-8")
    return hmac.new(key, msg, hashlib.sha256).hexdigest()


def compute_archive_hmac_seal(
    *, sha256_content: str, text_sha256: str, screenshot_sha256: str,
    utc_timestamp: str, vpn_ip: str, target: str, url: str, title: str,
    inv_id: str, archive_id: str, html_path: str, text_path: str,
    screenshot_path: str, key: bytes, source_snapshot_path: str = "",
) -> str:
    """Version 2 archive seal covering content, sidecars and archive metadata."""
    payload = {
        "version": 2,
        "sha256_content": str(sha256_content or ""),
        "text_sha256": str(text_sha256 or ""),
        "screenshot_sha256": str(screenshot_sha256 or ""),
        "utc_timestamp": str(utc_timestamp or ""),
        "vpn_ip": str(vpn_ip or ""),
        "target": str(target or ""),
        "url": str(url or ""),
        "title": str(title or ""),
        "inv_id": str(inv_id or ""),
        "archive_id": str(archive_id or ""),
        "html_path": str(html_path or ""),
        "text_path": str(text_path or ""),
        "screenshot_path": str(screenshot_path or ""),
        "source_snapshot_path": str(source_snapshot_path or ""),
    }
    message = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hmac.new(key, b"xdptdr:archive-seal:v2\0" + message, hashlib.sha256).hexdigest()


def format_integrity_block(sha256_content: str, utc_timestamp: str, vpn_ip: str, hmac_seal: str, seal_version=1) -> str:
    version_line = f"SEAL-VERSION   : {int(seal_version)}\n" if int(seal_version or 1) > 1 else ""
    return (
        "=== PREUVE D'INTÉGRITÉ OSINT HUB ===\n"
        f"{version_line}"
        f"SHA256-CONTENT : {sha256_content}\n"
        f"TIMESTAMP-UTC  : {utc_timestamp}\n"
        f"VPN-EXIT-IP    : {vpn_ip}\n"
        f"HMAC-SEAL      : {hmac_seal}\n"
        "===================================="
    )


def seal_export_content(raw_bytes: bytes, vpn_ip: str, target: str, key: bytes, ts: str = "") -> dict:
    """Calcule l'empreinte SHA-256 et le scellement HMAC-SHA256 pour un export (.md ou .json)."""
    sha_hex = hashlib.sha256(raw_bytes).hexdigest()
    timestamp = ts or utc_now_iso()
    seal = compute_hmac_seal(sha_hex, timestamp, vpn_ip, target, key)
    return {
        "sha256": sha_hex,
        "timestamp_utc": timestamp,
        "vpn_ip": vpn_ip,
        "hmac_seal": seal,
        "block": format_integrity_block(sha_hex, timestamp, vpn_ip, seal),
    }
