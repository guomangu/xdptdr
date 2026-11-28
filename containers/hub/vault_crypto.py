#!/usr/bin/env python3
"""
Scellement cryptographique SHA-256 / HMAC-SHA256 pour le Coffre OSINT (Lot 5).
100 % bibliothèque standard Python 3.11.
"""

import hashlib
import hmac
import os
from datetime import datetime, timezone
from pathlib import Path


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def get_or_create_secret_key(data_dir: Path, secret_key_path: Path) -> bytes:
    """Génère ou lit la clé secrète HMAC 32 octets (permissions 0600)."""
    data_dir.mkdir(parents=True, exist_ok=True)
    if secret_key_path.exists():
        raw = secret_key_path.read_text(encoding="utf-8").strip()
        if len(raw) >= 32:
            return raw.encode("utf-8")
    new_hex = os.urandom(32).hex()
    secret_key_path.write_text(new_hex + "\n", encoding="utf-8")
    try:
        os.chmod(secret_key_path, 0o600)
    except OSError:
        pass
    return new_hex.encode("utf-8")


def compute_hmac_seal(sha256_content: str, utc_timestamp: str, vpn_ip: str, target: str, key: bytes) -> str:
    """Calcule le scellement HMAC-SHA256 sur (sha256_contenu + utc_timestamp + vpn_ip + target)."""
    msg = f"{sha256_content}|{utc_timestamp}|{vpn_ip}|{target}".encode("utf-8")
    return hmac.new(key, msg, hashlib.sha256).hexdigest()


def format_integrity_block(sha256_content: str, utc_timestamp: str, vpn_ip: str, hmac_seal: str) -> str:
    return (
        "=== PREUVE D'INTÉGRITÉ OSINT HUB ===\n"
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
