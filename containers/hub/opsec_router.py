#!/usr/bin/env python3
"""
Routeur OPSEC unifié (Sentinel + Tor) — plan d'amélioration §6.

Centralise la classification du trafic par niveau de risque et la politique de
routage réseau (globale ou par connecteur) :
  - LEVEL_3_DARKWEB      (.onion, leaks, moteurs darkweb) -> Tor SOCKS5 obligatoire,
                         fail-closed si le circuit Tor est indisponible.
  - LEVEL_2_ACTIVE_OSINT (SOCMINT, scraping cible, netrecon) -> dVPN Sentinel ou Tor.
  - LEVEL_1_PUBLIC_API   (registres publics sans clé) -> cache keyless puis sortie
                         dVPN/clearnet configurée.

Auto-cicatrisation : sur HTTP 403/429 (ou défi anti-bot), déclenche une rotation
de circuit Tor (NEWNYM via `tor_control.py`) avec backoff exponentiel et publie
une alerte SSE (`opsec.alert`) consommée par `02-health-sentinel.js`.
100 % bibliothèque standard Python 3.11.
"""

import asyncio
import os
import re
import socket
import threading
import time

import sse_bus
import tor_control

LEVEL_1_PUBLIC_API = "LEVEL_1_PUBLIC_API"
LEVEL_2_ACTIVE_OSINT = "LEVEL_2_ACTIVE_OSINT"
LEVEL_3_DARKWEB = "LEVEL_3_DARKWEB"

LEVELS = (LEVEL_1_PUBLIC_API, LEVEL_2_ACTIVE_OSINT, LEVEL_3_DARKWEB)

POLICIES = ("strict_tor", "sentinel_dvpn", "hybrid")

POLICY_DEFAULT = os.environ.get("HUB_OPSEC_POLICY", "hybrid")

TOR_SOCKS5 = os.environ.get("TOR_SOCKS5", "socks5h://127.0.0.1:9050")
TOR_CONTROL_HOST = os.environ.get("TOR_CONTROL_HOST", "127.0.0.1")
TOR_CONTROL_PORT = int(os.environ.get("TOR_CONTROL_PORT", "9051"))
TOR_SOCKS_PORT = int(os.environ.get("TOR_SOCKS_PORT", "9050"))

_ONION_RE = re.compile(r"\.onion($|/|:)", re.IGNORECASE)
_DARKWEB_KEYWORDS = (
    "ahmia", "torch", "haystak", "tor66", "darkweb", "onion",
    "leak", "dump", "pastebin", "breach",
)
_ACTIVE_OSINT_KEYWORDS = (
    "socmint", "maigret", "holehe", "netrecon", "subdomain", "crawl",
    "scrape", "renderer", "screenshot", "forensics", "inspect",
)

_lock = threading.Lock()
_global_policy = POLICY_DEFAULT if POLICY_DEFAULT in POLICIES else "hybrid"
_connector_policies = {}
_block_counters = {}


def classify_traffic(target: str, connector: str = "") -> str:
    """Classe une cible/URL ou un connecteur en niveau de risque (déterministe)."""
    t = str(target or "").strip().lower()
    conn = str(connector or "").strip().lower()
    if _ONION_RE.search(t) or any(k in t for k in ("ahmia", "torch", "haystak", "tor66")):
        return LEVEL_3_DARKWEB
    if any(k in conn for k in ("darkweb", "onion")) or "darkweb" in t:
        return LEVEL_3_DARKWEB
    if any(k in conn for k in ("socmint", "netrecon", "renderer", "forensics", "crawl", "scrape")):
        return LEVEL_2_ACTIVE_OSINT
    if any(k in t for k in _ACTIVE_OSINT_KEYWORDS):
        return LEVEL_2_ACTIVE_OSINT
    return LEVEL_1_PUBLIC_API


def get_policy(connector: str = "") -> str:
    with _lock:
        if connector and connector in _connector_policies:
            return _connector_policies[connector]
        return _global_policy


def set_policy(mode: str, connector: str = "") -> dict:
    """Définit le mode réseau global ou par connecteur (strict_tor|sentinel_dvpn|hybrid)."""
    mode = str(mode or "").strip().lower()
    if mode not in POLICIES:
        return {"ok": False, "error": f"Politique inconnue : {mode!r}", "policies": list(POLICIES)}
    with _lock:
        if connector:
            _connector_policies[str(connector)] = mode
        else:
            global _global_policy
            _global_policy = mode
    return {"ok": True, "policy": mode, "connector": connector or "*", "global": not bool(connector)}


def route_for(target: str, connector: str = "") -> dict:
    """
    Retourne la route réseau effective pour une cible : {level, route, fail_closed}.
    LEVEL_3_DARKWEB en mode strict_tor/hybrid -> Tor SOCKS5, fail-closed si Tor down.
    """
    level = classify_traffic(target, connector)
    policy = get_policy(connector)
    if level == LEVEL_3_DARKWEB:
        route = "tor_socks5"
        fail_closed = True
    elif level == LEVEL_2_ACTIVE_OSINT:
        route = "tor_socks5" if policy == "strict_tor" else "sentinel_dvpn"
        fail_closed = policy == "strict_tor"
    else:
        route = "tor_socks5" if policy == "strict_tor" else "sentinel_dvpn"
        fail_closed = False
    return {
        "level": level,
        "policy": policy,
        "route": route,
        "proxy": TOR_SOCKS5 if route == "tor_socks5" else None,
        "fail_closed": fail_closed,
        "tor_available": tor_available(),
    }


def tor_available(timeout: float = 1.0) -> bool:
    """Sonde rapide du port SOCKS5 Tor (fail-closed LEVEL_3)."""
    try:
        with socket.create_connection((TOR_CONTROL_HOST, TOR_SOCKS_PORT), timeout=timeout):
            return True
    except OSError:
        return False


def tor_control_available(timeout: float = 1.0) -> bool:
    try:
        with socket.create_connection((TOR_CONTROL_HOST, TOR_CONTROL_PORT), timeout=timeout):
            return True
    except OSError:
        return False


def ensure_route(target: str, connector: str = "") -> dict:
    """
    Vérifie qu'une route est utilisable ; si fail-closed et Tor indisponible,
    retourne {ok: False, blocked: True} (aucune requête ne sort en clair).
    """
    route = route_for(target, connector)
    if route["fail_closed"] and route["route"] == "tor_socks5" and not route["tor_available"]:
        return {"ok": False, "blocked": True, "reason": "Tor indisponible — fail-closed (LEVEL_3_DARKWEB)", **route}
    return {"ok": True, **route}


def rotate_tor_circuit(wait: bool = False) -> dict:
    """SIGNAL NEWNYM via tor_control (cooldown géré), retourne {ok, renew_count}."""
    try:
        mgr = tor_control.get_tor_manager()
        ok = asyncio.run(mgr.renew_circuit(wait=wait))
        return {"ok": bool(ok), "renew_count": mgr.renew_count, "cooldown_sec": mgr.cooldown}
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


def handle_blocked_status(status, inv_id: str = "", target: str = "") -> dict:
    """
    Auto-cicatrisation sur HTTP 403/429 : rotation NEWNYM avec backoff exponentiel
    (via tor_control.make_backoff_delay) + alerte SSE `opsec.alert`.
    Retourne {handled, rotated, backoff_sec}.
    """
    try:
        code = int(status)
    except (TypeError, ValueError):
        return {"handled": False, "rotated": False}
    if code not in (403, 429):
        return {"handled": False, "rotated": False}
    key = f"{target}:{code}"
    with _lock:
        attempt = _block_counters.get(key, 0)
        _block_counters[key] = attempt + 1
        if len(_block_counters) > 256:
            _block_counters.clear()
            _block_counters[key] = 1
            attempt = 0
    backoff = tor_control.make_backoff_delay(attempt)
    rotated = False
    if tor_control_available():
        rotated = bool(rotate_tor_circuit(wait=False).get("ok"))
    alert = {
        "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "status": code,
        "target": str(target or "")[:200],
        "attempt": attempt,
        "backoff_sec": round(backoff, 3),
        "rotated": rotated,
        "level": classify_traffic(target),
    }
    try:
        sse_bus.publish(str(inv_id or "_global"), "opsec.alert", alert)
    except Exception:
        pass
    return {"handled": True, "rotated": rotated, "backoff_sec": round(backoff, 3), "attempt": attempt, "alert": alert}


def reset_block_counters() -> None:
    with _lock:
        _block_counters.clear()
