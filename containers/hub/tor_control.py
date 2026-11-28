#!/usr/bin/env python3
"""
LOT 1 — Contrôleur de circuits Tor via le ControlPort (SIGNAL NEWNYM).

Communication asynchrone 100 % stdlib (`asyncio.open_connection`) avec le
ControlPort du démon Tor (`osint-tor`, port interne 9051, aucun port publié
sur l'hôte : confinement réseau préservé).

- `TorCircuitManager.renew_circuit()` envoie `AUTHENTICATE ""` + `SIGNAL
  NEWNYM` + `QUIT`, vérifie la réponse `250 OK` et impose un cooldown de
  10 s minimum entre deux rotations (anti-saturation du démon Tor).
- `RateLimitHandler` déclenche automatiquement une rotation sur réception
  d'un statut HTTP 403/429 (rate-limiting des moteurs Clearnet/Dark Web).

100 % bibliothèque standard Python 3.11.
"""

import asyncio
import os
import random
import re
import time

TOR_CONTROL_HOST = os.environ.get("TOR_CONTROL_HOST", "127.0.0.1")
TOR_CONTROL_PORT = int(os.environ.get("TOR_CONTROL_PORT", "9051"))
NEWNYM_COOLDOWN_SEC = float(os.environ.get("TOR_NEWNYM_COOLDOWN_SEC", "10"))

_CONTROL_LINE_RE = re.compile(r"^(\d{3})([ -]?)(.*)$")


def parse_control_reply(data) -> dict:
    """
    Parse une réponse du protocole de contrôle Tor (lignes `NNN[- ]texte`).
    Retourne {"ok": bool, "codes": [int], "lines": [str]}.
    `ok` vaut True si au moins une ligne a été lue et si toutes les lignes
    finales sont des succès `250`.
    """
    if isinstance(data, bytes):
        text = data.decode("iso-8859-1", errors="replace")
    else:
        text = str(data or "")
    lines = [ln for ln in text.split("\r\n") if ln.strip()]
    codes = []
    for ln in lines:
        m = _CONTROL_LINE_RE.match(ln.strip())
        if m:
            codes.append(int(m.group(1)))
    ok = bool(codes) and all(c == 250 for c in codes)
    return {"ok": ok, "codes": codes, "lines": lines}


class TorCircuitManager:
    """Client asynchrone du ControlPort Tor avec cooldown anti-rotation."""

    def __init__(self, host=None, port=None, cooldown=None, now_fn=None, opener=None):
        self.host = host or TOR_CONTROL_HOST
        self.port = int(port or TOR_CONTROL_PORT)
        self.cooldown = float(NEWNYM_COOLDOWN_SEC if cooldown is None else cooldown)
        self._now = now_fn or time.monotonic
        self._opener = opener or asyncio.open_connection
        self._lock = asyncio.Lock()
        self._last_renew = None  # None = jamais renouvelé
        self.renew_count = 0

    def seconds_since_last_renew(self) -> float:
        if self._last_renew is None:
            return float("inf")
        return self._now() - self._last_renew

    async def _send_commands(self, payload: bytes) -> dict:
        reader, writer = await self._opener(self.host, self.port)
        try:
            writer.write(payload)
            await writer.drain()
            try:
                data = await asyncio.wait_for(reader.read(8192), timeout=8.0)
            except asyncio.TimeoutError:
                data = b""
        finally:
            try:
                writer.close()
            except Exception:
                pass
        return parse_control_reply(data)

    async def renew_circuit(self, wait: bool = True) -> bool:
        """
        Envoie `AUTHENTICATE ""` + `SIGNAL NEWNYM` + `QUIT`.
        Retourne True si Tor a répondu `250 OK` à chaque commande.
        Cooldown : si `wait` est False et que le délai minimal n'est pas
        écoulé, retourne False sans appeler Tor ; sinon attend la fin du
        cooldown (asynchrone, non bloquant pour la boucle d'événements).
        """
        async with self._lock:
            elapsed = self.seconds_since_last_renew()
            if self._last_renew is not None and elapsed < self.cooldown:
                if not wait:
                    return False
                await asyncio.sleep(self.cooldown - elapsed)
            reply = await self._send_commands(b'AUTHENTICATE ""\r\nSIGNAL NEWNYM\r\nQUIT\r\n')
            if reply["ok"]:
                self._last_renew = self._now()
                self.renew_count += 1
            return reply["ok"]

    async def get_version(self) -> dict:
        """Sonde le démon via `GETINFO version` (diagnostic / health)."""
        reply = await self._send_commands(b"GETINFO version\r\nQUIT\r\n")
        version = ""
        for ln in reply.get("lines", []):
            if ln.startswith("250-version="):
                version = ln.split("=", 1)[1].strip()
        return {"ok": reply["ok"], "version": version}


class RateLimitHandler:
    """Déclenche une rotation de circuit Tor sur HTTP 403/429 (backoff géré côté cache)."""

    def __init__(self, tor_manager=None, rate_limit_statuses=(403, 429)):
        self.tor = tor_manager
        self.statuses = frozenset(int(s) for s in rate_limit_statuses)

    async def handle_http_status(self, status) -> bool:
        try:
            code = int(status)
        except (TypeError, ValueError):
            return False
        if code not in self.statuses:
            return False
        if self.tor is None:
            return False
        return await self.tor.renew_circuit()


# Instances globales paresseuses (réutilisables par le hub et les connecteurs)
_MANAGER = None


def get_tor_manager() -> TorCircuitManager:
    global _MANAGER
    if _MANAGER is None:
        _MANAGER = TorCircuitManager()
    return _MANAGER


def make_backoff_delay(attempt: int, max_delay: float = 30.0, rand_fn=None) -> float:
    """Backoff exponentiel avec jitter : t = min(30, 2^n + jitter[0,1[)."""
    rnd = rand_fn or random.random
    n = max(0, int(attempt))
    return min(float(max_delay), (2.0 ** n) + rnd())
