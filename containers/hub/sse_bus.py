#!/usr/bin/env python3
"""
Bus événementiel Server-Sent Events (SSE) léger et borné en mémoire (Lot 4).
Budget mémoire strict (128m) :
  - Buffer circulaire collections.deque(maxlen=256) par inv_id
  - Nombre maximum de canaux inv_id actifs borné (MAX_CHANNELS=64, éviction FIFO)
  - Supporte Last-Event-ID pour rejouer les événements manqués
  - 100 % bibliothèque standard Python 3.11
"""

import json
import threading
import time
from collections import OrderedDict, deque


MAX_EVENTS_PER_INV = 256
MAX_CHANNELS = 64
PING_INTERVAL_SEC = 15.0


class SSEBus:
    def __init__(self, maxlen: int = MAX_EVENTS_PER_INV, max_channels: int = MAX_CHANNELS):
        self._maxlen = max(1, int(maxlen))
        self._max_channels = max(1, int(max_channels))
        self._lock = threading.Lock()
        self._cond = threading.Condition(self._lock)
        self._channels = OrderedDict()  # inv_id -> deque[dict]
        self._seq = 0

    def _get_channel_locked(self, inv_id: str) -> deque:
        key = str(inv_id or "_global")
        if key in self._channels:
            self._channels.move_to_end(key)
            return self._channels[key]
        while len(self._channels) >= self._max_channels:
            self._channels.popitem(last=False)
        dq = deque(maxlen=self._maxlen)
        self._channels[key] = dq
        return dq

    def publish(self, inv_id: str, event_type: str, data: dict) -> dict:
        """Publie un événement sur le canal inv_id et réveille les abonnés."""
        with self._cond:
            self._seq += 1
            ev = {
                "id": self._seq,
                "inv_id": str(inv_id or "_global"),
                "event": str(event_type or "message"),
                "data": data if isinstance(data, dict) else {"value": data},
                "ts": time.time(),
            }
            ch = self._get_channel_locked(inv_id)
            ch.append(ev)
            self._cond.notify_all()
            return ev

    def get_since(self, inv_id: str, last_event_id: int = 0) -> list:
        """Retourne tous les événements en buffer dont id > last_event_id."""
        with self._cond:
            key = str(inv_id or "_global")
            ch = self._channels.get(key)
            if not ch:
                return []
            return [ev for ev in ch if ev["id"] > last_event_id]

    def wait_next(self, inv_id: str, last_event_id: int = 0, timeout: float = PING_INTERVAL_SEC) -> list:
        """Bloque jusqu'à nouvel événement > last_event_id ou expiration du timeout."""
        deadline = time.monotonic() + max(0.05, float(timeout))
        with self._cond:
            while True:
                key = str(inv_id or "_global")
                ch = self._channels.get(key)
                if ch:
                    pending = [ev for ev in ch if ev["id"] > last_event_id]
                    if pending:
                        return pending
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return []
                self._cond.wait(timeout=remaining)

    def format_sse(self, ev: dict) -> bytes:
        payload = json.dumps(ev.get("data", {}), ensure_ascii=False, separators=(",", ":"))
        raw = f"id: {ev['id']}\nevent: {ev['event']}\ndata: {payload}\n\n"
        return raw.encode("utf-8")

    def iter_stream(self, inv_id: str, last_event_id: int = 0, ping_interval: float = PING_INTERVAL_SEC, max_pings: int = 0):
        """Générateur d'octets SSE (rejeu Last-Event-ID + événements temps réel + : ping)."""
        cursor = int(last_event_id or 0)
        pings = 0
        # Rejeu initial des événements manqués
        for ev in self.get_since(inv_id, cursor):
            cursor = ev["id"]
            yield self.format_sse(ev)

        while True:
            events = self.wait_next(inv_id, cursor, timeout=ping_interval)
            if events:
                for ev in events:
                    cursor = ev["id"]
                    yield self.format_sse(ev)
            else:
                pings += 1
                yield b": ping\n\n"
                if max_pings > 0 and pings >= max_pings:
                    break

    def channel_size(self, inv_id: str) -> int:
        with self._lock:
            ch = self._channels.get(str(inv_id or "_global"))
            return len(ch) if ch else 0


# Instance globale partagée par le serveur HTTP et les workers asynchrones
BUS = SSEBus()


def publish(inv_id: str, event_type: str, data: dict) -> dict:
    return BUS.publish(inv_id, event_type, data)
