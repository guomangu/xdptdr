#!/usr/bin/env python3
"""LOT 5/8 — Connecteur plugin : recon réseau passive via le micro-service `netrecon` (subfinder+httpx)."""

import asyncio
import json
import os
import urllib.request

from connectors.base import BaseConnector

NETRECON_URL = os.environ.get("NETRECON_INTERNAL_URL", "http://127.0.0.1:8095")


def _post_json(url, payload, timeout=60.0):
    data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(
        url, data=data,
        headers={"Content-Type": "application/json", "User-Agent": "OSINT-Hub/3.0"},
        method="POST",
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=timeout) as resp:
            return {"ok": True, "json": json.loads(resp.read(2_000_000).decode("utf-8", "replace") or "{}")}
    except Exception as exc:
        return {"ok": False, "error": str(exc), "json": None}


class NetReconConnector(BaseConnector):
    name = "netrecon"
    supported_types = ("domain",)
    requires_api_key = False
    priority = 6

    async def run(self, observable_type: str, value: str, options: dict = None) -> list:
        opts = options or {}
        res = await asyncio.to_thread(
            _post_json, f"{NETRECON_URL}/recon/domain",
            {"domain": str(value or "").strip(), "max_hosts": int(opts.get("max_hosts", 100) or 100)},
        )
        if not res.get("ok") or not isinstance(res.get("json"), dict):
            return []
        return res["json"].get("results", []) or []
