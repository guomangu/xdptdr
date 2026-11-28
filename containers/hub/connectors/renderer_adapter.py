#!/usr/bin/env python3
"""
Adaptateur §3.3 — pilote le micro-service `headless-renderer` (:8092)
(rendu SPA + snapshot SingleFile gzip/SHA-256, .onion via Tor).
100 % stdlib.
"""

import asyncio
import os
import time

from connectors.base import BaseConnector, build_result, post_json_sync

RENDERER_URL = os.environ.get("RENDERER_INTERNAL_URL", "http://127.0.0.1:8092")


class RendererAdapter(BaseConnector):
    name = "renderer_worker"
    supported_types = ("url", "onion")
    requires_api_key = False
    priority = 11
    opsec_route = "tor_socks5"
    output_types = ("url", "hash", "screenshot")
    health_url = RENDERER_URL + "/health"

    async def run(self, observable_type: str, value: str, options: dict = None) -> list:
        opts = options if isinstance(options, dict) else {}
        inv_id = str(opts.get("inv_id", ""))
        val = str(value or "").strip()
        if not val:
            return []
        use_tor = bool(opts.get("use_tor")) or val.endswith(".onion") or ".onion/" in val
        route = "tor_socks5" if use_tor else "sentinel_dvpn"
        self.publish_lifecycle(inv_id, "started", {"query": val, "opsec_route": route, "use_tor": use_tor})
        started = time.time()
        try:
            data = await asyncio.to_thread(post_json_sync, f"{RENDERER_URL}/snapshot", {"url": val, "use_tor": use_tor}, 90.0)
        except Exception as exc:
            self.publish_lifecycle(inv_id, "failed", {"query": val, "error": str(exc)})
            return [build_result(self.name, val, "url", "url", val, status="error", error=str(exc),
                                 latency_ms=int((time.time() - started) * 1000), opsec_route=route, via_tor=use_tor)]
        latency_ms = int((time.time() - started) * 1000)
        if not isinstance(data, dict) or not data.get("ok"):
            self.publish_lifecycle(inv_id, "failed", {"query": val, "error": str(data.get("error", "renderer ko"))})
            return [build_result(self.name, val, "url", "url", val, status="error", error=str(data.get("error", "renderer ko")),
                                 latency_ms=latency_ms, opsec_route=route, via_tor=use_tor)]
        sha = str(data.get("sha256", ""))
        results = [
            build_result(self.name, val, "url", "url", val, title=str(data.get("title") or val)[:200],
                         confidence=0.9, latency_ms=latency_ms, opsec_route=route, via_tor=use_tor, source_url=val),
        ]
        if sha:
            results.append(build_result(self.name, val, "url", "hash", sha, title="Empreinte SHA-256 du snapshot",
                                        confidence=0.99, latency_ms=latency_ms, opsec_route=route, via_tor=use_tor))
        for r in results:
            self.publish_lifecycle(inv_id, "entity_found", {"query": val, "entity": r["value"][:120]})
        self.publish_lifecycle(inv_id, "completed", {"query": val, "count": len(results), "latency_ms": latency_ms, "sha256": sha[:16]})
        return results
