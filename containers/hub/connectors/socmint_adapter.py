#!/usr/bin/env python3
"""
Adaptateur §3.3 — pilote le micro-service `socmint-worker` (:8091).
Enveloppe normalisée BaseConnector + événements SSE de cycle de vie.
100 % stdlib.
"""

import asyncio
import os
import time

from connectors.base import BaseConnector, build_result, post_json_sync

SOCMINT_URL = os.environ.get("SOCMINT_INTERNAL_URL", "http://127.0.0.1:8091")


class SocmintAdapter(BaseConnector):
    name = "socmint_worker"
    supported_types = ("username", "email")
    requires_api_key = False
    priority = 4
    opsec_route = "tor_socks5"
    output_types = ("social_profile", "url", "email")
    health_url = SOCMINT_URL + "/health"

    async def run(self, observable_type: str, value: str, options: dict = None) -> list:
        opts = options if isinstance(options, dict) else {}
        inv_id = str(opts.get("inv_id", ""))
        otype = str(observable_type or "").strip().lower()
        val = str(value or "").strip()
        if not val or otype not in ("username", "email"):
            return []
        self.publish_lifecycle(inv_id, "started", {"query": val, "input_type": otype, "opsec_route": self.opsec_route})
        started = time.time()
        try:
            if otype == "email":
                data = await asyncio.to_thread(post_json_sync, f"{SOCMINT_URL}/lookup/email", {"email": val}, 60.0)
            else:
                data = await asyncio.to_thread(post_json_sync, f"{SOCMINT_URL}/lookup/username", {"username": val.lstrip("@"), "top_sites": 60}, 60.0)
        except Exception as exc:
            self.publish_lifecycle(inv_id, "failed", {"query": val, "error": str(exc)})
            return [build_result(self.name, val, otype, otype, val, status="error", error=str(exc),
                                 latency_ms=int((time.time() - started) * 1000), opsec_route=self.opsec_route)]
        latency_ms = int((time.time() - started) * 1000)
        results = []
        sites = data.get("sites") or data.get("results") or []
        if isinstance(sites, dict):
            sites = [{"site": k, **(v if isinstance(v, dict) else {"url": str(v)})} for k, v in sites.items()]
        for site in sites:
            if not isinstance(site, dict):
                continue
            url = str(site.get("url") or site.get("uri") or "")
            if not url:
                continue
            found = bool(site.get("found", site.get("exists", True)))
            r = build_result(
                self.name, val, otype, "url", url,
                title=str(site.get("site") or site.get("name") or url)[:200],
                snippet=str(site.get("status") or site.get("error") or "")[:400],
                confidence=0.94 if found else 0.5,
                latency_ms=latency_ms, opsec_route=self.opsec_route, via_tor=True,
                source_url=url,
            )
            r["status"] = "ok" if found else "absent"
            results.append(r)
            self.publish_lifecycle(inv_id, "entity_found", {"query": val, "entity": url, "confidence": r["confidence"]})
        emails = data.get("emails") or []
        for em in emails:
            em = str(em)
            if "@" in em:
                results.append(build_result(self.name, val, otype, "email", em, latency_ms=latency_ms,
                                            opsec_route=self.opsec_route, via_tor=True))
                self.publish_lifecycle(inv_id, "entity_found", {"query": val, "entity": em})
        self.publish_lifecycle(inv_id, "completed", {"query": val, "count": len(results), "latency_ms": latency_ms})
        return results
