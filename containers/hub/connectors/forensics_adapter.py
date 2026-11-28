#!/usr/bin/env python3
"""
Adaptateur §3.3 — pilote le micro-service `doc-forensics` (:8093).
100 % stdlib.
"""

import asyncio
import os
import time

from connectors.base import BaseConnector, build_result, post_json_sync

FORENSICS_URL = os.environ.get("FORENSICS_INTERNAL_URL", "http://127.0.0.1:8093")


class ForensicsAdapter(BaseConnector):
    name = "forensics_worker"
    supported_types = ("url", "domain")
    requires_api_key = False
    priority = 9
    opsec_route = "sentinel_dvpn"
    output_types = ("document_meta", "gps", "email", "hash")
    health_url = FORENSICS_URL + "/health"

    async def run(self, observable_type: str, value: str, options: dict = None) -> list:
        opts = options if isinstance(options, dict) else {}
        inv_id = str(opts.get("inv_id", ""))
        val = str(value or "").strip()
        if not val:
            return []
        url = val if val.startswith(("http://", "https://")) else f"https://{val}"
        self.publish_lifecycle(inv_id, "started", {"query": val, "input_type": observable_type})
        started = time.time()
        try:
            data = await asyncio.to_thread(post_json_sync, f"{FORENSICS_URL}/inspect", {"url": url, "max_bytes": 5 << 20}, 60.0)
        except Exception as exc:
            self.publish_lifecycle(inv_id, "failed", {"query": val, "error": str(exc)})
            return [build_result(self.name, val, observable_type, "url", url, status="error", error=str(exc),
                                 latency_ms=int((time.time() - started) * 1000))]
        latency_ms = int((time.time() - started) * 1000)
        if not isinstance(data, dict) or not data.get("ok"):
            self.publish_lifecycle(inv_id, "failed", {"query": val, "error": str(data.get("error", "forensics ko"))})
            return [build_result(self.name, val, observable_type, "url", url, status="error",
                                 error=str(data.get("error", "forensics ko")), latency_ms=latency_ms)]
        results = []
        meta = data.get("metadata") if isinstance(data.get("metadata"), dict) else {}
        author = str(meta.get("Author") or meta.get("Creator") or meta.get("author") or "")
        gps = meta.get("GPS") if isinstance(meta.get("GPS"), dict) else {}
        if author:
            results.append(build_result(self.name, val, observable_type, "username", author, title=f"Auteur EXIF : {author}",
                                        confidence=0.9, latency_ms=latency_ms, source_url=url))
            self.publish_lifecycle(inv_id, "entity_found", {"query": val, "entity": author})
        if gps:
            results.append(build_result(self.name, val, observable_type, "url", url,
                                        title=f"GPS {gps.get('latitude')},{gps.get('longitude')}", snippet=json_gps(gps),
                                        confidence=0.95, latency_ms=latency_ms, source_url=url))
            self.publish_lifecycle(inv_id, "entity_found", {"query": val, "entity": f"gps:{gps}"})
        ents = data.get("entities")
        if isinstance(ents, dict):
            for etype, vals in ents.items():
                if isinstance(vals, list):
                    for v in vals[:20]:
                        v = str(v)
                        if v:
                            results.append(build_result(self.name, val, observable_type, str(etype), v,
                                                        latency_ms=latency_ms, source_url=url))
                            self.publish_lifecycle(inv_id, "entity_found", {"query": val, "entity": v})
        if not results:
            results.append(build_result(self.name, val, observable_type, "url", url,
                                        title="Inspection forensique (métadonnées)", confidence=0.6, latency_ms=latency_ms, source_url=url))
        self.publish_lifecycle(inv_id, "completed", {"query": val, "count": len(results), "latency_ms": latency_ms})
        return results


def json_gps(gps: dict) -> str:
    import json
    try:
        return json.dumps(gps, ensure_ascii=False)[:400]
    except Exception:
        return str(gps)[:400]
