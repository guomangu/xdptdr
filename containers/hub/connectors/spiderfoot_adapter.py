#!/usr/bin/env python3
"""
Adaptateur §3.3 — pilote l'API REST du conteneur `spiderfoot` (:5001)
(scan passif borné + import des événements en ConnectorResult).
100 % stdlib.
"""

import asyncio
import os
import time
import urllib.parse
import urllib.request

from connectors.base import BaseConnector, build_result, post_json_sync

SPIDERFOOT_URL = os.environ.get("SPIDERFOOT_INTERNAL_URL", "http://127.0.0.1:5001")


def _get_json_sync(url: str, timeout: float = 15.0):
    req = urllib.request.Request(url, headers={"Accept": "application/json"})
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(req, timeout=timeout) as resp:
        import json
        return json.loads(resp.read(1 << 20).decode("utf-8", "replace") or "null")


class SpiderfootAdapter(BaseConnector):
    name = "spiderfoot"
    supported_types = ("domain", "ip", "email", "username", "url", "phone", "hash")
    requires_api_key = False
    priority = 12
    opsec_route = "sentinel_dvpn"
    output_types = ("url", "email", "ip", "domain", "username", "phone", "hash")
    health_url = ""

    async def run(self, observable_type: str, value: str, options: dict = None) -> list:
        opts = options if isinstance(options, dict) else {}
        inv_id = str(opts.get("inv_id", ""))
        val = str(value or "").strip()
        if not val:
            return []
        self.publish_lifecycle(inv_id, "started", {"query": val, "input_type": observable_type})
        started = time.time()
        try:
            sf_target = f'"{val}"' if " " in val else val
            start = await asyncio.to_thread(post_json_sync, f"{SPIDERFOOT_URL}/startscan", {
                "scanname": f"xdptdr {val[:40]}",
                "scantarget": sf_target,
                "usecase": "passive",
                "modulelist": "",
            }, 20.0, headers={"Accept": "application/json"})
            scan_id = ""
            if isinstance(start, list) and len(start) > 1:
                scan_id = str(start[1])
            elif isinstance(start, dict):
                scan_id = str(start.get("id") or start.get("scan_id") or "")
            if not scan_id:
                raise RuntimeError(f"startscan sans id : {str(start)[:120]}")
            status = ""
            for _ in range(10):
                await asyncio.sleep(2)
                st = await asyncio.to_thread(_get_json_sync, f"{SPIDERFOOT_URL}/scanstatus?id={urllib.parse.quote(scan_id)}", 10.0)
                if isinstance(st, list) and len(st) > 5:
                    status = str(st[5])
                if status in ("FINISHED", "ABORTED", "ERROR-FAILED", "ABORT-REQUESTED"):
                    break
            rows = await asyncio.to_thread(_get_json_sync, f"{SPIDERFOOT_URL}/scaneventresults?id={urllib.parse.quote(scan_id)}", 20.0)
        except Exception as exc:
            self.publish_lifecycle(inv_id, "failed", {"query": val, "error": str(exc)})
            return [build_result(self.name, val, observable_type, "domain", val, status="error", error=str(exc),
                                 latency_ms=int((time.time() - started) * 1000), opsec_route=self.opsec_route)]
        latency_ms = int((time.time() - started) * 1000)
        results = []
        for row in (rows if isinstance(rows, list) else [])[:200]:
            if not isinstance(row, (list, tuple)) or len(row) < 2:
                continue
            raw_val = str(row[1] or "")
            if not raw_val:
                continue
            ev_type = str(row[10] if len(row) > 10 else (row[4] if len(row) > 4 else ""))
            otype = _detect_otype(raw_val)
            r = build_result(self.name, val, observable_type, otype, raw_val,
                             title=f"{ev_type}: {raw_val[:140]}", snippet=f"Module SpiderFoot : {row[3] if len(row) > 3 else ''}",
                             confidence=0.85, latency_ms=latency_ms, opsec_route=self.opsec_route,
                             source_url=raw_val if raw_val.startswith(("http://", "https://")) else "")
            results.append(r)
            self.publish_lifecycle(inv_id, "entity_found", {"query": val, "entity": raw_val[:120]})
        self.publish_lifecycle(inv_id, "completed", {"query": val, "scan_id": scan_id, "status": status,
                                                      "count": len(results), "latency_ms": latency_ms})
        return results


def _detect_otype(val: str) -> str:
    v = val.strip().lower()
    if "@" in v and "." in v.split("@")[-1]:
        return "email"
    if v.startswith(("http://", "https://")) or v.endswith(".onion"):
        return "url" if v.endswith(".onion") else "url"
    if v.endswith(".onion"):
        return "onion"
    if all(c in "0123456789." for c in v) and v.count(".") == 3:
        return "ip"
    if "." in v and " " not in v and "/" not in v:
        return "domain"
    if v.startswith("+") or v.replace(" ", "").isdigit():
        return "phone"
    return "hash" if len(v) >= 32 else "username"
