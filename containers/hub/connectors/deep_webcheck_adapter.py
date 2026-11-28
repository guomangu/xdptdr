#!/usr/bin/env python3
"""
Adaptateur §3.3 — unifie `deep_sources.py` (Git .keys/commits, PGP HKP, crt.sh,
Wayback CDX, Telegram, Pastes) et `webcheck.py` (audit passif TLS/SAN/headers)
dans un seul connecteur BaseConnector.
100 % stdlib.
"""

import asyncio
import os
import time

from connectors.base import BaseConnector, build_result


class DeepWebcheckAdapter(BaseConnector):
    name = "deep_webcheck"
    supported_types = ("domain", "email", "username", "url", "ip")
    requires_api_key = False
    priority = 8
    opsec_route = "sentinel_dvpn"
    output_types = ("url", "email", "domain", "pgp_key", "tls_cert")
    health_url = ""

    async def run(self, observable_type: str, value: str, options: dict = None) -> list:
        opts = options if isinstance(options, dict) else {}
        inv_id = str(opts.get("inv_id", ""))
        val = str(value or "").strip()
        if not val:
            return []
        otype = str(observable_type or "domain").strip().lower()
        self.publish_lifecycle(inv_id, "started", {"query": val, "input_type": otype})
        started = time.time()
        results = []

        def _collect(res, source):
            added = 0
            if isinstance(res, dict):
                items = res.get("results") or res.get("hits") or res.get("entities") or []
                for it in items:
                    if not isinstance(it, dict):
                        continue
                    iv = str(it.get("value") or it.get("url") or "")
                    if not iv:
                        continue
                    it_type = str(it.get("type") or it.get("observable_type") or otype)
                    results.append(build_result(self.name, val, otype, it_type, iv,
                                                title=str(it.get("title") or iv)[:200],
                                                snippet=str(it.get("snippet") or "")[:400],
                                                confidence=float(it.get("confidence", 0.8) or 0.8),
                                                opsec_route=self.opsec_route, source_url=str(it.get("url") or iv)))
                    self.publish_lifecycle(inv_id, "entity_found", {"query": val, "entity": iv[:120], "source": source})
                    added += 1
            return added

        try:
            import deep_sources
            import webcheck
            if otype in ("domain", "url", "ip"):
                host = val.split("://")[-1].split("/")[0]
                wc = await asyncio.to_thread(webcheck.run_webcheck, val if val.startswith("http") else f"https://{host}", 6.0)
                if isinstance(wc, dict) and wc.get("ok"):
                    for item in webcheck.webcheck_to_findings(wc, target=host)[:20]:
                        iv = str(item.get("value") or item.get("url") or "")
                        if iv:
                            results.append(build_result(self.name, val, otype, "url" if iv.startswith("http") else otype, iv,
                                                        title=str(item.get("title") or iv)[:200],
                                                        snippet=str(item.get("snippet") or "")[:400],
                                                        confidence=float(item.get("confidence", 0.8) or 0.8),
                                                        opsec_route=self.opsec_route))
                            self.publish_lifecycle(inv_id, "entity_found", {"query": val, "entity": iv[:120], "source": "webcheck"})
                _collect(await asyncio.to_thread(deep_sources.query_crtsh_logs, val, inv_id=inv_id, target=host), "crtsh")
                _collect(await asyncio.to_thread(deep_sources.query_wayback_cdx, val, inv_id=inv_id, target=host), "wayback")
            elif otype == "email":
                _collect(await asyncio.to_thread(deep_sources.query_pgp_keyserver, val, inv_id=inv_id, target=val), "pgp_hkp")
                _collect(await asyncio.to_thread(deep_sources.enrich_git_identity_artifacts, val, inv_id=inv_id, target=val), "git")
            elif otype == "username":
                handle = val.lstrip("@")
                _collect(await asyncio.to_thread(deep_sources.query_telegram_public, [handle], inv_id=inv_id, target=handle), "telegram")
                _collect(await asyncio.to_thread(deep_sources.query_paste_mirrors, handle, inv_id=inv_id, target=handle), "pastes")
                _collect(await asyncio.to_thread(deep_sources.enrich_git_identity_artifacts, handle, inv_id=inv_id, target=handle), "git")
        except Exception as exc:
            self.publish_lifecycle(inv_id, "failed", {"query": val, "error": str(exc)})
            return [build_result(self.name, val, otype, otype, val, status="error", error=str(exc),
                                 latency_ms=int((time.time() - started) * 1000), opsec_route=self.opsec_route)]
        latency_ms = int((time.time() - started) * 1000)
        self.publish_lifecycle(inv_id, "completed", {"query": val, "count": len(results), "latency_ms": latency_ms})
        return results
