#!/usr/bin/env python3
"""LOT 5 — Connecteur plugin : sources Clearnet zero-key (keyless_providers.py)."""

from connectors.base import BaseConnector


class KeylessNetConnector(BaseConnector):
    name = "keyless_net"
    supported_types = ("ip", "domain", "url", "email", "hash")
    requires_api_key = False
    priority = 5  # exécuté tôt : 100 % gratuit, sans clé

    async def run(self, observable_type: str, value: str, options: dict = None) -> list:
        import keyless_providers

        opts = options or {}
        res = await keyless_providers.enrich_observable_async(
            observable_type,
            value,
            inv_id=str(opts.get("inv_id", "")),
            target=str(opts.get("target", "") or value),
            force_refresh=bool(opts.get("force_refresh", False)),
            sources=opts.get("sources") or None,
            ingest=False,  # l'ingestion Coffre est faite par le registre (run_for)
        )
        return res.get("results", []) or []
