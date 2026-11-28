#!/usr/bin/env python3
"""LOT 5 — Connecteur plugin : recherche Dark Web via le micro-service `darkweb` (zéro clé)."""

import asyncio

from connectors.base import BaseConnector


class DarkwebSearchConnector(BaseConnector):
    name = "darkweb_search"
    supported_types = ("onion", "domain", "email", "username", "url")
    requires_api_key = False
    priority = 7

    async def run(self, observable_type: str, value: str, options: dict = None) -> list:
        import darkweb

        opts = options or {}
        res = await asyncio.to_thread(
            darkweb.search_darkweb_service,
            value,
            engines=opts.get("engines") or None,
            crawl_depth=int(opts.get("crawl_depth", 0) or 0),
            max_results=int(opts.get("max_results", 50) or 50),
            inv_id="",  # pas d'ingestion ici : gérée par le registre
            target=str(opts.get("target", "") or value),
            force_refresh=bool(opts.get("force_refresh", False)),
            ingest=False,
        )
        if not res:
            return []
        return res.get("results", []) or []
