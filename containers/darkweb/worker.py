#!/usr/bin/env python3
"""
LOT 2 — Micro-service Dark Web autonome (port interne 8094, 100 % sans clé API).

Endpoints (aiohttp) :
  GET  /health  : état du proxy SOCKS5h Tor + liste des moteurs (requires_api_key=false)
  POST /search  : {"query", "engines": ["ahmia","torch","haystak","tor66"],
                   "crawl_depth": 1, "max_results": 50} -> ConnectorResult[]
  POST /crawl   : {"onion_url": "http://...onion", "depth": 2} -> ConnectorResult[]

Tous les résultats sont conformes au contrat `ConnectorResult` (schemas.py).
"""

import os

from aiohttp import web

import crawler
import engine_runner
import engines
import schemas

PORT = int(os.environ.get("DARKWEB_PORT", "8094"))
DEFAULT_ENGINES = ["ahmia", "torch", "haystak", "tor66"]


async def health(request):
    tor = await engines.check_tor_socks()
    return web.json_response({
        "ok": True,
        "service": "darkweb",
        "tor_socks": tor,
        "engines": [
            {"name": name, "requires_api_key": cfg["requires_api_key"], "via_tor": cfg["via_tor"]}
            for name, cfg in engines.DEFAULT_ENGINES.items()
        ],
    })


async def search(request):
    try:
        body = await request.json()
    except Exception:
        body = {}
    query = str(body.get("query", "")).strip()
    if not query or len(query) < 2:
        return web.json_response({"ok": False, "error": "Paramètre 'query' requis (>= 2 caractères)."}, status=400)
    requested = body.get("engines") or DEFAULT_ENGINES
    if isinstance(requested, str):
        requested = [e.strip().lower() for e in requested.split(",") if e.strip()]
    names = engines.engine_names([str(e).lower() for e in requested])
    if not names:
        return web.json_response({"ok": False, "error": f"Moteurs inconnus. Disponibles : {list(engines.DEFAULT_ENGINES)}"}, status=400)
    max_results = max(5, min(200, int(body.get("max_results", 50) or 50)))
    crawl_depth = max(0, min(2, int(body.get("crawl_depth", 0) or 0)))

    tasks = {name: engines.search_engine(name, query, max_results=max_results) for name in names}
    engine_status = await engine_runner.run_engines(tasks, timeout=18.0)

    all_results = []
    for name in names:
        all_results.extend(engine_status[name]["results"])

    # Crawl optionnel des meilleurs résultats .onion
    crawled = []
    if crawl_depth > 0:
        top_onions = [r["value"] for r in all_results if r["observable_type"] == "onion"][:3]
        crawl_out = await engine_runner.run_with_semaphore(
            lambda u: crawler.crawl_onion(u, depth=crawl_depth, max_pages=10, query=query),
            top_onions, limit=2, timeout=90.0,
        )
        for res in crawl_out:
            if isinstance(res, list):
                crawled.extend(res)

    results = schemas.normalize_results(all_results + crawled)
    return web.json_response({
        "ok": True,
        "query": query,
        "engines": engine_status,
        "count": len(results),
        "results": results[:max_results * 4],
    })


async def crawl(request):
    try:
        body = await request.json()
    except Exception:
        body = {}
    onion_url = str(body.get("onion_url", "")).strip()
    depth = max(0, min(3, int(body.get("depth", 2) or 2)))
    if not onion_url:
        return web.json_response({"ok": False, "error": "Paramètre 'onion_url' requis."}, status=400)
    results = await crawler.crawl_onion(onion_url, depth=depth, max_pages=30, query=onion_url)
    return web.json_response({
        "ok": bool(results),
        "onion_url": onion_url,
        "depth": depth,
        "count": len(results),
        "results": results,
    })


def create_app() -> web.Application:
    app = web.Application()
    app.router.add_get("/health", health)
    app.router.add_post("/search", search)
    app.router.add_post("/crawl", crawl)
    return app


if __name__ == "__main__":
    web.run_app(create_app(), host="0.0.0.0", port=PORT, print=lambda *a: None)
