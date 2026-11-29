#!/usr/bin/env python3
"""
LOT 2 — Exécution parallèle et résiliente des moteurs Dark Web (stdlib asyncio).
Chaque moteur est exécuté via `asyncio.gather(..., return_exceptions=True)` :
un moteur hors ligne ne bloque jamais les autres.
"""

import asyncio


async def run_engines(engine_tasks: dict, timeout: float = 20.0) -> dict:
    """
    `engine_tasks` : {nom_moteur: coroutine retournant list[ConnectorResult]}.
    Chaque moteur est isolé par son propre `asyncio.wait_for(..., timeout=timeout)`
    dans `asyncio.gather(..., return_exceptions=True)` : un moteur lent ou hors ligne
    ne bloque ni n'annule jamais les résultats des autres moteurs.
    Retourne {nom_moteur: {"ok": bool, "results": [...], "error": str|None}}.
    """
    names = list(engine_tasks.keys())
    if not names:
        return {}

    async def _guarded(coro):
        return await asyncio.wait_for(coro, timeout=timeout)

    gathered = await asyncio.gather(*[_guarded(engine_tasks[n]) for n in names], return_exceptions=True)
    out = {}
    for name, res in zip(names, gathered):
        if isinstance(res, asyncio.TimeoutError):
            out[name] = {"ok": False, "results": [], "error": f"TimeoutError: dépassé ({timeout}s)"}
        elif isinstance(res, BaseException):
            out[name] = {"ok": False, "results": [], "error": f"{type(res).__name__}: {res}"}
        else:
            results = list(res or [])
            out[name] = {"ok": True, "results": results, "error": None}
    return out


async def run_with_semaphore(coro_factory, items, limit: int = 8, timeout: float = 60.0):
    """Exécute `coro_factory(item)` pour chaque item avec une sémaphore de concurrence."""
    sem = asyncio.Semaphore(max(1, int(limit)))

    async def _one(item):
        async with sem:
            return await coro_factory(item)

    return await asyncio.wait_for(
        asyncio.gather(*[_one(it) for it in items], return_exceptions=True),
        timeout=timeout,
    )
