#!/usr/bin/env python3
"""
LOT 5 — Registre auto-découvert des connecteurs du Hub.

- Découverte dynamique (pkgutil/importlib) de tous les modules du package
  `connectors/` et instanciation des sous-classes de `BaseConnector`.
- `get_connectors_for(observable_type, keyless_only=True)` : connecteurs
  triés par priorité effective (bonus zero-key).
- `run_for(...)` : exécution synchrone (asyncio.run) + ingestion des
  ConnectorResult dans le Coffre via connector_result.py + SSE optionnel.

100 % bibliothèque standard Python 3.11.
"""

import asyncio
import importlib
import pkgutil

from connectors.base import BaseConnector

_PACKAGE = "connectors"
_REGISTRY_CACHE = None


def discover_connectors(force_reload: bool = False) -> list:
    """Découvre et instancie tous les connecteurs du package `connectors/`."""
    global _REGISTRY_CACHE
    if _REGISTRY_CACHE is not None and not force_reload:
        return list(_REGISTRY_CACHE)
    found = []
    seen = set()
    package = importlib.import_module(_PACKAGE)
    for mod_info in pkgutil.iter_modules(package.__path__):
        if mod_info.name in ("base", "registry"):
            continue
        try:
            mod = importlib.import_module(f"{_PACKAGE}.{mod_info.name}")
        except Exception:
            continue  # connecteur avec dépendance indisponible : ignoré silencieusement
        for attr in vars(mod).values():
            if (
                isinstance(attr, type)
                and issubclass(attr, BaseConnector)
                and attr is not BaseConnector
                and attr.__module__ == mod.__name__
                and attr.name not in seen
            ):
                try:
                    inst = attr()
                    seen.add(inst.name)
                    found.append(inst)
                except Exception:
                    continue
    _REGISTRY_CACHE = found
    return list(found)


def get_connectors_for(observable_type: str, keyless_only: bool = True) -> list:
    """Connecteurs supportant `observable_type`, triés par priorité effective."""
    otype = str(observable_type or "").strip().lower()
    conns = [c for c in discover_connectors() if c.supports(otype)]
    if keyless_only:
        conns = [c for c in conns if not c.requires_api_key]
    conns.sort(key=lambda c: (c.effective_priority, c.name))
    return conns


def list_connectors() -> list:
    return [c.describe() for c in discover_connectors()]


def run_connector_sync(connector, observable_type, value, options=None) -> list:
    """Exécute un connecteur (async) depuis le code synchrone du hub."""
    return asyncio.run(connector.run(observable_type, value, options or {})) or []


def run_for(observable_type, value, inv_id="", target="", keyless_only=True, options=None, sse_publish=None, sse_event="connector.hit") -> dict:
    """
    Exécute tous les connecteurs enregistrés pour un observable, ingère les
    ConnectorResult dans le Coffre et publie les hits en SSE.
    Ne bloque jamais : un connecteur en échec est simplement journalisé.
    """
    import connector_result

    conns = get_connectors_for(observable_type, keyless_only=keyless_only)
    all_results = []
    per_connector = {}
    for c in conns:
        try:
            res = run_connector_sync(c, observable_type, value, options)
            per_connector[c.name] = len(res)
            all_results.extend(res)
        except Exception as exc:
            per_connector[c.name] = f"error: {exc}"
    ingest = connector_result.ingest_connector_results(
        all_results, inv_id=inv_id, target=target or value,
        sse_publish=sse_publish, sse_event=sse_event,
    )
    return {
        "ok": True,
        "observable_type": observable_type,
        "value": value,
        "connectors": [c.name for c in conns],
        "per_connector": per_connector,
        "count": len(all_results),
        "results": all_results,
        **ingest,
    }
