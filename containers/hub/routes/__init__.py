#!/usr/bin/env python3
"""
Package `routes/` — plan d'amélioration §2.1 : éclatement modulaire du Hub.

Chaque module de route expose `handle_get(handler, parsed, qs, A)` et/ou
`handle_post(handler, parsed, body, A)` et retourne True si la requête est
traitée. `A` est le module `app` (accès différé aux services du Hub, évite
tout import circulaire). Le montage est assuré par `http_router.dispatch_get`
/ `dispatch_post` ; `app.HubHandler` ne conserve que le cycle de vie HTTP.
100 % bibliothèque standard Python 3.11.
"""

_GET_MODULES = ("control_api_routes", "system_routes", "investigations_routes", "vault_routes", "connectors_routes")
_POST_MODULES = ("control_api_routes", "system_routes", "investigations_routes", "vault_routes", "connectors_routes")


def _modules(names):
    import importlib
    out = []
    for name in names:
        try:
            out.append(importlib.import_module(f"routes.{name}"))
        except Exception as exc:
            # Un module de routes qui ne s'importe pas doit être VISIBLE (pas un 404 silencieux)
            print(f"[osint-hub] ERREUR import routes.{name} : {exc}", flush=True)
    return out


def dispatch_get(handler, parsed, qs) -> bool:
    import app as A
    for mod in _modules(_GET_MODULES):
        fn = getattr(mod, "handle_get", None)
        if fn and fn(handler, parsed, qs, A):
            return True
    return False


def dispatch_post(handler, parsed, body) -> bool:
    import app as A
    for mod in _modules(_POST_MODULES):
        fn = getattr(mod, "handle_post", None)
        if fn and fn(handler, parsed, body, A):
            return True
    return False
