#!/usr/bin/env python3
"""
LOT 5 — Connecteurs auto-découverts du Hub (`containers/hub/connectors/`).
Chaque connecteur est un plugin implémentant `base.BaseConnector` ; le
`registry.py` les découvre dynamiquement (importlib/pkgutil) et les ordonne
par priorité (bonus automatique pour les connecteurs sans clé API).
"""

from connectors import base, registry  # noqa: F401
