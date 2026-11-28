#!/usr/bin/env python3
"""
LOT 5 — Contrat de base de tout connecteur plugin du Hub (100 % stdlib).
"""

import abc


class BaseConnector(abc.ABC):
    """Classe abstraite obligatoire de tout connecteur auto-découvert."""

    name: str = "unnamed"
    supported_types: tuple = ()          # ex. ("ip", "domain", "email", "username", "url", "onion", "hash")
    requires_api_key: bool = False       # False = source publique zero-key (priorité bonus)
    priority: int = 10                   # plus petit = exécuté plus tôt

    KEYLESS_BONUS = 10                    # bonus de priorité automatique si requires_api_key=False

    @abc.abstractmethod
    async def run(self, observable_type: str, value: str, options: dict = None) -> list:
        """Exécute le connecteur et retourne une liste de `ConnectorResult` (dicts)."""
        raise NotImplementedError

    def supports(self, observable_type: str) -> bool:
        return str(observable_type or "").strip().lower() in {t.lower() for t in self.supported_types}

    @property
    def effective_priority(self) -> int:
        """Priorité effective : les connecteurs zero-key passent devant (bonus)."""
        base_prio = int(self.priority)
        if not self.requires_api_key:
            return base_prio - self.KEYLESS_BONUS
        return base_prio

    def describe(self) -> dict:
        return {
            "name": self.name,
            "supported_types": list(self.supported_types),
            "requires_api_key": bool(self.requires_api_key),
            "priority": int(self.priority),
            "effective_priority": self.effective_priority,
        }
