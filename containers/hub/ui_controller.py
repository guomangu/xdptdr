#!/usr/bin/env python3
"""
Contrôleur d'interface centrale (UIController) — plan d'amélioration §1.3.D.

Maintient l'état courant de l'interface web (vue active, nœud sélectionné,
filtres, inspecteur, annotations d'agent) et diffuse des commandes UI vers le
frontend via le bus SSE (`sse_bus.py`, préfixe d'événements `control.ui.*`).

L'état est lu/écrit de façon thread-safe ; chaque commande reçue est publiée
sur le canal SSE de l'investigation (ou `_global`) afin que `11-events-init.js`
puisse piloter l'UI en direct (navigation, focus nœud, bannière, insight IA).
100 % bibliothèque standard Python 3.11.
"""

import threading
import time

import sse_bus


UI_VIEWS = (
    "dossiers", "vault", "graph", "timeline",
    "native_tree", "personal_tree", "health",
)

UI_ACTIONS = (
    "navigate_view", "focus_node", "set_search_query", "apply_filter",
    "push_feed_insight", "open_modal", "notify",
)

_DEFAULT_STATE = {
    "active_view": "dossiers",
    "active_inv_id": "",
    "selected_node_id": "",
    "active_filters": [],
    "search_query": "",
    "inspector_open": False,
    "agent_annotations": [],
}

_MAX_ANNOTATIONS = 50


class UIController:
    """État UI central + diffusion de commandes `control.ui.*` sur le bus SSE."""

    def __init__(self, bus=None):
        self._bus = bus or sse_bus.BUS
        self._lock = threading.Lock()
        self._state = dict(_DEFAULT_STATE)

    def get_state(self) -> dict:
        with self._lock:
            return {
                "ok": True,
                "ui": dict(self._state),
                "views": list(UI_VIEWS),
                "actions": list(UI_ACTIONS),
            }

    def update_state(self, **fields) -> dict:
        """Mise à jour partielle de l'état (ex. acquittement UI `control.state.sync`)."""
        with self._lock:
            for key, val in fields.items():
                if key in _DEFAULT_STATE:
                    self._state[key] = val
            state = dict(self._state)
        self._publish("_global", "control.state.sync", {"ui": state, "source": "ui_ack"})
        return {"ok": True, "ui": state}

    def apply_command(self, command, inv_id: str = "") -> dict:
        """
        Applique une commande de pilotage UI reçue d'un agent IA.
        `command` : {"action": str, "payload": dict}.
        Retourne {ok, action, event} ; publie l'événement `control.ui.<action>`.
        """
        if not isinstance(command, dict):
            return {"ok": False, "error": "Commande invalide (dict attendu)."}
        action = str(command.get("action", "")).strip()
        payload = command.get("payload") if isinstance(command.get("payload"), dict) else {}
        if action not in UI_ACTIONS:
            return {"ok": False, "error": f"Action UI inconnue : {action!r}", "actions": list(UI_ACTIONS)}

        channel = str(inv_id or "_global")
        with self._lock:
            if action == "navigate_view":
                view = str(payload.get("view", "")).strip()
                if view and view in UI_VIEWS:
                    self._state["active_view"] = view
            elif action == "focus_node":
                node_id = str(payload.get("node_id", "")).strip()
                if node_id:
                    self._state["selected_node_id"] = node_id
                if payload.get("open_inspector"):
                    self._state["inspector_open"] = True
                view = str(payload.get("view", "")).strip()
                if view and view in UI_VIEWS:
                    self._state["active_view"] = view
            elif action == "set_search_query":
                self._state["search_query"] = str(payload.get("query", ""))[:500]
            elif action == "apply_filter":
                filters = payload.get("filters")
                if isinstance(filters, list):
                    self._state["active_filters"] = [str(f)[:120] for f in filters][:32]
            elif action == "push_feed_insight":
                ann = {
                    "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                    "title": str(payload.get("title", ""))[:200],
                    "message": str(payload.get("message", ""))[:2000],
                    "level": str(payload.get("level", "info"))[:16],
                }
                self._state["agent_annotations"].append(ann)
                self._state["agent_annotations"] = self._state["agent_annotations"][-_MAX_ANNOTATIONS:]
            elif action == "open_modal":
                self._state["inspector_open"] = True
            state = dict(self._state)

        event_data = {"action": action, "payload": payload, "ui": state}
        # Noms d'événements canoniques §1.4 : control.ui.navigate, control.ui.focus_node, ...
        event_name = "control.ui.navigate" if action == "navigate_view" else f"control.ui.{action}"
        ev = self._publish(channel, event_name, event_data)
        return {"ok": True, "action": action, "event_id": ev.get("id"), "ui": state}

    def ack(self, event_id, inv_id: str = "") -> dict:
        """Acquittement UI (`POST /api/v1/control/ui/ack`) : confirme l'affichage effectif."""
        ev = self._publish(str(inv_id or "_global"), "control.state.sync", {
            "ack_event_id": event_id,
            "ui": self.get_state()["ui"],
            "source": "ui_ack",
        })
        return {"ok": True, "ack": True, "event_id": ev.get("id")}

    def _publish(self, channel: str, event_type: str, data: dict) -> dict:
        try:
            return self._bus.publish(channel, event_type, data)
        except Exception:
            return {"id": 0, "event": event_type, "data": data}


_UI_CONTROLLER = None
_UI_LOCK = threading.Lock()


def get_ui_controller() -> UIController:
    global _UI_CONTROLLER
    if _UI_CONTROLLER is None:
        with _UI_LOCK:
            if _UI_CONTROLLER is None:
                _UI_CONTROLLER = UIController()
    return _UI_CONTROLLER
