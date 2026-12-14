#!/usr/bin/env python3
"""
API REST de contrôle total `/api/v1/control/*` — plan d'amélioration §1.3.

Protégée par scopes (`apikeys.py`) via header `X-Agent-Token` ; chaque appel
est journalisé dans `hub-data/agent_audit.jsonl` (`agent_audit.py`). Toute la
logique est déléguée à `control_service.py` (couche de services unifiée),
partagée avec la passerelle MCP.
100 % bibliothèque standard Python 3.11.
"""

import re

import control_service


_INV_ACTIVATE_RE = re.compile(r"^/api/v1/control/investigations/([^/]+)/activate$")
_INV_EXPORT_RE = re.compile(r"^/api/v1/control/investigations/([^/]+)/export$")
_INV_DELETE_RE = re.compile(r"^/api/v1/control/investigations/([^/]+)/delete$")
_JOB_RE = re.compile(r"^/api/v1/control/jobs/([^/]+)$")
_JOB_CANCEL_RE = re.compile(r"^/api/v1/control/jobs/([^/]+)/cancel$")
_VAULT_STATE_RE = re.compile(r"^/api/v1/control/vault/([^/]+)/state$")
_VAULT_ENTITIES_RE = re.compile(r"^/api/v1/control/vault/([^/]+)/entities$")
_VAULT_PIVOT_RE = re.compile(r"^/api/v1/control/vault/([^/]+)/pivot$")
_VAULT_CORRELATE_RE = re.compile(r"^/api/v1/control/vault/([^/]+)/correlate$")


def _auth(handler, scope):
    res = control_service.authorize(handler.headers, scope)
    if not res.get("ok"):
        handler._send_json({"ok": False, "error": res.get("error", "Non autorisé"), "scope": scope}, status=403)
        return None
    # Origins are optional only after authorize() has verified a provisioned
    # agent token and its scope. There is no anonymous bootstrap path.
    if not res.get("token_id"):
        handler._send_json({"ok": False, "error": "Token agent provisionné requis."}, status=403)
        return None
    return res


def _call(handler, actor, scope, tool, fn, params=None, status=200):
    result = control_service.audited_call(actor, scope, tool, fn, params)
    if isinstance(result, dict) and result.get("ok") is False:
        if result.get("error_kind") == "internal_error" and result.get("correlation_id"):
            code = 500
        else:
            code = 400 if status == 200 else status
    else:
        code = status
    handler._send_json(result, status=code)


def handle_get(handler, parsed, qs, A=None) -> bool:
    path = parsed.path
    if path == "/api/v1/control/investigations":
        auth = _auth(handler, "read_only")
        if auth is None:
            return True
        _call(handler, auth["actor"], "read_only", "list_investigations", control_service.list_investigations)
        return True
    if path == "/api/v1/control/connectors":
        auth = _auth(handler, "read_only")
        if auth is None:
            return True
        _call(handler, auth["actor"], "read_only", "list_connectors", control_service.list_connectors)
        return True
    if path == "/api/v1/control/system/health":
        auth = _auth(handler, "read_only")
        if auth is None:
            return True
        _call(handler, auth["actor"], "read_only", "system_health", control_service.system_health)
        return True
    if path == "/api/v1/control/ui/state":
        auth = _auth(handler, "read_only")
        if auth is None:
            return True
        _call(handler, auth["actor"], "read_only", "ui_state", control_service.ui_state)
        return True
    if path == "/api/v1/control/approvals":
        auth = _auth(handler, "read_only")
        if auth is None:
            return True
        _call(handler, auth["actor"], "read_only", "list_pending_approvals", control_service.list_pending_approvals)
        return True
    if path == "/api/v1/control/agents/tokens":
        import apikeys
        auth = _auth(handler, "admin_opsec")
        if auth is None:
            return True
        result = apikeys.list_agent_tokens()
        handler._send_json(result, status=200 if result.get("ok") else 500)
        return True
    m = _JOB_RE.match(path)
    if m:
        auth = _auth(handler, "read_only")
        if auth is None:
            return True
        job_id = m.group(1)
        _call(handler, auth["actor"], "read_only", "job_status", lambda: control_service.job_status(job_id), {"job_id": job_id})
        return True
    m = _VAULT_STATE_RE.match(path)
    if m:
        auth = _auth(handler, "read_only")
        if auth is None:
            return True
        inv_id = m.group(1)
        _call(handler, auth["actor"], "read_only", "vault_state", lambda: control_service.vault_state(inv_id), {"inv_id": inv_id})
        return True
    return False


def handle_post(handler, parsed, body, A=None) -> bool:
    path = parsed.path
    if path == "/api/v1/control/investigations":
        auth = _auth(handler, "analyst")
        if auth is None:
            return True
        _call(handler, auth["actor"], "analyst", "create_investigation", lambda: control_service.create_investigation(body), body)
        return True
    m = _INV_ACTIVATE_RE.match(path)
    if m:
        auth = _auth(handler, "analyst")
        if auth is None:
            return True
        inv_id = m.group(1)
        _call(handler, auth["actor"], "analyst", "activate_investigation", lambda: control_service.activate_investigation(inv_id), {"inv_id": inv_id})
        return True
    m = _INV_EXPORT_RE.match(path)
    if m:
        auth = _auth(handler, "analyst")
        if auth is None:
            return True
        inv_id = m.group(1)
        fmt = (qs_get(parsed, "format") or (body.get("format") if isinstance(body, dict) else None) or "json")
        _call(handler, auth["actor"], "analyst", "export_investigation", lambda: control_service.export_investigation(inv_id, fmt), {"inv_id": inv_id, "format": fmt})
        return True
    m = _INV_DELETE_RE.match(path)
    if m:
        auth = _auth(handler, "admin_opsec")
        if auth is None:
            return True
        inv_id = m.group(1)
        human_confirmed = bool(body.get("human_confirmed", False)) if isinstance(body, dict) else False
        _call(handler, auth["actor"], "admin_opsec", "delete_investigation", lambda: control_service.delete_investigation(inv_id, human_confirmed=human_confirmed), {"inv_id": inv_id, "human_confirmed": human_confirmed})
        return True
    if path == "/api/v1/control/jobs/run":
        auth = _auth(handler, "analyst")
        if auth is None:
            return True
        _call(handler, auth["actor"], "analyst", "run_investigation_job", lambda: control_service.run_job(body), body, status=202)
        return True
    m = _JOB_CANCEL_RE.match(path)
    if m:
        auth = _auth(handler, "analyst")
        if auth is None:
            return True
        job_id = m.group(1)
        _call(handler, auth["actor"], "analyst", "cancel_job", lambda: control_service.cancel_job(job_id), {"job_id": job_id})
        return True
    m = _VAULT_ENTITIES_RE.match(path)
    if m:
        auth = _auth(handler, "analyst")
        if auth is None:
            return True
        inv_id = m.group(1)
        entity = body.get("entity", body) if isinstance(body, dict) else {}
        _call(handler, auth["actor"], "analyst", "add_vault_evidence", lambda: control_service.add_vault_entity(inv_id, entity), {"inv_id": inv_id, "entity": entity})
        return True
    m = _VAULT_PIVOT_RE.match(path)
    if m:
        auth = _auth(handler, "analyst")
        if auth is None:
            return True
        inv_id = m.group(1)
        node_id = str(body.get("node_id", "")) if isinstance(body, dict) else ""
        connectors = body.get("connectors") if isinstance(body, dict) else None
        if not node_id:
            handler._send_json({"ok": False, "error": "Champ 'node_id' requis."}, status=400)
            return True
        _call(handler, auth["actor"], "analyst", "pivot_on_entity", lambda: control_service.pivot_on_node(inv_id, node_id, connectors=connectors if isinstance(connectors, list) else None), {"inv_id": inv_id, "node_id": node_id})
        return True
    m = _VAULT_CORRELATE_RE.match(path)
    if m:
        auth = _auth(handler, "analyst")
        if auth is None:
            return True
        inv_id = m.group(1)
        _call(handler, auth["actor"], "analyst", "correlate", lambda: control_service.correlate(inv_id), {"inv_id": inv_id})
        return True
    if path == "/api/v1/control/ui/command":
        auth = _auth(handler, "ui_pilot")
        if auth is None:
            return True
        inv_id = str(body.get("inv_id", "")) if isinstance(body, dict) else ""
        _call(handler, auth["actor"], "ui_pilot", "control_ui_view", lambda: control_service.ui_command(body, inv_id=inv_id), body)
        return True
    if path == "/api/v1/control/ui/ack":
        auth = _auth(handler, "ui_pilot")
        if auth is None:
            return True
        inv_id = str(body.get("inv_id", "")) if isinstance(body, dict) else ""
        event_id = body.get("event_id") if isinstance(body, dict) else None
        _call(handler, auth["actor"], "ui_pilot", "ui_ack", lambda: control_service.ui_ack(event_id, inv_id=inv_id), {"event_id": event_id})
        return True
    if path == "/api/v1/control/opsec/rotate-tor":
        auth = _auth(handler, "admin_opsec")
        if auth is None:
            return True
        _call(handler, auth["actor"], "admin_opsec", "rotate_tor_circuit", control_service.opsec_rotate_tor)
        return True
    if path == "/api/v1/control/opsec/policy":
        auth = _auth(handler, "admin_opsec")
        if auth is None:
            return True
        mode = str(body.get("mode", "")) if isinstance(body, dict) else ""
        connector = str(body.get("connector", "")) if isinstance(body, dict) else ""
        human_confirmed = bool(body.get("human_confirmed", False)) if isinstance(body, dict) else False
        _call(handler, auth["actor"], "admin_opsec", "opsec_policy", lambda: control_service.opsec_set_policy(mode, connector=connector, human_confirmed=human_confirmed), {"mode": mode, "connector": connector})
        return True
    if path == "/api/v1/control/agents/tokens":
        import apikeys
        auth = _auth(handler, "admin_opsec")
        if auth is None:
            return True
        name = str(body.get("name", "agent")) if isinstance(body, dict) else "agent"
        scopes = body.get("scopes") if isinstance(body, dict) else None
        result = apikeys.issue_agent_token(name, scopes)
        handler._send_json(result, status=201 if result.get("ok") else 500)
        return True
    if path == "/api/v1/control/agents/tokens/revoke":
        import apikeys
        auth = _auth(handler, "admin_opsec")
        if auth is None:
            return True
        token_id = str(body.get("token_id", "")) if isinstance(body, dict) else ""
        result = apikeys.revoke_agent_token(token_id)
        handler._send_json(result, status=200 if result.get("ok") else 500)
        return True
    return False


def qs_get(parsed, key, default=""):
    import urllib.parse
    vals = urllib.parse.parse_qs(parsed.query).get(key, [default])
    return vals[0] if vals else default
