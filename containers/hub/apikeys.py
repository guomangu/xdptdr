#!/usr/bin/env python3
"""
Gestionnaire centralisé de clés API OSINT (`hub-data/api_keys.json`, permissions 0600).
- Stockage local sécurisé + masquage `••••1234` pour l'API GET
- Propagation automatique vers les modules SpiderFoot compatibles via `/optsraw` + `/savesettingsraw`
100 % bibliothèque standard Python 3.11.
"""

import json
import os
import threading
import time
import urllib.parse
from pathlib import Path

DATA_DIR = Path(os.environ.get("HUB_DATA_DIR", "/data"))
API_KEYS_FILE = DATA_DIR / "api_keys.json"
_KEYS_LOCK = threading.Lock()

PROVIDERS = ("github", "virustotal", "shodan", "hunter", "hibp")

# Correspondance souple entre nos noms de fournisseurs et les modules SpiderFoot
_SF_MODULE_HINTS = {
    "github": ("github",),
    "virustotal": ("virustotal",),
    "shodan": ("shodan",),
    "hunter": ("hunter",),
    "hibp": ("haveibeenpwned", "hibp"),
}


def _load_raw():
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    if not API_KEYS_FILE.exists():
        return {}
    try:
        data = json.loads(API_KEYS_FILE.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _save_raw(data):
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    tmp_path = API_KEYS_FILE.with_suffix(".json.tmp")
    with _KEYS_LOCK:
        tmp_path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
        try:
            os.chmod(tmp_path, 0o600)
        except OSError:
            pass
        os.replace(tmp_path, API_KEYS_FILE)


def mask_key(val):
    if not val:
        return ""
    s = str(val).strip()
    if len(s) <= 4:
        return "••••"
    return f"••••{s[-4:]}"


def get_raw_key(provider):
    return str(_load_raw().get(provider, "") or "").strip()


def get_masked_keys():
    raw = _load_raw()
    masked = {}
    configured = {}
    for p in PROVIDERS:
        val = str(raw.get(p, "") or "").strip()
        masked[p] = mask_key(val)
        configured[p] = bool(val)
    return {"keys": masked, "configured": configured, "providers": list(PROVIDERS)}


def save_keys(payload):
    if not isinstance(payload, dict):
        return {"ok": False, "error": "Payload invalide."}
    raw = _load_raw()
    changed = []
    for p in PROVIDERS:
        if p not in payload:
            continue
        val = str(payload.get(p) if payload.get(p) is not None else "").strip()
        if val.startswith("••••"):
            continue
        if val == "":
            if p in raw:
                del raw[p]
                changed.append(p)
        else:
            raw[p] = val
            changed.append(p)
    _save_raw(raw)
    res = get_masked_keys()
    res["ok"] = True
    res["changed"] = changed
    return res


# --- Plan d'amélioration §1.5 : scopes granulaires & tokens d'agents IA ---
# Un token d'agent est stocké uniquement sous forme de hash SHA-256 dans
# `hub-data/agent_tokens.json` (0600) ; le token en clair n'est renvoyé qu'à
# la création. Scopes : read_only < analyst < ui_pilot, admin_opsec transversal.
SCOPES = ("read_only", "analyst", "ui_pilot", "admin_opsec")

AGENT_TOKENS_FILE = DATA_DIR / "agent_tokens.json"
_TOKENS_LOCK = threading.Lock()


def _hash_token(token: str) -> str:
    import hashlib
    return hashlib.sha256(str(token).encode("utf-8")).hexdigest()


def _load_tokens():
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    if not AGENT_TOKENS_FILE.exists():
        return {}
    try:
        data = json.loads(AGENT_TOKENS_FILE.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _save_tokens(data):
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    tmp_path = AGENT_TOKENS_FILE.with_suffix(".json.tmp")
    with _TOKENS_LOCK:
        tmp_path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
        try:
            os.chmod(tmp_path, 0o600)
        except OSError:
            pass
        os.replace(tmp_path, AGENT_TOKENS_FILE)


def issue_agent_token(name: str, scopes=None) -> dict:
    """Crée un token d'agent IA. Le token en clair n'est retourné qu'une seule fois."""
    import secrets
    clean_scopes = [s for s in (scopes or []) if s in SCOPES] or ["read_only"]
    token = "xdptdr_" + secrets.token_urlsafe(24)
    token_id = _hash_token(token)[:16]
    tokens = _load_tokens()
    tokens[token_id] = {
        "name": str(name or "agent")[:80],
        "scopes": clean_scopes,
        "created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
    _save_tokens(tokens)
    return {"ok": True, "token_id": token_id, "token": token, "name": tokens[token_id]["name"], "scopes": clean_scopes}


def revoke_agent_token(token_id: str) -> dict:
    tokens = _load_tokens()
    existed = str(token_id) in tokens
    if existed:
        del tokens[str(token_id)]
        _save_tokens(tokens)
    return {"ok": True, "revoked": existed}


def list_agent_tokens() -> dict:
    tokens = _load_tokens()
    return {
        "ok": True,
        "scopes": list(SCOPES),
        "tokens": [
            {"token_id": tid, "name": t.get("name", ""), "scopes": t.get("scopes", []), "created_at": t.get("created_at", "")}
            for tid, t in tokens.items()
        ],
    }


def has_scope(granted, required: str) -> bool:
    granted = set(granted or [])
    if "admin_opsec" in granted:
        return True
    return str(required) in granted


def authorize_token(token: str, required_scope: str = "read_only") -> dict:
    """
    Autorise un token d'agent pour un scope requis. Si aucun token n'est
    configuré (instance locale 127.0.0.1), autorise l'opérateur local avec le
    scope maximal (rétrocompatibilité) ; sinon vérifie le hash du token.
    """
    tokens = _load_tokens()
    if not tokens:
        return {"ok": True, "actor": "local_operator", "scope": "admin_opsec", "token_id": "", "note": "no_agent_tokens_configured"}
    if not token:
        return {"ok": False, "error": "Token agent requis (header X-Agent-Token).", "scope": required_scope}
    token_id = _hash_token(token)[:16]
    entry = tokens.get(token_id)
    if not entry:
        return {"ok": False, "error": "Token agent invalide.", "scope": required_scope}
    if not has_scope(entry.get("scopes", []), required_scope):
        return {"ok": False, "error": f"Scope insuffisant : '{required_scope}' requis, accordé(s) : {entry.get('scopes', [])}", "scope": required_scope}
    return {"ok": True, "actor": entry.get("name", token_id), "scope": required_scope, "token_id": token_id}


def sync_keys_to_spiderfoot(sf_url, http_json_fn):
    """Propage les clés API configurées vers les modules SpiderFoot correspondants."""
    raw = _load_raw()
    active = {p: str(raw.get(p, "")).strip() for p in PROVIDERS if str(raw.get(p, "")).strip()}
    if not active:
        return {"ok": True, "synced_keys": [], "message": "Aucune clé API active à synchroniser."}

    opts = http_json_fn(f"{sf_url}/optsraw", timeout=10)
    if not opts.get("ok") or not isinstance(opts.get("json"), list) or len(opts["json"]) < 2:
        return {"ok": False, "synced_keys": [], "message": "SpiderFoot indisponible pour la synchronisation des clés."}
    if opts["json"][0] != "SUCCESS":
        return {"ok": False, "synced_keys": [], "message": "Réponse inattendue de SpiderFoot (/optsraw)."}

    payload = opts["json"][1]
    token = payload.get("token", "")
    data = payload.get("data", {})
    updated = []

    for sf_opt_key in list(data.keys()):
        low = sf_opt_key.lower()
        if "api_key" not in low and "apikey" not in low and "token" not in low:
            continue
        for provider, val in active.items():
            hints = _SF_MODULE_HINTS.get(provider, ())
            if any(h in low for h in hints):
                data[sf_opt_key] = val
                updated.append(sf_opt_key)

    if not updated:
        return {"ok": True, "synced_keys": [], "message": "Clés sauvegardées dans le Hub (aucune option SpiderFoot correspondante trouvée)."}

    form = urllib.parse.urlencode({"allopts": json.dumps(data), "token": token}).encode("utf-8")
    save_res = http_json_fn(
        f"{sf_url}/savesettingsraw",
        method="POST",
        data=form,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        timeout=10,
    )
    return {
        "ok": bool(save_res.get("ok")),
        "synced_keys": updated,
        "message": f"{len(updated)} option(s) SpiderFoot synchronisée(s) : {', '.join(updated[:6])}",
    }
