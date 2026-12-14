#!/usr/bin/env python3
"""
Gestionnaire centralisé de clés API OSINT (`hub-data/api_keys.json`, permissions 0600).
- Stockage local sécurisé + masquage `••••1234` pour l'API GET
- Propagation automatique vers les modules SpiderFoot compatibles via `/optsraw` + `/savesettingsraw`
100 % bibliothèque standard Python 3.11.
"""

import json
import os
import stat
import tempfile
import threading
import time
import urllib.parse
from pathlib import Path

DATA_DIR = Path(os.environ.get("HUB_DATA_DIR", "/data"))
API_KEYS_FILE = DATA_DIR / "api_keys.json"
_KEYS_LOCK = threading.Lock()

PROVIDERS = ("github", "virustotal", "shodan", "hunter", "hibp")
INVALID_KEYS_MESSAGE = (
    "La configuration des clés API est invalide ou illisible. "
    "Corrigez localement le fichier de configuration avant de réessayer."
)

# Correspondance souple entre nos noms de fournisseurs et les modules SpiderFoot
_SF_MODULE_HINTS = {
    "github": ("github",),
    "virustotal": ("virustotal",),
    "shodan": ("shodan",),
    "hunter": ("hunter",),
    "hibp": ("haveibeenpwned", "hibp"),
}


def _secure_data_dir():
    lexical = Path(os.path.abspath(os.fspath(DATA_DIR)))
    resolved = DATA_DIR.resolve(strict=False)
    if resolved != lexical:
        raise RuntimeError("HUB_DATA_DIR contient un lien symbolique; écriture refusée.")
    DATA_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
    if DATA_DIR.is_symlink() or not DATA_DIR.is_dir():
        raise RuntimeError("HUB_DATA_DIR doit être un répertoire réel.")
    os.chmod(DATA_DIR, 0o700)


def _load_raw_state():
    """Retourne un état explicite sans exposer de détails du fichier."""
    try:
        _secure_data_dir()
        try:
            file_stat = API_KEYS_FILE.lstat()
        except FileNotFoundError:
            # exists() suit les symlinks et confond un symlink dangling avec
            # une absence. lexists() garde ces deux états distincts.
            return ("invalid", None) if os.path.lexists(API_KEYS_FILE) else ("absent", {})
        if not stat.S_ISREG(file_stat.st_mode):
            return "invalid", None

        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        fd = os.open(API_KEYS_FILE, flags)
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                return "invalid", None
            try:
                os.fchmod(fd, 0o600)
            except OSError:
                pass
            with os.fdopen(fd, "r", encoding="utf-8") as key_file:
                fd = -1
                data = json.load(key_file)
            if not isinstance(data, dict):
                return "invalid", None
            return "valid", data
        finally:
            if fd >= 0:
                os.close(fd)
    except Exception:
        # Ne jamais laisser remonter un chemin, un message OS ou un détail JSON
        # à l'API: l'état invalide est volontairement générique.
        return "invalid", None


def _load_raw():
    """Compatibilité interne: dictionnaire chargé, ou None si invalide."""
    state, data = _load_raw_state()
    if state == "invalid":
        return None
    return data


def _save_raw(data):
    _secure_data_dir()
    with _KEYS_LOCK:
        fd, tmp_name = tempfile.mkstemp(prefix=".api_keys.", suffix=".tmp", dir=DATA_DIR)
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as tmp_file:
                tmp_file.write(json.dumps(data, ensure_ascii=False, indent=2))
                tmp_file.flush()
                os.fsync(tmp_file.fileno())
            os.replace(tmp_name, API_KEYS_FILE)
            try:
                os.chmod(API_KEYS_FILE, 0o600)
            except OSError:
                pass
        finally:
            try:
                os.unlink(tmp_name)
            except FileNotFoundError:
                pass


def mask_key(val):
    if not val:
        return ""
    s = str(val).strip()
    if len(s) <= 4:
        return "••••"
    return f"••••{s[-4:]}"


def get_raw_key(provider):
    raw = _load_raw()
    return str((raw or {}).get(provider, "") or "").strip()


def get_masked_keys():
    state, raw = _load_raw_state()
    if state == "invalid":
        return {"ok": False, "state": "invalid", "error": INVALID_KEYS_MESSAGE}

    masked = {}
    configured = {}
    for p in PROVIDERS:
        val = str(raw.get(p, "") or "").strip()
        masked[p] = mask_key(val)
        configured[p] = bool(val)
    return {
        "ok": True,
        "state": state,
        "keys": masked,
        "configured": configured,
        "providers": list(PROVIDERS),
    }


def save_keys(payload):
    if not isinstance(payload, dict):
        return {"ok": False, "error": "Payload invalide."}
    state, raw = _load_raw_state()
    if state == "invalid":
        return {"ok": False, "state": "invalid", "error": INVALID_KEYS_MESSAGE}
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
    _secure_data_dir()
    if not AGENT_TOKENS_FILE.exists():
        return {}
    try:
        if not stat.S_ISREG(AGENT_TOKENS_FILE.lstat().st_mode):
            return None
        try:
            os.chmod(AGENT_TOKENS_FILE, 0o600)
        except OSError:
            pass
        data = json.loads(AGENT_TOKENS_FILE.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            return None
        return data
    except Exception:
        return None


def _save_tokens(data):
    _secure_data_dir()
    with _TOKENS_LOCK:
        fd, tmp_name = tempfile.mkstemp(prefix=".agent_tokens.", suffix=".tmp", dir=DATA_DIR)
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as tmp_file:
                tmp_file.write(json.dumps(data, ensure_ascii=False, indent=2))
                tmp_file.flush()
                os.fsync(tmp_file.fileno())
            os.replace(tmp_name, AGENT_TOKENS_FILE)
            try:
                os.chmod(AGENT_TOKENS_FILE, 0o600)
            except OSError:
                pass
        finally:
            try:
                os.unlink(tmp_name)
            except FileNotFoundError:
                pass


def issue_agent_token(name: str, scopes=None) -> dict:
    """Crée un token d'agent IA. Le token en clair n'est retourné qu'une seule fois."""
    import secrets
    clean_scopes = [s for s in (scopes or []) if s in SCOPES] or ["read_only"]
    token = "xdptdr_" + secrets.token_urlsafe(24)
    token_id = _hash_token(token)[:16]
    tokens = _load_tokens()
    if tokens is None:
        return {"ok": False, "error": "Le fichier de jetons est invalide; il a été conservé sans modification."}
    tokens[token_id] = {
        "name": str(name or "agent")[:80],
        "scopes": clean_scopes,
        "created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
    _save_tokens(tokens)
    return {"ok": True, "token_id": token_id, "token": token, "name": tokens[token_id]["name"], "scopes": clean_scopes}


def revoke_agent_token(token_id: str) -> dict:
    tokens = _load_tokens()
    if tokens is None:
        return {"ok": False, "error": "Le fichier de jetons est invalide; il a été conservé sans modification."}
    existed = str(token_id) in tokens
    if existed:
        del tokens[str(token_id)]
        _save_tokens(tokens)
    return {"ok": True, "revoked": existed}


def list_agent_tokens() -> dict:
    tokens = _load_tokens()
    if tokens is None:
        return {"ok": False, "scopes": list(SCOPES), "tokens": [], "error": "Le fichier de jetons est invalide."}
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
    Autorise uniquement un token d'agent provisionné et valide pour le scope.
    Le premier token doit être créé hors bande, depuis la machine qui héberge
    le Hub; une API HTTP anonyme ne peut pas amorcer l'accès privilégié.
    """
    tokens = _load_tokens()
    if tokens is None:
        return {"ok": False, "error": "Le fichier de jetons est invalide.", "scope": required_scope}
    if not token:
        return {"ok": False, "error": "Token agent provisionné requis (header X-Agent-Token).", "scope": required_scope}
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


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="Provisionner un token d’agent Hub hors bande.")
    parser.add_argument("command", choices=("issue-token",))
    parser.add_argument("--name", default="local-operator")
    parser.add_argument("--scopes", nargs="+", choices=SCOPES, default=["admin_opsec"])
    args = parser.parse_args()
    print(json.dumps(issue_agent_token(args.name, args.scopes), ensure_ascii=False))
