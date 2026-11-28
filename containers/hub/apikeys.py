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
