#!/usr/bin/env python3
"""
Journal d'audit append-only des appels d'agents IA — plan d'amélioration §1.5.

Chaque appel d'outil MCP / endpoint de contrôle par un agent IA est journalisé
en JSONL dans `hub-data/agent_audit.jsonl` (timestamp, acteur, outil, paramètres,
résultat, durée, scope). Écriture atomique par ligne, jamais de réécriture.
100 % bibliothèque standard Python 3.11.
"""

import json
import os
import threading
import time
from pathlib import Path

DATA_DIR = Path(os.environ.get("HUB_DATA_DIR", "/data"))
AUDIT_FILE = DATA_DIR / "agent_audit.jsonl"

_AUDIT_LOCK = threading.Lock()
_MAX_PARAMS_LEN = 4000
_MAX_RESULT_LEN = 4000


def _truncate(val, limit: int):
    s = val if isinstance(val, str) else json.dumps(val, ensure_ascii=False, default=str)
    return s[:limit]


def audit_path() -> Path:
    return AUDIT_FILE


def log_call(actor: str, tool: str, params=None, result=None, duration_ms: float = 0.0, scope: str = "", ok: bool = True) -> dict:
    """
    Ajoute une ligne d'audit append-only. Ne lève jamais d'exception.
    Retourne l'enregistrement écrit (ou {"ok": False} en cas d'échec).
    """
    entry = {
        "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "actor": str(actor or "anonymous")[:80],
        "tool": str(tool or "")[:120],
        "scope": str(scope or "")[:40],
        "params": _truncate(params if params is not None else {}, _MAX_PARAMS_LEN),
        "result": _truncate(result if ok else {"error": result}, _MAX_RESULT_LEN),
        "ok": bool(ok),
        "duration_ms": round(float(duration_ms or 0.0), 3),
    }
    line = json.dumps(entry, ensure_ascii=False, separators=(",", ":"))
    try:
        with _AUDIT_LOCK:
            DATA_DIR.mkdir(parents=True, exist_ok=True)
            with open(AUDIT_FILE, "a", encoding="utf-8") as fh:
                fh.write(line + "\n")
            try:
                os.chmod(AUDIT_FILE, 0o600)
            except OSError:
                pass
    except Exception:
        return {"ok": False}
    return entry


def read_audit(limit: int = 100) -> list:
    """Relit les `limit` dernières lignes d'audit (pour revue humaine)."""
    try:
        if not AUDIT_FILE.exists():
            return []
        lines = AUDIT_FILE.read_text(encoding="utf-8", errors="replace").splitlines()
        out = []
        for ln in lines[-max(1, int(limit)):]:
            try:
                out.append(json.loads(ln))
            except json.JSONDecodeError:
                continue
        return out
    except Exception:
        return []
