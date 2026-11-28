#!/usr/bin/env python3
"""
Playbooks multi-connecteurs déterministes par type d'entité (Lot 3).
Maximise les informations corrélées par pivot en un minimum de requêtes réseau,
en s'appuyant sur le cache `external_call_cache` et la file `pivot_queue`.
100 % bibliothèque standard Python 3.11.
"""

import re
import unicodedata


def _norm_type(entity_type: str) -> str:
    t = str(entity_type or "").strip().lower()
    if not t:
        return "type:keyword"
    if not t.startswith("type:"):
        t = "type:" + t
    aliases = {
        "type:handle": "type:username",
        "type:pseudo": "type:username",
        "type:person": "type:person_name",
        "type:name": "type:person_name",
        "type:org": "type:organization",
        "type:company": "type:organization",
    }
    return aliases.get(t, t)


def normalize_phone_variants(raw_phone: str) -> dict:
    """Normalise un numéro en E.164 et génère les variantes nationales FR pour SearXNG."""
    digits = re.sub(r"\D+", "", str(raw_phone or ""))
    e164 = str(raw_phone or "").strip()
    nat10 = ""
    if digits.startswith("0033") and len(digits) == 13:
        nat10 = "0" + digits[4:]
        e164 = "+33" + digits[4:]
    elif digits.startswith("33") and len(digits) == 11:
        nat10 = "0" + digits[2:]
        e164 = "+" + digits
    elif digits.startswith("0") and len(digits) == 10:
        nat10 = digits
        e164 = "+33" + digits[1:]
    elif digits:
        e164 = "+" + digits if not str(raw_phone).strip().startswith("+") else str(raw_phone).strip()

    variants = [e164] if e164 else []
    if len(nat10) == 10:
        pairs = [nat10[i:i + 2] for i in range(0, 10, 2)]
        variants.extend([
            " ".join(pairs),
            ".".join(pairs),
            "-".join(pairs),
            nat10,
        ])
    dedup = []
    for v in variants:
        if v and v not in dedup:
            dedup.append(v)
    return {"e164": e164, "variants": dedup}


def normalize_entity_value(entity_type: str, entity_raw: str) -> str:
    et = _norm_type(entity_type)
    raw = unicodedata.normalize("NFKC", str(entity_raw or "")).strip()
    if et == "type:username":
        return raw.lstrip("@").lower()
    if et == "type:phone":
        return normalize_phone_variants(raw)["e164"].lower()
    if et in ("type:siren", "type:siret"):
        return re.sub(r"\D+", "", raw)
    if et == "type:domain":
        d = re.sub(r"^https?://", "", raw, flags=re.IGNORECASE).split("/")[0].lower()
        return d[4:] if d.startswith("www.") else d
    return re.sub(r"\s+", " ", raw).lower()


def plan_pivot_playbook(
    entity_type: str,
    entity_raw: str,
    core_entity: str = "",
    context: dict = None,
) -> dict:
    """
    Construit le plan d'exécution déterministe (connecteurs, tâches, requêtes SearXNG)
    pour un pivot donné selon la matrice Lot 3 §3.2.
    """
    ctx = context or {}
    et = _norm_type(entity_type)
    raw = str(entity_raw or "").strip()
    norm = normalize_entity_value(et, raw)
    core = str(core_entity or "").strip()
    target_kind = str(ctx.get("target_kind") or ("person" if core and " " in core and "@" not in core else "general"))
    best_qual = str(ctx.get("best_qualifier") or "").strip()

    plan = {
        "entity_type": et,
        "entity_raw": raw,
        "entity_norm": norm,
        "core_entity": core,
        "connectors": [],
        "tasks": [],
        "searxng_queries": [],
        "skipped": False,
        "skip_reason": "",
    }

    if not raw or not norm:
        plan["skipped"] = True
        plan["skip_reason"] = "empty_entity"
        return plan

    if et == "type:email":
        local_part = norm.split("@", 1)[0] if "@" in norm else norm
        plan["connectors"] = ["socmint", "deep_sources", "searxng"]
        plan["tasks"] = [
            {"connector": "socmint", "op": "holehe", "arg": norm},
            {"connector": "deep_sources", "op": "pgp_hkp", "arg": norm},
            {"connector": "deep_sources", "op": "git_commits", "arg": norm},
            {"connector": "deep_sources", "op": "gravatar", "arg": norm},
        ]
        plan["searxng_queries"] = [f'"{norm}"']
        if core and local_part and len(local_part) >= 3:
            plan["searxng_queries"].append(f'"{local_part}" "{core}"')

    elif et == "type:username":
        handle = norm.lstrip("@")
        plan["connectors"] = ["socmint", "deep_sources", "searxng"]
        plan["tasks"] = [
            {"connector": "socmint", "op": "maigret", "arg": handle},
            {"connector": "deep_sources", "op": "telegram", "arg": handle},
            {"connector": "deep_sources", "op": "pastes_gists", "arg": handle},
            {"connector": "deep_sources", "op": "git", "arg": handle},
        ]
        if core and len(handle) <= 6:
            plan["searxng_queries"] = [f'("@{handle}" OR "{handle}") "{core}"']
        else:
            plan["searxng_queries"] = [f'"@{handle}" OR "{handle}"']
            if core:
                plan["searxng_queries"].append(f'"{handle}" "{core}"')

    elif et == "type:domain":
        dom = norm
        plan["connectors"] = ["webcheck", "deep_sources", "searxng"]
        plan["tasks"] = [
            {"connector": "webcheck", "op": "audit_tls_san_analytics_relme", "arg": f"https://{dom}"},
            {"connector": "deep_sources", "op": "crtsh", "arg": dom},
            {"connector": "deep_sources", "op": "wayback_cdx", "arg": dom},
        ]
        if core and target_kind == "person":
            plan["searxng_queries"] = [f'site:{dom} "{core}"']
        else:
            plan["searxng_queries"] = [f'"{dom}"']

    elif et in ("type:siren", "type:siret", "type:organization"):
        plan["connectors"] = ["deep_sources", "searxng"]
        siren_val = norm[:9] if et == "type:siret" and len(norm) == 14 else norm
        plan["tasks"] = [
            {"connector": "deep_sources", "op": "opendata_entreprises", "arg": siren_val},
        ]
        if et in ("type:siren", "type:siret"):
            plan["searxng_queries"] = [f'"{siren_val}"']
            if core:
                plan["searxng_queries"].append(f'"{siren_val}" "{core}"')
        else:
            plan["searxng_queries"] = [f'"{raw}" "{core}"'] if core else [f'"{raw}"']

    elif et == "type:phone":
        pv = normalize_phone_variants(raw)
        plan["connectors"] = ["searxng"]
        plan["tasks"] = [
            {"connector": "searxng", "op": "phone_variants", "arg": pv["e164"]},
        ]
        if pv["variants"]:
            or_clause = " OR ".join(f'"{v}"' for v in pv["variants"][:4])
            plan["searxng_queries"] = [or_clause]

    elif et == "type:person_name":
        parts = [p for p in re.split(r"\s+", raw) if p]
        plan["connectors"] = ["deep_sources", "searxng"]
        plan["tasks"] = [
            {"connector": "deep_sources", "op": "orcid", "arg": raw},
            {"connector": "deep_sources", "op": "opendata_entreprises", "arg": raw},
        ]
        if len(parts) >= 2:
            rev = f"{parts[-1]} {' '.join(parts[:-1])}"
            base_q = f'"{raw}" OR "{rev}"'
        else:
            base_q = f'"{raw}"'
        plan["searxng_queries"] = [base_q]
        if best_qual:
            plan["searxng_queries"].append(f'({base_q}) "{best_qual}"')

    else:
        # type:named_entity / type:keyword / autres mots-clés contextuels
        # Règle stricte : jamais requêté seul, toujours ancré au noyau core_entity
        if not core:
            plan["skipped"] = True
            plan["skip_reason"] = "unanchored_keyword_requires_core_entity"
            return plan
        plan["connectors"] = ["searxng"]
        plan["tasks"] = [
            {"connector": "searxng", "op": "anchored_keyword", "arg": f'"{core}" "{raw}"'},
        ]
        plan["searxng_queries"] = [f'"{core}" "{raw}"']

    return plan


def execute_pivot_playbook(
    plan: dict,
    *,
    searxng_fn=None,
    deep_fn=None,
    webcheck_fn=None,
    socmint_fn=None,
) -> dict:
    """
    Exécute un plan de playbook en déléguant aux fonctions connecteurs injectées.
    Retourne un résumé structuré {ok, connectors_run, findings_produced, errors}.
    """
    if not plan or plan.get("skipped"):
        return {
            "ok": False,
            "skipped": True,
            "reason": (plan or {}).get("skip_reason", "invalid_plan"),
            "connectors_run": [],
            "findings_produced": 0,
            "errors": [],
        }

    connectors_run = []
    errors = []
    findings_produced = 0

    if "searxng" in plan.get("connectors", []) and callable(searxng_fn):
        connectors_run.append("searxng")
        for q in plan.get("searxng_queries", []):
            try:
                res = searxng_fn(q)
                if isinstance(res, int):
                    findings_produced += res
                elif isinstance(res, dict):
                    findings_produced += int(res.get("added", res.get("count", 0)) or 0)
            except Exception as exc:
                errors.append(f"searxng:{exc}")

    if "deep_sources" in plan.get("connectors", []) and callable(deep_fn):
        connectors_run.append("deep_sources")
        for task in [t for t in plan.get("tasks", []) if t.get("connector") == "deep_sources"]:
            try:
                res = deep_fn(task.get("op"), task.get("arg"))
                if isinstance(res, int):
                    findings_produced += res
                elif isinstance(res, dict):
                    findings_produced += int(res.get("added", res.get("count", 0)) or 0)
            except Exception as exc:
                errors.append(f"deep_sources:{task.get('op')}:{exc}")

    if "webcheck" in plan.get("connectors", []) and callable(webcheck_fn):
        connectors_run.append("webcheck")
        for task in [t for t in plan.get("tasks", []) if t.get("connector") == "webcheck"]:
            try:
                res = webcheck_fn(task.get("arg"))
                if isinstance(res, int):
                    findings_produced += res
                elif isinstance(res, dict):
                    findings_produced += int(res.get("added", 1 if res.get("ok") else 0) or 0)
            except Exception as exc:
                errors.append(f"webcheck:{exc}")

    if "socmint" in plan.get("connectors", []) and callable(socmint_fn):
        connectors_run.append("socmint")
        for task in [t for t in plan.get("tasks", []) if t.get("connector") == "socmint"]:
            try:
                res = socmint_fn(task.get("op"), task.get("arg"))
                if isinstance(res, int):
                    findings_produced += res
                elif isinstance(res, dict):
                    findings_produced += int(res.get("added", res.get("count", 0)) or 0)
            except Exception as exc:
                errors.append(f"socmint:{task.get('op')}:{exc}")

    return {
        "ok": len(errors) == 0,
        "skipped": False,
        "connectors_run": connectors_run,
        "findings_produced": findings_produced,
        "errors": errors,
    }
