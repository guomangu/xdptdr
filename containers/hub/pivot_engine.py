#!/usr/bin/env python3
"""
Moteur de pivots récursifs bornés par entropie & corrélation multi-axes — §4.

Réutilise `pivot_playbooks.py`, `raw_extractor.py`, `vault_correlator.py`,
`keyless_cache.py` et le verrou single-flight. Un rebond n'est décidé que si
les 4 conditions sont réunies (§4.2) :
  1. Seuil d'entropie/discriminance : H_norm(e) >= TAU_H (défaut 0.65)
  2. Profondeur bornée : d < D_max (défaut 2)
  3. Budget global : requêtes externes cumulées < B_max
  4. Déduplication single-flight : aucun couple (connecteur, valeur normalisée)
     déjà exécuté (cache keyless) ou en vol (verrou mémoire)
100 % bibliothèque standard Python 3.11.
"""

import math
import threading
import time

import connector_result
import error_privacy
import keyless_cache
import sse_bus
import vault
import vault_correlator
from connectors import registry as connectors_registry


TAU_H = 0.65
DEFAULT_MAX_DEPTH = 2
DEFAULT_MAX_BUDGET = 15

HIGH_DISCRIMINANCE_TYPES = frozenset({
    "email", "domain", "ip", "phone", "pgp_key", "ssh_key", "onion",
    "hash", "url", "siren", "siret", "iban", "crypto_address", "asn", "tls_cert",
})

GENERIC_TERMS = frozenset({
    "admin", "contact", "info", "support", "test", "hello", "webmaster",
    "postmaster", "root", "sales", "service", "mail", "www", "email", "name",
    "user", "account", "login", "home", "index", "default", "anon", "anonymous",
})

_INFLIGHT = set()
_INFLIGHT_LOCK = threading.Lock()


def normalized_entropy(value: str) -> float:
    """Entropie de Shannon normalisée H_norm ∈ [0, 1] sur la distribution des caractères."""
    s = str(value or "")
    n = len(s)
    if n <= 1:
        return 0.0
    freq = {}
    for ch in s:
        freq[ch] = freq.get(ch, 0) + 1
    h = 0.0
    for c in freq.values():
        p = c / n
        h -= p * math.log2(p)
    return h / math.log2(n)


def entity_entropy_norm(entity_type: str, value: str) -> float:
    """
    Discriminance normalisée d'une entité : les types techniques immuables
    (e-mail, domaine, IP, clé PGP…) sont très discriminants ; les termes
    génériques (admin, contact@, noms communs) sont plafonnés sous TAU_H.
    """
    t = str(entity_type or "").strip().lower().replace("type:", "")
    v = str(value or "").strip()
    if t in HIGH_DISCRIMINANCE_TYPES:
        base = 0.95
    else:
        base = normalized_entropy(v)
    if v.lower() in GENERIC_TERMS or len(v) <= 3:
        base = min(base, 0.30)
    return round(max(0.0, min(1.0, base)), 6)


def single_flight_key(connector: str, value_norm: str) -> str:
    return f"{str(connector or '').strip().lower()}|{str(value_norm or '').strip().lower()}"


def is_in_flight(key: str) -> bool:
    with _INFLIGHT_LOCK:
        return key in _INFLIGHT


def mark_in_flight(key: str) -> bool:
    """Retourne True si le verrou est acquis (pas déjà en vol)."""
    with _INFLIGHT_LOCK:
        if key in _INFLIGHT:
            return False
        _INFLIGHT.add(key)
        if len(_INFLIGHT) > 1024:
            _INFLIGHT.clear()
            _INFLIGHT.add(key)
        return True


def unmark_in_flight(key: str) -> None:
    with _INFLIGHT_LOCK:
        _INFLIGHT.discard(key)


def already_executed(connector: str, value_norm: str, inv_id: str = "") -> bool:
    """Vérifie le cache keyless (exécuté) et la file pivot (déjà en file)."""
    key = single_flight_key(connector, value_norm)
    try:
        cache = keyless_cache.get_cache()
        hit = cache.get("pivot", key, inv_id=inv_id or None)
        if hit is not None:
            return True
    except Exception:
        pass
    if inv_id:
        try:
            for row in vault.list_pivot_queue(inv_id, status=None, limit=500):
                if str(row.get("entity_norm", "")).lower() == str(value_norm).lower():
                    return True
        except Exception:
            pass
    return False


def mark_executed(connector: str, value_norm: str, inv_id: str = "") -> None:
    key = single_flight_key(connector, value_norm)
    try:
        cache = keyless_cache.get_cache()
        payload = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
        cache.set("pivot", key, payload, ttl=86400, inv_id=inv_id or None)
    except Exception:
        pass


def should_pivot(entity_type: str, value: str, depth: int = 1, budget_used: int = 0,
                 max_budget: int = DEFAULT_MAX_BUDGET, max_depth: int = DEFAULT_MAX_DEPTH,
                 tau: float = TAU_H, connector: str = "pivot", inv_id: str = "") -> dict:
    """
    Décision de rebond (§4.2) : entropie >= tau ET profondeur <= max_depth ET
    budget restant ET pas déjà exécuté/en vol (single-flight).
    Retourne {pivot: bool, reasons: {...}}.
    """
    value = str(value or "").strip()
    h = entity_entropy_norm(entity_type, value)
    reasons = {
        "entropy": h,
        "tau": tau,
        "depth": int(depth),
        "max_depth": int(max_depth),
        "budget_used": int(budget_used),
        "max_budget": int(max_budget),
    }
    if not value:
        reasons["fail"] = "empty_value"
        return {"pivot": False, "reasons": reasons}
    if h < tau:
        reasons["fail"] = "entropy_below_tau"
        return {"pivot": False, "reasons": reasons}
    if int(depth) > int(max_depth):
        reasons["fail"] = "max_depth_reached"
        return {"pivot": False, "reasons": reasons}
    if int(budget_used) >= int(max_budget):
        reasons["fail"] = "budget_exhausted"
        return {"pivot": False, "reasons": reasons}
    key = single_flight_key(connector, value)
    if is_in_flight(key) or already_executed(connector, value, inv_id):
        reasons["fail"] = "single_flight_duplicate"
        return {"pivot": False, "reasons": reasons}
    return {"pivot": True, "reasons": reasons}


def _default_run_entity(inv_id: str, entity_type: str, value: str, options: dict = None):
    """Exécute les connecteurs enregistrés pour un observable (zero-key d'abord)."""
    conns = connectors_registry.get_connectors_for(entity_type, keyless_only=False)
    results = []
    for c in conns:
        try:
            results.extend(connectors_registry.run_connector_sync(c, entity_type, value, options or {}) or [])
        except Exception:
            continue
    if inv_id:
        try:
            connector_result.ingest_connector_results(results, inv_id=inv_id, target=value)
        except Exception:
            pass
    return results


def expand_recursive(inv_id: str, entity_type: str, entity_value: str,
                     max_depth: int = DEFAULT_MAX_DEPTH, max_budget: int = DEFAULT_MAX_BUDGET,
                     tau: float = TAU_H, run_fn=None, sse_publish=None, seen=None,
                     cancel_check=None, begin_operation_fn=None,
                     finish_operation_fn=None) -> dict:
    """
    Expansion BFS bornée (§4.2) : chaque entité découverte est pivotée si
    `should_pivot` l'autorise ; les candidats de pivot des résultats alimentent
    la profondeur suivante. `cancel_check` est consulté avant chaque nouvelle
    itération et après une itération démarrée. `begin_operation_fn`, lorsqu'il
    est fourni, constitue la frontière atomique qui engage une opération avant
    son `run`; un refus empêche le démarrage. Une opération synchrone en cours
    n'est pas interrompue. Retourne aussi `cancel_requested` et, si une
    opération active échoue après la demande, `operation_error`.
    """
    pub = sse_publish or (lambda i, e, d: sse_bus.publish(i, e, d))
    run = run_fn or _default_run_entity
    seen = seen if seen is not None else set()
    budget_used = 0
    frontier = [(str(entity_type), str(entity_value), 1)]
    summary = {"run": 0, "skipped": 0, "findings": 0, "depth_max": 0, "visited": []}
    while frontier and budget_used < max_budget:
        if cancel_check and cancel_check():
            summary["cancel_requested"] = True
            break
        etype, value, depth = frontier.pop(0)
        norm = str(value).strip().lower()
        if (etype, norm) in seen:
            summary["skipped"] += 1
            continue
        seen.add((etype, norm))
        decision = should_pivot(etype, value, depth=depth, budget_used=budget_used,
                                max_budget=max_budget, max_depth=max_depth, tau=tau, inv_id=inv_id)
        if not decision["pivot"]:
            summary["skipped"] += 1
            pub(inv_id, "pivot.progress", {"entity": value[:120], "depth": depth, "skipped": True, "reason": decision["reasons"].get("fail", "")})
            continue
        key = single_flight_key("pivot", norm)
        if not mark_in_flight(key):
            summary["skipped"] += 1
            continue
        operation_started = False
        try:
            if begin_operation_fn:
                operation_started = bool(begin_operation_fn(
                    etype, value, depth, decision["reasons"]["entropy"]
                ))
                if not operation_started:
                    summary["cancel_requested"] = True
                    break
            else:
                if cancel_check and cancel_check():
                    summary["cancel_requested"] = True
                    break
                pub(inv_id, "pivot.progress", {
                    "entity": value[:120],
                    "depth": depth,
                    "running": True,
                    "entropy": decision["reasons"]["entropy"],
                })
                operation_started = True
            results = run(inv_id, etype, value, {"inv_id": inv_id}) or []
            budget_used += 1 + len(results)
            summary["run"] += 1
            summary["findings"] += len(results)
            summary["depth_max"] = max(summary["depth_max"], depth)
            mark_executed("pivot", norm, inv_id=inv_id)
            try:
                vault.enqueue_pivot(inv_id, etype, value, entity_norm=norm, priority_score=decision["reasons"]["entropy"], depth=depth)
            except Exception:
                pass
            if depth < max_depth:
                for r in results:
                    for cand in (r.get("pivot_candidates") or []) if isinstance(r, dict) else []:
                        ctype = str(cand.get("type", etype)).replace("type:", "")
                        cval = str(cand.get("value", "")).strip()
                        if cval:
                            frontier.append((ctype, cval, depth + 1))
            pub(inv_id, "pivot.progress", {"entity": value[:120], "depth": depth, "done": True, "results": len(results)})
        except Exception as exc:
            summary["skipped"] += 1
            correlation_id = error_privacy.log_internal_error(
                "http", "POST", "api.investigations", exc
            )
            pub(inv_id, "pivot.progress", {
                "depth": depth,
                "error": error_privacy.GENERIC_INTERNAL_ERROR,
                "correlation_id": correlation_id,
            })
            if cancel_check and cancel_check():
                summary["cancel_requested"] = True
                summary["operation_error"] = True
                summary["correlation_id"] = correlation_id
                break
        finally:
            if operation_started and finish_operation_fn:
                finish_operation_fn(etype, value, depth)
            unmark_in_flight(key)
    if cancel_check and cancel_check():
        summary["cancel_requested"] = True
    summary["budget_used"] = budget_used
    summary["ok"] = not summary.get("operation_error", False)
    return summary


def run_bounded_playbook(inv_id: str, plan: dict, connectors: list = None, max_budget: int = DEFAULT_MAX_BUDGET, sse_publish=None) -> dict:
    """
    Exécute un playbook `pivot_playbooks.plan_pivot_playbook` en respectant le
    budget et le seuil d'entropie (§4.2), avec les fonctions connecteurs du Hub.
    """
    import pivot_playbooks

    pub = sse_publish or (lambda i, e, d: sse_bus.publish(i, e, d))
    if not plan or plan.get("skipped"):
        return {"ok": False, "skipped": True, "reason": (plan or {}).get("skip_reason", "invalid_plan"), "connectors_run": [], "findings_produced": 0}
    decision = should_pivot(
        plan.get("entity_type", ""), plan.get("entity_norm") or plan.get("entity_raw", ""),
        depth=1, budget_used=0, max_budget=max_budget, inv_id=inv_id,
    )
    if not decision["pivot"]:
        pub(inv_id, "pivot.progress", {"entity": str(plan.get("entity_raw", ""))[:120], "skipped": True, "reason": decision["reasons"].get("fail", "")})
        return {"ok": False, "skipped": True, "reason": decision["reasons"].get("fail", "not_pivotable"), "connectors_run": [], "findings_produced": 0}

    def _app():
        import app
        return app

    A = _app()

    def searxng_fn(q):
        res = A.searxng_search(q, categories="general", inv_id=inv_id)
        items = res.get("results", []) if isinstance(res, dict) else []
        if items and inv_id:
            return vault.store_findings(inv_id, str(plan.get("core_entity") or q), [
                {"source": "searxng", "title": str(r.get("title", ""))[:200], "url": str(r.get("url", "")),
                 "value": str(r.get("url") or r.get("title", "")), "snippet": str(r.get("content", ""))[:400],
                 "engine": "searxng", "category": "web"}
                for r in items[:20]
            ])
        return 0

    def deep_fn(op, arg):
        import deep_sources
        fn_map = {
            "pgp_hkp": deep_sources.query_pgp_keyserver,
            "git_commits": deep_sources.enrich_git_identity_artifacts,
            "gravatar": None,
            "telegram": lambda a, **k: deep_sources.query_telegram_public([a], inv_id=inv_id, target=arg),
            "pastes_gists": deep_sources.query_paste_mirrors,
            "git": deep_sources.enrich_git_identity_artifacts,
            "crtsh": deep_sources.query_crtsh_logs,
            "wayback_cdx": deep_sources.query_wayback_cdx,
            "opendata_entreprises": lambda a, **k: A.query_opendata_gouv_entreprises(A.taxonomy.parse_target_spec(a), inv_id) if hasattr(A, "query_opendata_gouv_entreprises") else 0,
            "orcid": lambda a, **k: A.query_orcid_public(A.taxonomy.parse_target_spec(a), inv_id) if hasattr(A, "query_orcid_public") else 0,
        }
        fn = fn_map.get(op)
        if fn is None:
            return 0
        try:
            res = fn(arg, inv_id=inv_id, target=str(plan.get("core_entity") or arg))
            return res.get("stored", res.get("added", 0)) if isinstance(res, dict) else int(res or 0)
        except Exception:
            return 0

    def webcheck_fn(url):
        wc = A.run_webcheck_cached(url, timeout=6.0, inv_id=inv_id)
        if isinstance(wc, dict) and wc.get("ok") and inv_id:
            import webcheck as _wc
            items = _wc.webcheck_to_findings(wc, target=str(plan.get("core_entity") or url))
            if items:
                return vault.store_findings(inv_id, str(plan.get("core_entity") or url), items)
        return 0

    def socmint_fn(op, arg):
        if inv_id:
            return A.run_socmint_sync(arg, mode=("email" if op == "holehe" else "username"), inv_id=inv_id)
        return {"ok": False}

    out = pivot_playbooks.execute_pivot_playbook(
        plan,
        searxng_fn=searxng_fn if "searxng" in plan.get("connectors", []) else None,
        deep_fn=deep_fn if "deep_sources" in plan.get("connectors", []) else None,
        webcheck_fn=webcheck_fn if "webcheck" in plan.get("connectors", []) else None,
        socmint_fn=socmint_fn if "socmint" in plan.get("connectors", []) else None,
    )
    try:
        vault.enqueue_pivot(inv_id, plan.get("entity_type", ""), plan.get("entity_raw", ""), entity_norm=plan.get("entity_norm", ""), priority_score=decision["reasons"]["entropy"], depth=1)
    except Exception:
        pass
    pub(inv_id, "pivot.progress", {"entity": str(plan.get("entity_raw", ""))[:120], "depth": 1, "done": True, "findings_produced": out.get("findings_produced", 0)})
    return out


def edge_label(confidence: float) -> str:
    """Typage des arêtes (§4.3) : confirmed >= 0.85, probable >= 0.60, sinon hypothesis."""
    return vault_correlator.classify_edge_label(confidence)


def multi_axis_confidence(axes) -> float:
    """C(u,v) = 1 - prod(1 - w_i * s_i) sur les axes indépendants (§4.3)."""
    return vault_correlator.aggregate_confidence_axes(axes)
