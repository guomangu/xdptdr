#!/usr/bin/env python3
"""LOT 5 — Connecteur plugin : sources Clearnet zero-key (keyless_providers.py)."""

from connectors.base import BaseConnector


class KeylessNetConnector(BaseConnector):
    name = "keyless_net"
    supported_types = ("ip", "domain", "url", "email", "hash")
    requires_api_key = False
    priority = 5  # exécuté tôt : 100 % gratuit, sans clé

    async def run(self, observable_type: str, value: str, options: dict = None) -> list:
        import keyless_providers

        opts = options or {}
        res = await keyless_providers.enrich_observable_async(
            observable_type,
            value,
            inv_id=str(opts.get("inv_id", "")),
            target=str(opts.get("target", "") or value),
            force_refresh=bool(opts.get("force_refresh", False)),
            sources=opts.get("sources") or None,
            ingest=False,  # l'ingestion Coffre est faite par le registre (run_for)
        )
        return res.get("results", []) or []


# ==============================================================================
# Spec V2 §5 — Pipeline passif réseau déterministe sur un domaine validé
# ==============================================================================
def passive_network_pipeline(domain, http_get=None, cache=None, force_refresh=False, inv_id="", target=""):
    """
    Séquence déterministe zero-key sur un domaine (§5) :
      1. CT (crt.sh, circuit-breaker -> certspotter sur 502/503/504/timeout)
      2. DoH TXT (SPF plages/prestataires + jetons SaaS) et MX (fournisseur mail)
      3. Wayback CDX (sous-domaines + chemins historiques, fichiers oubliés)
      4. RIPEstat prefix-overview (ASN + détenteur) pour chaque IP résolue
      5. RDAP (registrar, dates, NS)
    Retourne une liste de ConnectorResult normalisés (dédupliqués, cachés).
    """
    import keyless_providers as kp
    import raw_extractor

    dom = kp._root_domain(domain)
    if not dom:
        return []
    all_results = []
    steps = {}

    def _step(name, fn, *args, **kwargs):
        try:
            res = fn(*args, http_get=http_get, cache=cache, force_refresh=force_refresh, **kwargs)
            steps[name] = {"ok": True, "count": len(res)}
            all_results.extend(res)
            return res
        except Exception as exc:
            steps[name] = {"ok": False, "error": str(exc), "count": 0}
            return []

    # 1. Certificate Transparency (avec repli certspotter géré dans query_crtsh)
    _step("ct_crtsh", kp.query_crtsh, dom)
    # 2. DoH : A/AAAA + TXT/SPF/tokens + MX
    ips = _step("doh_records", kp.query_doh, dom, record_types=("A", "AAAA"))
    _step("doh_txt_spf", kp.query_doh_txt_analysis, dom)
    # 3. Wayback CDX + fichiers oubliés
    wb = _step("wayback_cdx", kp.query_wayback, dom)
    try:
        forgotten = raw_extractor.filter_forgotten_files([r["value"] for r in wb if r])
        steps["wayback_forgotten_files"] = {"ok": True, "count": len(forgotten)}
        import connector_result
        for u in forgotten[:50]:
            all_results.append(connector_result.normalize_connector_result({
                "connector": "keyless_wayback_forgotten",
                "observable_type": "url", "value": u,
                "title": f"Fichier/archive oublié(e) : {u[:160]}",
                "snippet": f"URL historique sensible pour *.{dom}",
                "confidence": 0.75,
                "provenance": {"source_name": "Wayback CDX", "source_url": u, "via_tor": False},
            }))
    except Exception:
        pass
    # 4. RIPEstat prefix-overview pour chaque IP résolue (ASN + détenteur + warning_matcher)
    for r in ips:
        if r and r.get("observable_type") == "ip":
            _step(f"ripestat_prefix:{r['value']}", kp.query_ripestat_prefix, r["value"])
    # 5. RDAP
    _step("rdap", kp.query_rdap, dom)

    # Normalisation & déduplication (cache horodaté géré par _fetch_cached)
    seen, dedup = set(), []
    for x in all_results:
        if not x:
            continue
        k = (x.get("observable_type"), str(x.get("value", "")).lower())
        if k in seen:
            continue
        seen.add(k)
        dedup.append(x)
    return {
        "ok": True,
        "domain": dom,
        "steps": steps,
        "count": len(dedup),
        "results": dedup,
    }
