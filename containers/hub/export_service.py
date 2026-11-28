#!/usr/bin/env python3
"""
Service de génération des exports scellés (Markdown & JSON HMAC-SHA256) (Lot 5).
100 % bibliothèque standard Python 3.11.
"""

import json

import tree_engine


def build_markdown_report(inv: dict, vault_mod) -> str:
    inv_id = inv.get("id", "")
    vsum = vault_mod.get_investigation_vault_summary(inv_id) if inv_id else {}
    lines = [
        f"# Rapport OSINT : {inv.get('name', inv.get('target', 'Sans titre'))}",
        "",
        f"- **Cible :** `{inv.get('target', '')}` ({inv.get('target_type', 'unknown')})",
        f"- **Date (UTC) :** {inv.get('created_at', '')}",
        f"- **IP de sortie VPN :** `{inv.get('vpn_ip', 'Inconnue')}`",
        f"- **Scan SpiderFoot ID :** `{inv.get('spiderfoot_scan_id') or 'Non lancé'}`",
        f"- **Coffre SQLite :** {vsum.get('findings_count', 0)} découvertes · {vsum.get('relations_count', 0)} relations · {len(vsum.get('archives') or [])} archives scellées",
        "",
    ]
    if inv.get("notes"):
        lines += ["## Notes d'analyse", "", inv["notes"], ""]

    corrs = vsum.get("correlations") or []
    if corrs:
        lines += [f"## ⚡ Corrélations critiques ({len(corrs)})", ""]
        for c in corrs:
            sev = "ALERTE HAUTE" if c.get("severity") == "high" else "PIVOT"
            lines.append(f"- **[{sev}] {c.get('title', '')}** — {c.get('description', '')}")
        lines.append("")

    htree = vsum.get("hierarchical_tree") or []
    by_cat = vsum.get("by_category") or {}
    if htree:
        lines += tree_engine.render_tree_markdown(htree)
    elif by_cat:
        lines += ["## Découvertes classées (Coffre unifié : SearXNG, SpiderFoot, Web-Check, SOCMINT, Forensics)", ""]
        for cat_key, cat_label in vault_mod.CATEGORIES.items():
            cat_items = by_cat.get(cat_key) or []
            if not cat_items:
                continue
            lines.append(f"### {cat_label} ({len(cat_items)})")
            for f in cat_items[:60]:
                t = f.get("title") or f.get("value") or ""
                v = f.get("value") or ""
                u = f.get("url") or ""
                src = f.get("source") or ""
                conf = int(round(float(f.get("confidence") or 0.85) * 100))
                val_suffix = f" — `{v}`" if (v and v != u and v not in t) else ""
                if u:
                    lines.append(f"- **[{t}]({u})**{val_suffix} *(source: {src}, conf: {conf}%)*")
                else:
                    lines.append(f"- `{v or t}` *(source: {src}, conf: {conf}%)*")
            lines.append("")

    entities = inv.get("entities") or {}
    if any(entities.values()):
        lines += ["## Entités extraites (SearXNG)", ""]
        for label, key in [("E-mails", "emails"), ("Domaines", "domains"), ("Adresses IP", "ips")]:
            vals = entities.get(key) or []
            if vals:
                lines.append(f"### {label} ({len(vals)})")
                for v in vals:
                    lines.append(f"- `{v}`")
                lines.append("")

    archives = vsum.get("archives") or []
    if archives:
        lines += [f"## Archives hors-ligne scellées ({len(archives)})", ""]
        for a in archives:
            lines.append(
                f"- **{a.get('title') or a.get('url')}** (`{a.get('url')}`) — "
                f"UTC: `{a.get('captured_at')}` · SHA256: `{(a.get('sha256') or '')[:16]}…` · "
                f"HMAC: `{(a.get('hmac_seal') or 'n/a')[:16]}…`"
            )
        lines.append("")

    results = inv.get("searxng_results") or []
    if results and not by_cat:
        lines += [f"## Résultats SearXNG ({len(results)})", ""]
        for idx, r in enumerate(results, 1):
            title = r.get("title") or r.get("url") or "Sans titre"
            url = r.get("url", "")
            snippet = (r.get("content") or "").replace("\n", " ")
            engine = r.get("engine") or ", ".join(r.get("engines") or [])
            lines.append(f"{idx}. **[{title}]({url})** *(moteur: {engine})*")
            if snippet:
                lines.append(f"   > {snippet}")
        lines.append("")

    body_text = "\n".join(lines)
    seal = vault_mod.seal_export_content(
        body_text.encode("utf-8"),
        vpn_ip=inv.get("vpn_ip", "Inconnue"),
        target=inv.get("target", "general"),
    )
    return f"{body_text}\n```\n{seal['block']}\n```\n"


def build_sealed_json_export(inv: dict, vault_mod) -> bytes:
    inv_id = inv.get("id", "")
    vsum = vault_mod.get_investigation_vault_summary(inv_id) if inv_id else {}
    enriched = dict(inv)
    enriched["hierarchical_tree"] = vsum.get("hierarchical_tree", [])
    enriched["vault_summary"] = vsum
    payload_bytes = json.dumps(enriched, ensure_ascii=False, indent=2).encode("utf-8")
    seal = vault_mod.seal_export_content(
        payload_bytes,
        vpn_ip=inv.get("vpn_ip", "Inconnue"),
        target=inv.get("target", "general"),
    )
    sealed_doc = dict(enriched)
    sealed_doc["integrity_seal"] = {
        "sha256_content": seal["sha256"],
        "timestamp_utc": seal["timestamp_utc"],
        "vpn_exit_ip": seal["vpn_ip"],
        "hmac_seal": seal["hmac_seal"],
    }
    return json.dumps(sealed_doc, ensure_ascii=False, indent=2).encode("utf-8")
