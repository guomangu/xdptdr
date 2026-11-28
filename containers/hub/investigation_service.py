#!/usr/bin/env python3
"""
Service d'orchestration des requêtes OSINT et d'extraction d'entités d'investigation (Lot 5).
100 % bibliothèque standard Python 3.11.
"""

import re
import urllib.parse

import taxonomy


def format_qualifier_clause(qualifiers, max_items: int = 4) -> str:
    """Construit une clause booléenne SearXNG `(q1 OR q2 OR ...)` à partir des qualificateurs prioritaires."""
    parts = []
    for q in (qualifiers or [])[:max_items]:
        v = str(q.get("value") or "").strip()
        if not v:
            continue
        parts.append(f'"{v}"' if " " in v else v)
    if not parts:
        return ""
    return "(" + " OR ".join(parts) + ")" if len(parts) > 1 else parts[0]


def build_osint_queries(target: str, preset: str = "general") -> list:
    """Génère des requêtes OSINT optimisées à partir de l'analyse multi-termes."""
    spec = taxonomy.parse_target_spec(target)
    t = spec["clean"]
    core = spec["core_entity"] or t
    ttype = spec["kind"]
    quals = spec["qualifiers"]
    q_clause = format_qualifier_clause(quals, max_items=4)
    core_q = f'"{core}"' if " " in core else core

    if preset == "docs":
        if ttype == "domain":
            return [f"site:{core} (filetype:pdf OR filetype:doc OR filetype:docx OR filetype:xls OR filetype:xlsx)"]
        if q_clause:
            return [f"{core_q} {q_clause} (filetype:pdf OR filetype:doc OR filetype:xls OR filetype:csv)"]
        return [f"{core_q} (filetype:pdf OR filetype:doc OR filetype:xls OR filetype:csv)"]

    if preset == "subdomains":
        if ttype == "domain":
            return [f"site:*.{core} -www.{core}"]
        return [f"{core_q} (subdomain OR staging OR dev OR admin OR api)"]

    if preset == "leaks":
        if ttype == "domain":
            return [f'"@{core}" (pastebin OR github OR gitlab OR leak OR breach OR config)']
        queries = [f"{core_q} (pastebin OR github OR gitlab OR leak OR dump OR password)"]
        if spec["emails"]:
            queries.append(f'"{spec["emails"][0]}" (pastebin OR leak OR breach OR dump)')
        return queries

    if preset == "social":
        sites = "(site:linkedin.com OR site:github.com OR site:x.com OR site:reddit.com OR site:instagram.com OR site:facebook.com)"
        if q_clause:
            return [f"{core_q} {q_clause} {sites}", f"{core_q} {sites}"]
        return [f"{core_q} {sites}"]

    if preset == "all_dorks":
        if ttype == "domain":
            return [
                core,
                f"site:{core} (filetype:pdf OR filetype:xlsx OR filetype:docx)",
                f"site:*.{core} -www.{core}",
                f'"@{core}"',
            ]
        if q_clause:
            return [
                f"{core_q} {q_clause}",
                f"{core_q} {q_clause} (site:linkedin.com OR site:github.com OR site:x.com OR site:instagram.com)",
                f"{core_q} (filetype:pdf OR pastebin OR leak)",
            ]
        return [
            core_q,
            f"{core_q} (site:github.com OR site:linkedin.com OR site:reddit.com)",
            f"{core_q} (filetype:pdf OR pastebin OR leak)",
        ]

    ex_suffix = (" " + " ".join(f"-{ex}" for ex in (spec.get("exclusions") or [])[:4])) if spec.get("exclusions") else ""
    op_suffix = (" " + " ".join((spec.get("operators") or [])[:3])) if spec.get("operators") else ""
    tail = f"{op_suffix}{ex_suffix}"

    if ttype == "phone" and spec.get("phones"):
        return [spec["phones"][0]["boolean_query"] + tail]
    if q_clause and core.lower() != t.lower():
        return [f"{core_q} {q_clause}{tail}", f"{core_q}{tail}"]
    return [f"{core_q}{tail}" if (tail and core) else (core_q or t)]


def extract_entities(results: list) -> dict:
    emails = set()
    domains = set()
    ips = set()
    email_re = re.compile(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}")
    ip_re = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")

    for r in results or []:
        blob = " ".join([str(r.get("title", "")), str(r.get("content", "")), str(r.get("url", ""))])
        for m in email_re.findall(blob):
            emails.add(m.lower())
        for m in ip_re.findall(blob):
            ips.add(m)
        url = r.get("url", "")
        if url:
            host = urllib.parse.urlparse(url).hostname
            if host:
                domains.add(host.lower())

    return {
        "emails": sorted(emails)[:100],
        "domains": sorted(domains)[:100],
        "ips": sorted(ips)[:50],
    }
