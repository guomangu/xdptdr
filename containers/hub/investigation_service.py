#!/usr/bin/env python3
"""
Service d'orchestration des requêtes OSINT et d'extraction d'entités d'investigation (Lot 5).
100 % bibliothèque standard Python 3.11.
"""

import re
import urllib.parse
from datetime import date

import taxonomy

SEARXNG_ENGINE_ALLOWLIST = (
    "google cse",
    "duckduckgo",
    "braveapi",
    "mojeek",
    "startpage",
    "github",
)
SEARXNG_ENGINE_MAX_COUNT = 5

_ENGLISH_MONTHS = (
    "January", "February", "March", "April", "May", "June",
    "July", "August", "September", "October", "November", "December",
)
_FRENCH_MONTHS = (
    "janvier", "février", "mars", "avril", "mai", "juin",
    "juillet", "août", "septembre", "octobre", "novembre", "décembre",
)


def validate_searxng_engines(value) -> list:
    """Valide une sélection MCP/REST bornée de moteurs SearXNG."""
    if not isinstance(value, list):
        raise ValueError("searxng_engines doit être un tableau de chaînes.")
    if len(value) > SEARXNG_ENGINE_MAX_COUNT:
        raise ValueError(f"searxng_engines accepte au plus {SEARXNG_ENGINE_MAX_COUNT} moteurs.")
    if any(not isinstance(engine, str) or engine not in SEARXNG_ENGINE_ALLOWLIST for engine in value):
        allowed = ", ".join(SEARXNG_ENGINE_ALLOWLIST)
        raise ValueError(f"searxng_engines contient un moteur inconnu (allowlist: {allowed}).")
    if len(set(value)) != len(value):
        raise ValueError("searxng_engines ne doit pas contenir de doublons.")
    return list(value)


def format_searxng_engines(value) -> str:
    """Sérialise les noms exacts validés attendus par le paramètre SearXNG `engines`."""
    return ",".join(value or [])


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


def format_person_search_anchor_clause(target_spec, max_items: int = 8, max_chars: int = 320) -> str:
    """Formate des ancres utilisateur utiles en termes requis, sans marqueurs de DOB génériques."""
    spec = target_spec or {}
    priority = ("role", "location", "postal_code", "domain", "username", "email", "phone", "year", "keyword")
    date_markers = {"nee", "le", "naissance", "date", "born", "on"}
    qualifiers = spec.get("qualifiers") or []
    ordered = []
    for qualifier_type in priority:
        ordered.extend(q for q in qualifiers if isinstance(q, dict) and q.get("type") == qualifier_type)

    parts = []
    seen = set()
    for qualifier in ordered:
        value = str(qualifier.get("value") or "").strip()
        if not value:
            continue
        normalized = taxonomy.normalize_text(value)
        if not normalized or normalized in seen:
            continue
        if qualifier.get("type") == "keyword" and set(normalized.split()).issubset(date_markers):
            continue
        part = f'"{value}"' if " " in value else value
        candidate = " ".join((*parts, part))
        if len(parts) >= max_items or len(candidate) > max_chars:
            continue
        seen.add(normalized)
        parts.append(part)
    return " ".join(parts)


def birth_date_query_values(target_spec) -> list:
    """Retourne les formes ISO, source, numériques et textuelles d'un DOB valide."""
    spec = target_spec or {}
    birth_dates = spec.get("birth_dates") or ([spec.get("birth_date")] if spec.get("birth_date") else [])
    raw_birth_dates = spec.get("birth_date_raws") or []
    if isinstance(raw_birth_dates, str):
        raw_birth_dates = [raw_birth_dates]

    values = []
    seen = set()

    def add(value):
        text = str(value or "").strip()
        if text and text not in seen:
            seen.add(text)
            values.append(text)

    for raw_iso in birth_dates:
        try:
            parsed = date.fromisoformat(str(raw_iso or "").strip())
        except (TypeError, ValueError):
            continue

        add(parsed.isoformat())
        year, month, day = parsed.year, parsed.month, parsed.day
        for separator in ("/", "-", "."):
            add(f"{day:02d}{separator}{month:02d}{separator}{year}")
            add(f"{day}{separator}{month}{separator}{year}")

        english_month = _ENGLISH_MONTHS[month - 1]
        french_month = _FRENCH_MONTHS[month - 1]
        add(f"{day} {english_month} {year}")
        add(f"{english_month} {day}, {year}")
        add(f"{day} {french_month} {year}")

    for raw in raw_birth_dates:
        add(raw)
    return values


def format_birth_date_clause(target_spec) -> str:
    """Construit une clause SearXNG imposant les formes observées du DOB."""
    quoted_birth_dates = [f'"{date}"' for date in birth_date_query_values(target_spec)]
    if len(quoted_birth_dates) > 1:
        return f"({' OR '.join(quoted_birth_dates)})"
    return quoted_birth_dates[0] if quoted_birth_dates else ""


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
        queries = [f"{core_q} {q_clause}{tail}", f"{core_q}{tail}"]
    else:
        queries = [f"{core_q}{tail}" if (tail and core) else (core_q or t)]

    # Une recherche nominative généraliste doit explorer les coordonnées et le
    # parcours professionnel même quand la cible n'a pas de qualificateurs.
    # Chaque requête garde le noyau complet pour limiter les faux homonymes.
    if preset == "general" and ttype == "person" and core:
        birth_clause = format_birth_date_clause(spec)
        if birth_clause:
            # Une date de naissance valide est un garde-fou d'identité: chaque
            # recherche nominative, y compris contact et emploi, doit la garder.
            qualified_core = f"{core_q} {birth_clause}"
            anchor_clause = format_person_search_anchor_clause(spec)
            anchor_suffix = f" {anchor_clause}" if anchor_clause else ""
            queries = [
                f"{qualified_core}{tail}",
                f"{qualified_core}{anchor_suffix} (contact OR email OR phone OR telephone OR address){tail}",
                f"{qualified_core}{anchor_suffix} (employment OR work OR company OR profession OR job){tail}",
            ]
        else:
            # Préserver les requêtes généralistes historiques quand aucun DOB
            # n'est fourni.
            queries.extend((
                f"{core_q} (contact OR email OR phone OR telephone OR address)",
                f"{core_q} (employment OR work OR company OR profession OR job)",
            ))

    return list(dict.fromkeys(query for query in queries if query))


def summarize_search_outcome(result_count, executed_count, errors=None, unresponsive_engines=None):
    """Retourne un état stable pour une recherche absente, vide, réussie ou dégradée."""
    try:
        result_count = max(0, int(result_count or 0))
    except (TypeError, ValueError):
        result_count = 0
    try:
        executed_count = max(0, int(executed_count or 0))
    except (TypeError, ValueError):
        executed_count = 0

    if executed_count == 0:
        return "not_run"
    if errors or unresponsive_engines:
        return "degraded"
    return "results" if result_count else "no_results"


def summarize_enrichment_status(
    pending_enrichments=None,
    errors=None,
    upstream_incomplete=None,
    upstream_degraded=False,
):
    """Construit un état pur des enrichissements encore actifs ou incomplets."""
    def as_items(value):
        if value is None:
            return []
        if isinstance(value, dict):
            return [value]
        if isinstance(value, (str, bytes)):
            return [value]
        try:
            return list(value)
        except TypeError:
            return [value]

    pending = []
    seen_pending = set()
    for task in as_items(pending_enrichments):
        if isinstance(task, dict):
            name = str(task.get("name") or "").strip()
        else:
            name = str(task or "").strip()
        if name and name not in seen_pending:
            seen_pending.add(name)
            pending.append(name)

    local_errors = as_items(errors)
    upstream_items = as_items(upstream_incomplete)
    if local_errors or upstream_degraded:
        status = "degraded"
    elif pending:
        status = "pending"
    else:
        status = "complete"

    incomplete = list(local_errors)
    incomplete.extend(upstream_items)
    incomplete.extend({"name": name, "status": "pending"} for name in pending)
    return {
        "enrichment_status": status,
        "enrichment_incomplete": status != "complete",
        "pending_enrichments": pending,
        "incomplete_enrichments": incomplete,
    }


def extract_entities(results: list) -> dict:
    emails = set()
    domains = set()
    ips = set()
    contacts = []
    seen_contacts = set()
    email_re = re.compile(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}")
    ip_re = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
    phone_re = taxonomy._PHONE_CANDIDATE_RE

    for r in results or []:
        if not isinstance(r, dict):
            continue
        title = str(r.get("title") or "")
        snippet = str(r.get("content") or r.get("snippet") or "")
        url = str(r.get("url") or "")
        engines = r.get("engines") or []
        if isinstance(engines, str):
            engines = [engines]
        engine = str(r.get("engine") or ", ".join(str(value) for value in engines))
        identity_match = str(r.get("identity_match") or "unclassified")
        blob = " ".join((title, snippet, url))

        for raw_email in email_re.findall(blob):
            email = raw_email.lower()
            emails.add(email)
            key = ("type:email", email, url, engine)
            if key not in seen_contacts:
                seen_contacts.add(key)
                contacts.append({
                    "entity_type": "type:email",
                    "value_raw": raw_email,
                    "value_norm": email,
                    "source_url": url,
                    "engine": engine,
                    "source": "searxng",
                    "title": title,
                    "snippet_ctx": snippet[:240],
                    "identity_match": identity_match,
                })

        for raw_phone in phone_re.findall(blob):
            normalized = taxonomy.normalize_phone_e164(raw_phone)
            if not normalized.get("ok"):
                continue
            phone = normalized["e164"]
            key = ("type:phone", phone, url, engine)
            if key not in seen_contacts:
                seen_contacts.add(key)
                contacts.append({
                    "entity_type": "type:phone",
                    "value_raw": raw_phone.strip(),
                    "value_norm": phone,
                    "source_url": url,
                    "engine": engine,
                    "source": "searxng",
                    "title": title,
                    "snippet_ctx": snippet[:240],
                    "identity_match": identity_match,
                })

        for m in ip_re.findall(blob):
            ips.add(m)
        if url:
            try:
                host = urllib.parse.urlparse(url).hostname
            except ValueError:
                host = None
            if host:
                domains.add(host.lower())

    return {
        "emails": sorted(emails)[:100],
        "domains": sorted(domains)[:100],
        "ips": sorted(ips)[:50],
        "contacts": contacts[:200],
    }
