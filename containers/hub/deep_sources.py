#!/usr/bin/env python3
"""
V2.1 & V2.4 — Connecteurs Deep Web gratuits sans clé API (100 % stdlib Python 3.11).
Toutes les requêtes contournent les variables proxy locales via `ProxyHandler({})`
(routage transparent via `sentinel-dvpn`) et utilisent un timeout strict de 8 s.

Sources couvertes :
  - V2.1a : GitHub / GitLab API, commits publics (e-mails d'auteurs) & clés SSH publiques (`.keys`)
  - V2.1b : Serveur de clés PGP HKP (`keys.openpgp.org`, format machine-readable `options=mr`)
  - V2.1c : Certificate Transparency Logs (`crt.sh`)
  - V2.1d : Archives temporelles Wayback Machine CDX API (`web.archive.org`)
  - V2.4a : Indexation publique Telegram Web (`t.me/s/<username>`)
  - V2.4b : Surveillance de Pastes Clearnet / GitHub Gists publics
"""

import base64
import hashlib
import html as html_lib
import json
import re
import urllib.error
import urllib.parse
import urllib.request

import taxonomy
import tree_engine
import vault

DEFAULT_TIMEOUT = 8.0
DEFAULT_UA = "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0"

_GENERIC_MAIL_DOMAINS = {
    "gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "hotmail.fr",
    "live.com", "live.fr", "yahoo.com", "yahoo.fr", "proton.me", "protonmail.com",
    "icloud.com", "me.com", "orange.fr", "wanadoo.fr", "free.fr", "sfr.fr",
    "laposte.net", "gmx.com", "gmx.fr", "yandex.com", "mail.com", "aol.com",
    "users.noreply.github.com",
}


def _http_get(url, headers=None, timeout=DEFAULT_TIMEOUT, max_bytes=350_000):
    """Requête GET pure stdlib sans proxy HTTP local."""
    hdrs = {"User-Agent": DEFAULT_UA, "Accept": "*/*"}
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(url, headers=hdrs, method="GET")
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=timeout) as resp:
            raw = resp.read(max_bytes)
            return {
                "ok": True,
                "status": resp.status,
                "url": resp.geturl(),
                "text": raw.decode("utf-8", errors="replace"),
            }
    except urllib.error.HTTPError as exc:
        body = ""
        try:
            body = exc.read(32_000).decode("utf-8", errors="replace") if exc.fp else ""
        except Exception:
            pass
        return {"ok": False, "status": exc.code, "error": f"HTTP {exc.code}", "text": body}
    except Exception as exc:
        return {"ok": False, "status": 0, "error": str(exc), "text": ""}


# ==============================================================================
# V2.1a — Pivot Git : E-mails de Commits & Clés SSH Publiques (`.keys`)
# ==============================================================================
def parse_ssh_keys_text(raw_text):
    """
    Parse le contenu texte de `https://github.com/<user>.keys` ou `gitlab.com/<user>.keys`
    et calcule l'empreinte SHA-256 normalisée de chaque clé publique SSH.
    """
    keys = []
    seen = set()
    for line in (raw_text or "").splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        parts = s.split()
        if len(parts) < 2:
            continue
        ktype, b64_blob = parts[0], parts[1]
        if not ktype.startswith(("ssh-", "ecdsa-", "sk-")):
            continue
        try:
            decoded = base64.b64decode(b64_blob, validate=True)
            fp = "SHA256:" + base64.b64encode(hashlib.sha256(decoded).digest()).decode("ascii").rstrip("=")
        except Exception:
            fp = "SHA256:" + hashlib.sha256(b64_blob.encode("utf-8")).hexdigest()[:32]
        if fp not in seen:
            seen.add(fp)
            keys.append({
                "key_type": ktype,
                "fingerprint": fp,
                "raw_prefix": b64_blob[:24],
            })
    return keys


def enrich_git_identity_artifacts(username, platform="github", inv_id="", target="", force_refresh=False):
    """
    V2.1a — Enrichit un compte GitHub ou GitLab confirmé :
      1. Métadonnées profil (`id` -> `external_uid`, `created_at_ext`, `updated_at_ext`, `blog`, `company`, `location`)
      2. Commits publics (`events/public?per_page=30`) pour extraire les e-mails d'auteurs (hors noreply)
      3. Clés SSH publiques (`/<user>.keys`) -> findings `type:ssh_key` + corrélation `SHARES_SSH_KEY` (w=0.99)
    """
    uname = str(username or "").strip().lstrip("@")
    if not uname or len(uname) < 2 or "/" in uname or " " in uname:
        return {"ok": False, "error": "Username Git invalide", "findings_added": 0}

    plat = (platform or "github").strip().lower()
    if not force_refresh:
        cached = vault.get_cached_call(f"deep_git_{plat}", uname, inv_id=inv_id or None)
        if cached and cached.get("ok"):
            return cached

    items = []
    commit_emails = set()
    ssh_keys = []
    profile_meta = {}

    if plat == "gitlab":
        api_res = _http_get(
            f"https://gitlab.com/api/v4/users?username={urllib.parse.quote(uname)}",
            headers={"Accept": "application/json"},
        )
        if api_res.get("ok"):
            try:
                arr = json.loads(api_res["text"])
                if isinstance(arr, list) and arr:
                    u = arr[0]
                    uid = str(u.get("id") or "")
                    profile_meta = {
                        "external_uid": f"gitlab:{uid}" if uid else "",
                        "name": u.get("name") or "",
                        "web_url": u.get("web_url") or f"https://gitlab.com/{uname}",
                        "created_at_ext": tree_engine.normalize_timestamp_utc(u.get("created_at") or ""),
                    }
                    items.append({
                        "source": "gitlab-api",
                        "title": f"GitLab : {u.get('name') or uname} (@{uname})",
                        "value": uname,
                        "url": profile_meta["web_url"],
                        "snippet": f"Profil GitLab confirmé (UID={uid}) | Bio: {u.get('bio') or ''}",
                        "engine": "gitlab-api",
                        "category": "identity",
                        "tags": ["gitlab", "code", "type:social_profile"],
                        "confidence": 0.90,
                        "external_uid": profile_meta["external_uid"],
                        "created_at_ext": profile_meta["created_at_ext"],
                        "relation_type": "HAS_PROFILE",
                    })
            except Exception:
                pass
        keys_res = _http_get(f"https://gitlab.com/{urllib.parse.quote(uname)}.keys")
        if keys_res.get("ok"):
            ssh_keys = parse_ssh_keys_text(keys_res["text"])
            for k in ssh_keys[:10]:
                items.append({
                    "source": "git_keys",
                    "title": f"Clé SSH GitLab ({uname}) : {k['key_type']} {k['fingerprint']}",
                    "value": k["fingerprint"],
                    "url": f"https://gitlab.com/{uname}.keys",
                    "snippet": f"Clé SSH publique {k['key_type']} exposée sur gitlab.com/{uname}.keys",
                    "engine": "gitlab-keys",
                    "category": "contact",
                    "tags": ["gitlab", "ssh-key", "type:ssh_key", "pivot"],
                    "confidence": 0.99,
                    "relation_type": "SHARES_SSH_KEY",
                })
    else:
        # GitHub (défaut)
        gh_hdrs = {"Accept": "application/vnd.github+json"}
        prof_res = _http_get(f"https://api.github.com/users/{urllib.parse.quote(uname)}", headers=gh_hdrs)
        if prof_res.get("ok"):
            try:
                u = json.loads(prof_res["text"])
                if isinstance(u, dict) and u.get("login"):
                    uid = str(u.get("id") or "")
                    created_iso = tree_engine.normalize_timestamp_utc(u.get("created_at") or "")
                    updated_iso = tree_engine.normalize_timestamp_utc(u.get("updated_at") or "")
                    profile_meta = {
                        "external_uid": f"github:{uid}" if uid else "",
                        "name": u.get("name") or "",
                        "company": u.get("company") or "",
                        "location": u.get("location") or "",
                        "blog": u.get("blog") or "",
                        "created_at_ext": created_iso,
                        "updated_at_ext": updated_iso,
                    }
                    items.append({
                        "source": "github-api",
                        "title": f"GitHub : {u.get('name') or u['login']} (@{u['login']})",
                        "value": u["login"],
                        "url": u.get("html_url") or f"https://github.com/{u['login']}",
                        "snippet": (
                            f"UID={uid} | Bio: {u.get('bio') or '—'} | Entreprise: {u.get('company') or '—'} "
                            f"| Lieu: {u.get('location') or '—'} | Repos: {u.get('public_repos', 0)}"
                        ),
                        "engine": "github-api",
                        "category": "identity",
                        "tags": ["github", "code", "type:social_profile"],
                        "confidence": 0.92,
                        "external_uid": profile_meta["external_uid"],
                        "created_at_ext": created_iso,
                        "updated_at_ext": updated_iso,
                        "relation_type": "HAS_PROFILE",
                    })
                    if u.get("email") and "@users.noreply.github.com" not in str(u["email"]).lower():
                        commit_emails.add(str(u["email"]).strip().lower())
            except Exception:
                pass

        # Commits publics -> extraction d'e-mails d'auteurs réels
        ev_res = _http_get(
            f"https://api.github.com/users/{urllib.parse.quote(uname)}/events/public?per_page=30",
            headers=gh_hdrs,
        )
        if ev_res.get("ok"):
            try:
                events = json.loads(ev_res["text"])
                if isinstance(events, list):
                    for ev in events:
                        payload = ev.get("payload") or {}
                        for c in payload.get("commits") or []:
                            em = str((c.get("author") or {}).get("email") or "").strip().lower()
                            if em and taxonomy.EMAIL_RE.fullmatch(em) and not em.endswith("users.noreply.github.com"):
                                commit_emails.add(em)
            except Exception:
                pass

        for em in sorted(commit_emails)[:10]:
            items.append({
                "source": "github-commits",
                "title": f"E-mail de commit GitHub ({uname}) : {em}",
                "value": em,
                "url": f"https://github.com/{uname}",
                "snippet": f"Adresse e-mail extraite des en-têtes Author de commits publics GitHub (@{uname})",
                "engine": "github-events",
                "category": "contact",
                "tags": ["github", "git-commit", "type:email", "pivot"],
                "confidence": 0.97,
                "relation_type": "HAS_EMAIL",
            })

        # Clés SSH publiques (`github.com/<user>.keys`)
        keys_res = _http_get(f"https://github.com/{urllib.parse.quote(uname)}.keys")
        if keys_res.get("ok"):
            ssh_keys = parse_ssh_keys_text(keys_res["text"])
            for k in ssh_keys[:10]:
                items.append({
                    "source": "git_keys",
                    "title": f"Clé SSH GitHub ({uname}) : {k['key_type']} {k['fingerprint']}",
                    "value": k["fingerprint"],
                    "url": f"https://github.com/{uname}.keys",
                    "snippet": f"Clé SSH publique {k['key_type']} exposée sur github.com/{uname}.keys",
                    "engine": "github-keys",
                    "category": "contact",
                    "tags": ["github", "ssh-key", "type:ssh_key", "pivot"],
                    "confidence": 0.99,
                    "relation_type": "SHARES_SSH_KEY",
                })

    added = 0
    if items and inv_id:
        added = vault.store_findings(inv_id, target or uname, items)

    result = {
        "ok": True,
        "platform": plat,
        "username": uname,
        "profile": profile_meta,
        "commit_emails": sorted(commit_emails),
        "ssh_keys_count": len(ssh_keys),
        "findings_added": added,
        "items": items,
    }
    if items:
        vault.put_cached_call(f"deep_git_{plat}", result, len(items), uname, inv_id=inv_id or None)
    return result


# ==============================================================================
# V2.1b — Pivot Serveur de Clés PGP (keys.openpgp.org / HKP machine-readable)
# ==============================================================================
def parse_hkp_index(raw_text):
    """
    Parse la sortie HKP machine-readable (`op=index&options=mr`) :
      pub:<keyid>:<algo>:<keylen>:<creationdate>:<expirationdate>:<flags>
      uid:<escaped_uid_string>:<creationdate>:<expirationdate>:<flags>
    """
    keys = []
    current = None
    for line in (raw_text or "").splitlines():
        s = line.strip()
        if not s:
            continue
        parts = s.split(":")
        if parts[0] == "pub" and len(parts) >= 6:
            if current:
                keys.append(current)
            current = {
                "fingerprint": parts[1].strip(),
                "algo": parts[2].strip(),
                "keylen": parts[3].strip(),
                "created_at_ext": tree_engine.normalize_timestamp_utc(parts[4].strip()),
                "closed_at_ext": tree_engine.normalize_timestamp_utc(parts[5].strip()),
                "flags": parts[6].strip() if len(parts) > 6 else "",
                "uids": [],
                "emails": [],
            }
        elif parts[0] == "uid" and current is not None and len(parts) >= 2:
            uid_str = urllib.parse.unquote(parts[1].strip())
            if uid_str:
                current["uids"].append(uid_str)
                for em in taxonomy.EMAIL_RE.findall(uid_str):
                    em_l = em.lower()
                    if em_l not in current["emails"]:
                        current["emails"].append(em_l)
    if current:
        keys.append(current)
    return keys


def query_pgp_keyserver(query, inv_id="", target="", force_refresh=False):
    """
    V2.1b — Interroge `keys.openpgp.org` (HKP machine-readable, sans clé API)
    pour extraire les empreintes PGP, dates création/expiration et alias e-mail associés.
    """
    q = str(query or "").strip()
    if not q or len(q) < 3:
        return {"ok": False, "error": "Requête PGP vide", "keys": [], "findings_added": 0}

    if not force_refresh:
        cached = vault.get_cached_call("deep_pgp_hkp", q, inv_id=inv_id or None)
        if cached and cached.get("ok"):
            return cached

    url = f"https://keys.openpgp.org/pks/lookup?op=index&options=mr&search={urllib.parse.quote(q)}"
    res = _http_get(url)
    if not res.get("ok"):
        return {"ok": False, "error": res.get("error", "PGP HKP indisponible"), "keys": [], "findings_added": 0}

    keys = parse_hkp_index(res["text"])
    items = []
    for k in keys[:10]:
        fp = k["fingerprint"]
        uids_txt = " | ".join(k["uids"][:4]) or q
        items.append({
            "source": "pgp_hkp",
            "title": f"Clé PGP ({fp[:16]}) : {uids_txt[:90]}",
            "value": fp,
            "url": f"https://keys.openpgp.org/search?q={urllib.parse.quote(fp)}",
            "snippet": f"HKP keys.openpgp.org | Algo={k['algo']} ({k['keylen']} bits) | UIDs: {uids_txt[:180]}",
            "engine": "keys.openpgp.org",
            "category": "contact",
            "tags": ["pgp", "hkp", "type:pgp_key", "pivot"],
            "confidence": 0.98,
            "created_at_ext": k["created_at_ext"],
            "closed_at_ext": k["closed_at_ext"],
            "relation_type": "SHARES_PGP_KEY",
        })
        for em in k["emails"][:5]:
            items.append({
                "source": "pgp_hkp",
                "title": f"Alias e-mail PGP : {em}",
                "value": em,
                "url": f"https://keys.openpgp.org/search?q={urllib.parse.quote(fp)}",
                "snippet": f"E-mail associé à la clé PGP {fp} sur keys.openpgp.org",
                "engine": "keys.openpgp.org",
                "category": "contact",
                "tags": ["pgp", "type:email", "pivot"],
                "confidence": 0.96,
                "created_at_ext": k["created_at_ext"],
                "closed_at_ext": k["closed_at_ext"],
                "relation_type": "HAS_EMAIL",
            })

    added = vault.store_findings(inv_id, target or q, items) if (items and inv_id) else 0
    out = {"ok": True, "query": q, "keys": keys[:10], "findings_added": added, "items": items}
    if keys:
        vault.put_cached_call("deep_pgp_hkp", out, len(keys), q, inv_id=inv_id or None)
    return out


# ==============================================================================
# V2.1c — Pivot Certificate Transparency (`crt.sh`)
# ==============================================================================
def parse_crtsh_entries(entries, domain, limit=25):
    """Normalise et déduplique les entrées JSON de `crt.sh` avec `not_before` / `not_after`."""
    dom_l = str(domain or "").strip().lower().lstrip("*.")
    seen = {}
    for row in entries or ():
        if not isinstance(row, dict):
            continue
        nv = str(row.get("name_value") or "")
        nb = tree_engine.normalize_timestamp_utc(row.get("not_before") or "")
        na = tree_engine.normalize_timestamp_utc(row.get("not_after") or "")
        issuer = str(row.get("issuer_name") or "")[:120]
        for raw_name in nv.splitlines():
            clean = raw_name.strip().lower().lstrip("*.")
            if not clean or " " in clean or "." not in clean:
                continue
            if dom_l and not (clean == dom_l or clean.endswith("." + dom_l)):
                continue
            prev = seen.get(clean)
            if not prev or (nb and nb > (prev.get("created_at_ext") or "")):
                seen[clean] = {
                    "subdomain": clean,
                    "created_at_ext": nb,
                    "closed_at_ext": na,
                    "issuer": issuer,
                }
            if len(seen) >= limit * 2:
                break
    ranked = sorted(seen.values(), key=lambda x: x.get("created_at_ext") or "", reverse=True)
    return ranked[:limit]


def query_crtsh_logs(domain, inv_id="", target="", limit=25, force_refresh=False):
    """
    V2.1c — Interroge les journaux de transparence SSL `crt.sh` pour un domaine propre
    (exclut les webmails génériques), limité aux 25 entrées les plus récentes.
    """
    dom = str(domain or "").strip().lower().lstrip("*.")
    if "@" in dom:
        dom = dom.split("@", 1)[1]
    reg = taxonomy.extract_registrable_domain(dom) or dom
    if not reg or "." not in reg or reg in _GENERIC_MAIL_DOMAINS:
        return {"ok": False, "error": "Domaine générique ou invalide", "subdomains": [], "findings_added": 0}

    if not force_refresh:
        cached = vault.get_cached_call("deep_crtsh", reg, inv_id=inv_id or None)
        if cached and cached.get("ok"):
            return cached

    url = f"https://crt.sh/?q=%25.{urllib.parse.quote(reg)}&output=json"
    res = _http_get(url, headers={"Accept": "application/json"}, timeout=10.0)
    if not res.get("ok"):
        return {"ok": False, "error": res.get("error", "crt.sh indisponible"), "subdomains": [], "findings_added": 0}

    try:
        raw_entries = json.loads(res["text"])
    except Exception:
        return {"ok": False, "error": "Réponse JSON crt.sh invalide", "subdomains": [], "findings_added": 0}

    subs = parse_crtsh_entries(raw_entries, reg, limit=limit)
    items = []
    for s in subs:
        sub = s["subdomain"]
        items.append({
            "source": "crtsh",
            "title": f"Certificat CT (crt.sh) : {sub}",
            "value": sub,
            "url": f"https://{sub}",
            "snippet": f"Certificat TLS détecté dans crt.sh (not_before={s['created_at_ext'] or '?'}, not_after={s['closed_at_ext'] or '?'})",
            "engine": "crt.sh",
            "category": "infra",
            "tags": ["crtsh", "tls-ct", "type:subdomain", "domain:network_infra"],
            "confidence": 0.93,
            "created_at_ext": s["created_at_ext"],
            "closed_at_ext": s["closed_at_ext"],
            "relation_type": "HAS_SUBDOMAIN" if sub != reg else "SHARES_TLS_SAN",
        })

    added = vault.store_findings(inv_id, target or reg, items) if (items and inv_id) else 0
    out = {"ok": True, "domain": reg, "subdomains": subs, "findings_added": added, "items": items}
    if subs:
        vault.put_cached_call("deep_crtsh", out, len(subs), reg, inv_id=inv_id or None)
    return out


# ==============================================================================
# V2.1d — Pivot Archives Temporelles (Wayback Machine CDX API)
# ==============================================================================
def parse_wayback_cdx(rows, url, is_dead=False):
    """Parse la réponse JSON de l'API Wayback CDX (`[[headers], [row1], ...]`)."""
    if not isinstance(rows, list) or len(rows) < 2:
        return {"captures": [], "first_seen": "", "last_seen": "", "closed_at_ext": ""}
    headers = rows[0]
    try:
        ts_idx = headers.index("timestamp")
        orig_idx = headers.index("original") if "original" in headers else 2
        st_idx = headers.index("statuscode") if "statuscode" in headers else 4
    except ValueError:
        ts_idx, orig_idx, st_idx = 1, 2, 4

    captures = []
    for r in rows[1:]:
        if not isinstance(r, list) or len(r) <= ts_idx:
            continue
        ts_raw = str(r[ts_idx])
        ts_iso = tree_engine.normalize_timestamp_utc(ts_raw)
        orig = str(r[orig_idx]) if len(r) > orig_idx else url
        status = str(r[st_idx]) if len(r) > st_idx else "200"
        if ts_iso:
            captures.append({
                "timestamp_raw": ts_raw,
                "timestamp_utc": ts_iso,
                "original": orig,
                "statuscode": status,
                "archive_url": f"https://web.archive.org/web/{ts_raw}/{orig}",
            })
    captures.sort(key=lambda c: c["timestamp_utc"])
    first_seen = captures[0]["timestamp_utc"] if captures else ""
    last_seen = captures[-1]["timestamp_utc"] if captures else ""
    return {
        "captures": captures,
        "first_seen": first_seen,
        "last_seen": last_seen,
        "closed_at_ext": last_seen if (is_dead and last_seen) else "",
    }


def query_wayback_cdx(url, inv_id="", target="", is_dead=False, limit=5, force_refresh=False):
    """
    V2.1d — Interroge l'API Wayback Machine CDX pour reconstituer `first_seen` (`created_at_ext`),
    `last_seen` (`updated_at_ext`) et marquer la disparition (`closed_at_ext`) si l'URL est morte.
    """
    u = str(url or "").strip()
    if not u or not u.startswith(("http://", "https://")):
        return {"ok": False, "error": "URL invalide pour Wayback CDX", "captures": [], "findings_added": 0}

    if not force_refresh:
        cached = vault.get_cached_call("deep_wayback_cdx", u, inv_id=inv_id or None)
        if cached and cached.get("ok"):
            return cached

    api_url = (
        f"https://web.archive.org/cdx/search/cdx?url={urllib.parse.quote(u, safe='')}"
        f"&output=json&limit={max(1, min(10, int(limit or 5)))}&filter=statuscode:200"
    )
    res = _http_get(api_url, headers={"Accept": "application/json"})
    if not res.get("ok"):
        return {"ok": False, "error": res.get("error", "Wayback CDX indisponible"), "captures": [], "findings_added": 0}

    try:
        rows = json.loads(res["text"])
    except Exception:
        return {"ok": False, "error": "Réponse Wayback CDX invalide", "captures": [], "findings_added": 0}

    parsed = parse_wayback_cdx(rows, u, is_dead=is_dead)
    items = []
    if parsed["captures"]:
        latest = parsed["captures"][-1]
        items.append({
            "source": "wayback",
            "title": f"Archive Wayback ({parsed['first_seen'][:10]} → {parsed['last_seen'][:10]}) : {u[:80]}",
            "value": latest["archive_url"],
            "url": latest["archive_url"],
            "snippet": (
                f"{len(parsed['captures'])} capture(s) Wayback Machine | Première: {parsed['first_seen']} "
                f"| Dernière: {parsed['last_seen']}" + (" | URL actuellement morte (404/410)" if is_dead else "")
            ),
            "engine": "wayback-cdx",
            "category": "web",
            "tags": ["wayback", "chrono", "archive"],
            "confidence": 0.90,
            "created_at_ext": parsed["first_seen"],
            "updated_at_ext": parsed["last_seen"],
            "closed_at_ext": parsed["closed_at_ext"],
            "relation_type": "CORROBORATES",
        })

    added = vault.store_findings(inv_id, target or u, items) if (items and inv_id) else 0
    out = {"ok": True, "url": u, **parsed, "findings_added": added, "items": items}
    if parsed["captures"]:
        vault.put_cached_call("deep_wayback_cdx", out, len(parsed["captures"]), u, inv_id=inv_id or None)
    return out


# ==============================================================================
# V2.4a — Collecteur Passif Telegram Web (`t.me/s/<username>`)
# ==============================================================================
def parse_telegram_html(html_text, username):
    """Extrait titre, bio et horodatages de messages depuis une page publique `https://t.me/s/<username>`."""
    if not html_text:
        return {"exists": False}
    if "tgme_page_title" not in html_text and "tgme_channel_info_header_title" not in html_text:
        return {"exists": False}
    # Détection page générique "If you have Telegram, you can contact @..." sans canal actif
    if "tgme_channel_info_header_title" not in html_text and "tgme_widget_message_date" not in html_text:
        if "You can contact @" in html_text and "tgme_page_description" not in html_text:
            return {"exists": False}

    def _first_match(pat):
        m = re.search(pat, html_text, flags=re.IGNORECASE | re.DOTALL)
        if not m:
            return ""
        txt = re.sub(r"<[^>]+>", " ", m.group(1))
        return re.sub(r"\s+", " ", html_lib.unescape(txt)).strip()

    title = (
        _first_match(r'class="tgme_channel_info_header_title"[^>]*>(.*?)</div>')
        or _first_match(r'class="tgme_page_title"[^>]*>(.*?)</div>')
        or _first_match(r'<meta[^>]+property="og:title"[^>]+content="([^"]+)"')
    )
    bio = (
        _first_match(r'class="tgme_channel_info_description"[^>]*>(.*?)</div>')
        or _first_match(r'class="tgme_page_description"[^>]*>(.*?)</div>')
        or _first_match(r'<meta[^>]+property="og:description"[^>]+content="([^"]+)"')
    )
    times = re.findall(r'<time[^>]+datetime="([^"]+)"', html_text, flags=re.IGNORECASE)
    norm_times = sorted({tree_engine.normalize_timestamp_utc(t) for t in times if tree_engine.normalize_timestamp_utc(t)})

    if not title or title.lower().startswith("telegram: contact"):
        return {"exists": False}

    return {
        "exists": True,
        "username": username,
        "url": f"https://t.me/s/{username}",
        "title": title[:160],
        "bio": bio[:400],
        "created_at_ext": norm_times[0] if norm_times else "",
        "updated_at_ext": norm_times[-1] if norm_times else "",
        "message_count_sample": len(times),
    }


def query_telegram_public(usernames, inv_id="", target="", force_refresh=False):
    """
    V2.4a — Interroge `https://t.me/s/<username>` pour chaque pseudonyme candidat
    (max 4 variantes) et extrait titre, bio et date du dernier message (`updated_at_ext`).
    """
    if isinstance(usernames, str):
        cand_list = [usernames]
    else:
        cand_list = list(usernames or [])
    cleaned = []
    seen = set()
    for u in cand_list:
        u_c = re.sub(r"[^a-zA-Z0-9_]", "", str(u or "").strip().lstrip("@"))
        if len(u_c) >= 5 and u_c.lower() not in seen:
            seen.add(u_c.lower())
            cleaned.append(u_c)
        if len(cleaned) >= 4:
            break

    found = []
    items = []
    for uname in cleaned:
        cached = None if force_refresh else vault.get_cached_call("deep_telegram_web", uname, inv_id=inv_id or None)
        if cached is not None:
            info = cached
        else:
            res = _http_get(f"https://t.me/s/{urllib.parse.quote(uname)}")
            info = parse_telegram_html(res.get("text", ""), uname) if res.get("ok") else {"exists": False}
            vault.put_cached_call("deep_telegram_web", info, 1 if info.get("exists") else 0, uname, inv_id=inv_id or None)

        if info.get("exists"):
            found.append(info)
            items.append({
                "source": "telegram",
                "title": f"Telegram public (@{uname}) : {info['title']}",
                "value": uname,
                "url": info["url"],
                "snippet": f"Bio: {info.get('bio') or '—'} | Messages visibles: {info.get('message_count_sample', 0)}",
                "engine": "t.me/s",
                "category": "identity",
                "tags": ["telegram", "type:social_profile", "domain:social_network"],
                "confidence": 0.84,
                "created_at_ext": info.get("created_at_ext", ""),
                "updated_at_ext": info.get("updated_at_ext", ""),
                "relation_type": "HAS_PROFILE",
            })

    added = vault.store_findings(inv_id, target or (cleaned[0] if cleaned else ""), items) if (items and inv_id) else 0
    return {"ok": True, "checked": cleaned, "found": found, "findings_added": added, "items": items}


# ==============================================================================
# V2.4b — Surveillance de Pastes Clearnet / GitHub Gists publics
# ==============================================================================
def query_paste_mirrors(query, inv_id="", target="", force_refresh=False):
    """
    V2.4b — Recherche ciblée sur les extraits publics GitHub Gists (`api.github.com/users/<q>/gists`
    si `q` est un pseudo, ou filtrage de `api.github.com/gists/public`), classée en
    `type:paste` / `domain:security_exposure`.
    """
    q = str(query or "").strip()
    if not q or len(q) < 3:
        return {"ok": False, "error": "Requête paste vide", "pastes": [], "findings_added": 0}

    if not force_refresh:
        cached = vault.get_cached_call("deep_pastes", q, inv_id=inv_id or None)
        if cached and cached.get("ok"):
            return cached

    q_low = q.lower()
    gh_hdrs = {"Accept": "application/vnd.github+json"}
    pastes = []

    # 1. Si c'est un handle simple, consulter directement ses Gists publics
    if re.fullmatch(r"[a-zA-Z0-9._-]{3,39}", q) and "@" not in q:
        res = _http_get(f"https://api.github.com/users/{urllib.parse.quote(q)}/gists?per_page=10", headers=gh_hdrs)
        if res.get("ok"):
            try:
                arr = json.loads(res["text"])
                if isinstance(arr, list):
                    for g in arr[:10]:
                        files = list((g.get("files") or {}).keys())
                        pastes.append({
                            "title": f"GitHub Gist ({q}) : {', '.join(files[:3]) or g.get('id', '')}",
                            "url": g.get("html_url") or "",
                            "snippet": (g.get("description") or f"Fichiers: {', '.join(files[:5])}")[:240],
                            "created_at_ext": tree_engine.normalize_timestamp_utc(g.get("created_at") or ""),
                            "updated_at_ext": tree_engine.normalize_timestamp_utc(g.get("updated_at") or ""),
                        })
            except Exception:
                pass

    # 2. Balayage léger du flux public récent de Gists pour détecter une fuite fraîche mentionnant `q`
    pub_res = _http_get("https://api.github.com/gists/public?per_page=30", headers=gh_hdrs)
    if pub_res.get("ok"):
        try:
            arr = json.loads(pub_res["text"])
            if isinstance(arr, list):
                for g in arr:
                    desc = str(g.get("description") or "")
                    files = " ".join((g.get("files") or {}).keys())
                    owner = str((g.get("owner") or {}).get("login") or "")
                    if q_low in f"{desc} {files} {owner}".lower():
                        pastes.append({
                            "title": f"Gist public match ({owner or 'anon'}) : {files[:60]}",
                            "url": g.get("html_url") or "",
                            "snippet": desc[:240] or f"Gist public contenant '{q}'",
                            "created_at_ext": tree_engine.normalize_timestamp_utc(g.get("created_at") or ""),
                            "updated_at_ext": tree_engine.normalize_timestamp_utc(g.get("updated_at") or ""),
                        })
        except Exception:
            pass

    items = []
    seen_urls = set()
    for p in pastes[:15]:
        u = p.get("url") or ""
        if not u or u in seen_urls:
            continue
        seen_urls.add(u)
        items.append({
            "source": "paste_monitor",
            "title": p["title"],
            "value": u,
            "url": u,
            "snippet": p["snippet"],
            "engine": "github-gists",
            "category": "leak",
            "tags": ["paste", "gist", "type:paste", "domain:security_exposure"],
            "confidence": 0.85,
            "created_at_ext": p.get("created_at_ext", ""),
            "updated_at_ext": p.get("updated_at_ext", ""),
            "relation_type": "CORROBORATES",
        })

    added = vault.store_findings(inv_id, target or q, items) if (items and inv_id) else 0
    out = {"ok": True, "query": q, "pastes": pastes[:15], "findings_added": added, "items": items}
    if pastes:
        vault.put_cached_call("deep_pastes", out, len(pastes), q, inv_id=inv_id or None)
    return out


# ==============================================================================
# LOT 3 — Pipeline « Zero-Key » (keyless_providers) en tant que pipeline
# principal d'enrichissement automatique pour IP / domaine / URL / e-mail.
# ==============================================================================
def run_keyless_enrichment(observable_type, value, inv_id="", target="", force_refresh=False, sources=None):
    """Délègue à keyless_providers.enrich_observable (6 sources publiques sans clé API)."""
    import keyless_providers

    return keyless_providers.enrich_observable(
        observable_type, value, inv_id=inv_id, target=target,
        force_refresh=force_refresh, sources=sources,
    )
