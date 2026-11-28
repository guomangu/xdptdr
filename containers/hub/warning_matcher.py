#!/usr/bin/env python3
"""
Matcher de listes d'alerte statiques (spec V2 §1.1/§6) — `warning_matcher.py`.

Charge en mémoire au démarrage le référentiel `data/warning_lists.json` et expose
des fonctions pures de vérification O(1) (sets/hachage) avec recherche CIDR
pré-compilée (`ipaddress`), appelées **avant toute insertion dans le coffre** :
tout nœud correspondant reçoit `shared_infrastructure: true` + `warning_reason`.
100 % bibliothèque standard Python 3.11.
"""

import ipaddress
import json
import re
from pathlib import Path

LISTS_PATH = Path(__file__).parent / "data" / "warning_lists.json"

_EMAIL_RE = re.compile(r"^[^@\s]+@([^@\s]+)$")
_ASN_RE = re.compile(r"^(?:AS)?(\d{1,7})$", re.IGNORECASE)


class WarningMatcher:
    def __init__(self, path: Path = None):
        self.path = Path(path) if path else LISTS_PATH
        self.version = "0"
        self._asn = set()
        self._cidrs = []
        self._resolvers = set()
        self._email_domains = set()
        self._generic_prefixes = set()
        self._favicon_mmh3 = {}
        self._hosting_markers = set()
        self._tls_issuers = set()
        self.load()

    def load(self) -> None:
        """(Re)charge le référentiel JSON en mémoire (sets + réseaux pré-compilés)."""
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
        except Exception:
            raw = {}
        self.version = str(raw.get("version", "0"))
        lists = raw.get("lists", {}) if isinstance(raw.get("lists"), dict) else {}
        self._asn = {"AS" + str(a).upper().removeprefix("AS") for a in lists.get("shared_cdn_asn", [])}
        self._cidrs = []
        for c in lists.get("shared_cdn_cidrs", []):
            try:
                self._cidrs.append(ipaddress.ip_network(str(c), strict=False))
            except ValueError:
                continue
        self._resolvers = {str(x).strip() for x in lists.get("public_dns_resolvers", [])}
        self._email_domains = {str(d).strip().lower() for d in lists.get("public_email_providers", [])}
        self._generic_prefixes = {str(p).strip().lower() for p in lists.get("generic_email_prefixes", [])}
        fav = lists.get("default_favicon_mmh3", {})
        self._favicon_mmh3 = {str(k): str(v) for k, v in fav.items()} if isinstance(fav, dict) else {}
        self._hosting_markers = {str(m).strip().lower() for m in lists.get("shared_hosting_markers", [])}
        self._tls_issuers = {str(t).strip() for t in lists.get("generic_tls_issuers", [])}

    # --- vérifications pures O(1) ---
    def match_ip(self, ip: str):
        """Retourne (True, reason) si l'IP est dans un CIDR d'infrastructure partagée ou un résolveur public."""
        try:
            addr = ipaddress.ip_address(str(ip).strip())
        except ValueError:
            return False, ""
        if str(addr) in self._resolvers:
            return True, "Résolveur DNS public mutualisé"
        for net in self._cidrs:
            if addr in net:
                return True, f"Infrastructure mutualisée (CDN, plage {net})"
        return False, ""

    def match_asn(self, asn):
        m = _ASN_RE.match(str(asn or "").strip())
        if not m:
            return False, ""
        norm = "AS" + m.group(1)
        if norm in self._asn:
            return True, f"ASN d'infrastructure partagée ({norm})"
        return False, ""

    def match_email(self, email: str):
        """Email générique (contact@) ou hébergeur public -> (True, reason)."""
        m = _EMAIL_RE.match(str(email or "").strip().lower())
        if not m:
            return False, ""
        domain = m.group(1)
        local = str(email).split("@", 1)[0].strip().lower()
        if domain in self._email_domains:
            return True, f"Hébergeur de messagerie public ({domain})"
        if local in self._generic_prefixes:
            return True, f"Boîte générique ({local}@) — non discriminante"
        return False, ""

    def match_domain(self, domain: str):
        d = str(domain or "").strip().lower().rstrip(".")
        for marker in self._hosting_markers:
            if d == marker or d.endswith("." + marker):
                return True, f"Hébergement mutualisé ({marker})"
        return False, ""

    def match_favicon_mmh3(self, mmh3_hash):
        """True si le hash mmh3 est un favicon par défaut connu (à exclure de la corrélation)."""
        return str(mmh3_hash) in self._favicon_mmh3

    def match_tls_issuer(self, issuer: str):
        return any(t and t in str(issuer or "") for t in self._tls_issuers)

    def check(self, kind: str, value: str) -> dict:
        """Vérification pure par type : ip | asn | email | domain | favicon_mmh3 | tls_issuer."""
        kind = str(kind or "").strip().lower()
        if kind == "ip":
            ok, reason = self.match_ip(value)
        elif kind == "asn":
            ok, reason = self.match_asn(value)
        elif kind == "email":
            ok, reason = self.match_email(value)
        elif kind == "domain":
            ok, reason = self.match_domain(value)
        elif kind == "favicon_mmh3":
            ok = self.match_favicon_mmh3(value)
            reason = "Favicon par défaut connu" if ok else ""
            return {"shared_infrastructure": ok, "warning_reason": reason, "default_artifact": ok}
        elif kind == "tls_issuer":
            ok = self.match_tls_issuer(value)
            reason = "Émetteur TLS générique (Let's Encrypt/CDN)" if ok else ""
        else:
            ok, reason = False, ""
        return {"shared_infrastructure": ok, "warning_reason": reason, "category": kind if ok else ""}

    def enrich_item(self, item: dict) -> dict:
        """
        Enrichit un item destiné au coffre AVANT insertion : pose
        `shared_infrastructure` / `warning_reason` et le tag `qual:shared_infra`
        selon le type de la valeur (email, domaine, IP, ASN…). Ne lève jamais.
        """
        if not isinstance(item, dict):
            return item
        try:
            value = str(item.get("value") or item.get("url") or "")
            tags = item.get("tags")
            tags_list = tags if isinstance(tags, list) else ([t for t in str(tags or "").split(",") if t] if tags else [])
            checks = []
            if "@" in value:
                checks.append(self.check("email", value))
            host = value
            if "://" in value:
                from urllib.parse import urlparse
                host = urlparse(value).hostname or value
            host = str(host).split(":")[0].strip().lower()
            if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", host):
                checks.append(self.check("ip", host))
            else:
                checks.append(self.check("domain", host))
                if value.startswith("AS") or "asn" in str(item.get("data_type", "")).lower():
                    checks.append(self.check("asn", value))
            hit = next((c for c in checks if c.get("shared_infrastructure")), None)
            if hit:
                item["shared_infrastructure"] = True
                item["warning_reason"] = hit.get("warning_reason", "")
                if hit.get("category"):
                    item["warning_category"] = hit["category"]
                if "qual:shared_infra" not in tags_list:
                    tags_list.append("qual:shared_infra")
                item["tags"] = tags_list
            else:
                item.setdefault("shared_infrastructure", False)
        except Exception:
            pass
        return item


_MATCHER = None


def get_matcher() -> WarningMatcher:
    global _MATCHER
    if _MATCHER is None:
        _MATCHER = WarningMatcher()
    return _MATCHER


def check(kind: str, value: str) -> dict:
    return get_matcher().check(kind, value)


def enrich_item(item: dict) -> dict:
    return get_matcher().enrich_item(item)
