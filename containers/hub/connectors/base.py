#!/usr/bin/env python3
"""
LOT 5 — Contrat de base de tout connecteur plugin du Hub (100 % stdlib).
Plan d'amélioration §3 : enveloppe inter-services normalisée (ConnectorResult
étendu : champs §3.2 + champs d'ingestion Coffre existants) et événements de
cycle de vie SSE (`connector.started` / `entity_found` / `completed` / `failed`).
"""

import abc
import hashlib
import json
import time
import urllib.request


class BaseConnector(abc.ABC):
    """Classe abstraite obligatoire de tout connecteur auto-découvert."""

    name: str = "unnamed"
    supported_types: tuple = ()          # ex. ("ip", "domain", "email", "username", "url", "onion", "hash")
    requires_api_key: bool = False       # False = source publique zero-key (priorité bonus)
    priority: int = 10                   # plus petit = exécuté plus tôt
    opsec_route: str = "sentinel_dvpn"   # politique réseau §6 : tor_socks5 | sentinel_dvpn | clearnet
    output_types: tuple = ("url", "email", "username", "onion", "ip", "domain")  # types d'entités produites
    health_url: str = ""                 # endpoint /health du worker conteneurisé (sinon "local")

    KEYLESS_BONUS = 10                    # bonus de priorité automatique si requires_api_key=False

    @abc.abstractmethod
    async def run(self, observable_type: str, value: str, options: dict = None) -> list:
        """Exécute le connecteur et retourne une liste de `ConnectorResult` (dicts)."""
        raise NotImplementedError

    def supports(self, observable_type: str) -> bool:
        return str(observable_type or "").strip().lower() in {t.lower() for t in self.supported_types}

    @property
    def effective_priority(self) -> int:
        """Priorité effective : les connecteurs zero-key passent devant (bonus)."""
        base_prio = int(self.priority)
        if not self.requires_api_key:
            return base_prio - self.KEYLESS_BONUS
        return base_prio

    def health(self, timeout: float = 1.5) -> dict:
        """
        État de santé du connecteur (§1.3.B) : sonde le `health_url` du worker
        conteneurisé si renseigné, sinon retourne {"status": "local"}.
        Mise en cache 10 s pour ne pas surcharger le hub (budget 128m).
        """
        cached = getattr(self, "_health_cache", None)
        import time as _time
        now = _time.monotonic()
        if cached and now - cached[0] < 10.0:
            return dict(cached[1])
        result = {"status": "local", "name": self.name}
        url = str(self.health_url or "").strip()
        if url:
            try:
                import json as _json
                import urllib.request as _req
                opener = _req.build_opener(_req.ProxyHandler({}))
                with opener.open(url, timeout=timeout) as resp:
                    payload = _json.loads(resp.read(4096).decode("utf-8", "replace") or "{}")
                result = {"status": "up" if (payload.get("ok") or payload.get("status") == "ok") else "degraded", "name": self.name, "detail": payload}
            except Exception as exc:
                result = {"status": "down", "name": self.name, "error": str(exc)[:120]}
        self._health_cache = (now, dict(result))
        return dict(result)

    def describe(self) -> dict:
        return {
            "name": self.name,
            "supported_types": list(self.supported_types),
            "requires_api_key": bool(self.requires_api_key),
            "priority": int(self.priority),
            "effective_priority": self.effective_priority,
            "opsec_route": self.opsec_route,
            "output_types": list(self.output_types),
        }

    def publish_lifecycle(self, inv_id: str, stage: str, data: dict = None) -> None:
        """
        Publie un événement de cycle de vie `connector.<stage>` sur le bus SSE (§3.3).
        stage ∈ started | entity_found | completed | failed.
        """
        try:
            import sse_bus
            sse_bus.publish(str(inv_id or "_global"), f"connector.{stage}", {
                "connector": self.name,
                "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                **(data if isinstance(data, dict) else {}),
            })
        except Exception:
            pass


def post_json_sync(url: str, payload, timeout: float = 30.0, headers: dict = None):
    """POST JSON synchrone sans proxy (stdlib), utilisé par les adaptateurs via asyncio.to_thread."""
    body = json.dumps(payload).encode("utf-8")
    hdrs = {"Content-Type": "application/json", "Accept": "application/json"}
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(url, data=body, headers=hdrs, method="POST")
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(req, timeout=timeout) as resp:
        raw = resp.read(1 << 20)
    return json.loads(raw.decode("utf-8", "replace") or "{}")


def build_result(connector: str, query: str, input_type: str, observable_type: str, value: str,
                 title: str = "", snippet: str = "", confidence: float = 0.85,
                 entities: list = None, pivot_candidates: list = None,
                 status: str = "ok", error: str = None, latency_ms: int = 0,
                 opsec_route: str = "sentinel_dvpn", requires_api_key: bool = False,
                 via_tor: bool = False, source_url: str = "") -> dict:
    """
    Construit un résultat conforme à l'enveloppe normalisée §3.2 (champs plan :
    connector, status, query, input_type, latency_ms, opsec_route, entities[],
    pivot_candidates[], evidence_hash, error) tout en portant les champs
    d'ingestion Coffre existants (observable_type, value, provenance…) pour
    que `connector_result.ingest_connector_results` fonctionne inchangé.
    """
    ents = entities if isinstance(entities, list) and entities else [{
        "type": observable_type, "value": value, "confidence": confidence, "entropy_score": 0.8, "axes": ["exact"], "metadata": {},
    }]
    evidence_hash = "sha256:" + hashlib.sha256(
        json.dumps({"connector": connector, "query": query, "value": value}, ensure_ascii=False, sort_keys=True).encode("utf-8")
    ).hexdigest()
    return {
        "connector": connector,
        "status": status,
        "query": query,
        "input_type": input_type,
        "latency_ms": int(latency_ms),
        "opsec_route": opsec_route,
        "entities": ents,
        "pivot_candidates": pivot_candidates or [],
        "evidence_hash": evidence_hash,
        "error": error,
        "observable_type": str(observable_type or "url"),
        "value": value,
        "title": (title or f"[{connector}] {value}")[:200],
        "snippet": snippet[:500],
        "confidence": max(0.0, min(1.0, float(confidence))),
        "provenance": {
            "source_name": connector,
            "source_url": source_url,
            "via_tor": bool(via_tor),
            "collected_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        },
        "extracted_entities": {"onions": [], "emails": [], "domains": [], "ips": [], "pgp_fingerprints": [], "crypto_addresses": []},
        "requires_api_key": bool(requires_api_key),
    }
