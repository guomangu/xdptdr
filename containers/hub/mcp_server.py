#!/usr/bin/env python3
"""
Passerelle MCP (Model Context Protocol — JSON-RPC 2.0) sur `127.0.0.1:8090/api/mcp`.
100 % bibliothèque standard Python 3.11.
Expose 5 outils OSINT aux agents IA locaux :
  1. osint_search_vault(query, category)
  2. osint_investigate(target, dork_preset, sf_usecase)
  3. osint_archive_url(url, target)
  4. osint_get_correlations(inv_id)
  5. osint_vpn_rotate(country)
"""

import json

import error_privacy
import investigation_service

PROTOCOL_VERSION = "2024-11-05"

MCP_PUBLIC_METHODS = frozenset({"initialize", "tools/list", "resources/list"})
MCP_TOOL_SCOPES = {
    "osint_search_vault": "read_only",
    "osint_get_tree": "read_only",
    "osint_investigate": "analyst",
    "osint_archive_url": "analyst",
    "osint_get_correlations": "read_only",
    "osint_vpn_rotate": "admin_opsec",
    "osint_explain_investigation": "read_only",
    "osint_parse_entropy": "read_only",
    "osint_get_portrait": "read_only",
    "list_connectors": "read_only",
    "run_investigation_job": "analyst",
    "pivot_on_entity": "analyst",
    "add_vault_evidence": "analyst",
    "control_ui_view": "ui_pilot",
    "highlight_graph_node": "ui_pilot",
    "rotate_tor_circuit": "admin_opsec",
    "seal_and_export_dossier": "analyst",
}


def required_scope_for_request(payload):
    """Return None for same-origin protocol metadata, otherwise the minimum token scope."""
    if not isinstance(payload, dict):
        return "read_only"
    method = str(payload.get("method", "")).strip()
    if method in MCP_PUBLIC_METHODS:
        return None
    params = payload.get("params")
    if method == "tools/call" and isinstance(params, dict):
        tool_name = str(params.get("name", "")).strip()
        return MCP_TOOL_SCOPES.get(tool_name, "read_only")
    # Resource contents and non-metadata protocol methods are private by default.
    return "read_only"

# Plan d'amélioration §1.5 : MCP Resources (lecture d'état consommable par un LLM)
MCP_RESOURCES = [
    {"uri": "xdptdr://ui/state", "name": "UI state", "description": "État exact de l'interface centrale (vue active, nœud sélectionné, filtres, annotations agent).", "mimeType": "application/json"},
    {"uri": "xdptdr://investigations/active", "name": "Active investigation", "description": "Dossier actif + liste des dossiers avec métriques et hash d'intégrité.", "mimeType": "application/json"},
    {"uri": "xdptdr://vault/active/graph", "name": "Vault graph", "description": "Coffre actif : nœuds, arêtes pondérées, timeline, corrélations (sans parsing HTML).", "mimeType": "application/json"},
    {"uri": "xdptdr://system/health", "name": "System health", "description": "État des 9 conteneurs, IP de sortie Sentinel, circuit Tor, cache keyless.", "mimeType": "application/json"},
]

MCP_TOOLS = [
    {
        "name": "osint_search_vault",
        "description": "Recherche plein-texte FTS5 dans les découvertes OSINT et pages web archivées hors-ligne.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string", "description": "Termes de recherche FTS5 (vide pour lister les plus récents)."},
                "category": {
                    "type": "string",
                    "description": "Catégorie OSINT (all, identity, contact, infra, document, leak, web).",
                    "default": "all",
                },
                "tags": {
                    "type": "string",
                    "description": "Liste CSV optionnelle de tags multi-axes (ex: type:document_pdf,domain:corporate_legal).",
                    "default": "",
                },
            },
        },
    },
    {
        "name": "osint_get_tree",
        "description": "Explore l'arbre récursif multi-paliers (P0 Familles -> P1 Identités -> P2 Domaines -> P3..PN Facettes) d'une investigation sans saturer le contexte avec le bruit lexical.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "inv_id": {"type": "string", "description": "Identifiant d'investigation (ou vide pour le coffre global).", "default": ""},
                "family": {
                    "type": "string",
                    "description": "Filtre optionnel par famille P0 (family:direct, family:ecosystem, family:homonym, family:noise).",
                    "default": "",
                },
                "tags": {
                    "type": "string",
                    "description": "Filtre CSV optionnel de tags multi-axes (type:*, domain:*, qual:*, src:*).",
                    "default": "",
                },
                "max_depth": {
                    "type": "integer",
                    "description": "Profondeur maximale de l'arbre (défaut: 7).",
                    "default": 7,
                },
                "min_split": {
                    "type": "integer",
                    "description": "Seuil minimal d'éléments avant scission récursive (défaut: 6).",
                    "default": 6,
                },
            },
        },
    },
    {
        "name": "osint_investigate",
        "description": "Lance une investigation OSINT unifiée. `run_external_enrichments=false` limite les traitements externes automatiques tout en laissant SearXNG contrôlable séparément.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "Cible OSINT (domaine, e-mail, IP, pseudo, organisation)."},
                "dork_preset": {
                    "type": "string",
                    "description": "Preset de dorks (general, all_dorks, docs, subdomains, leaks, social).",
                    "default": "general",
                },
                "sf_usecase": {
                    "type": "string",
                    "description": "Profil SpiderFoot (passive, footprint, investigate, all).",
                    "default": "passive",
                },
                "autopivot_depth": {
                    "type": "integer",
                    "description": "Nombre de niveaux de pivots automatiques récursifs (0 à 5, défaut: 2).",
                    "default": 2,
                },
                "run_searxng": {
                    "type": "boolean",
                    "description": "Lance ou non les recherches SearXNG (défaut: true).",
                    "default": True,
                },
                "searxng_engines": {
                    "type": "array",
                    "description": "Sélection optionnelle de moteurs SearXNG (au plus 5, défaut: sélection courante).",
                    "items": {
                        "type": "string",
                        "enum": list(investigation_service.SEARXNG_ENGINE_ALLOWLIST),
                    },
                    "maxItems": investigation_service.SEARXNG_ENGINE_MAX_COUNT,
                    "uniqueItems": True,
                    "default": [],
                },
                "run_external_enrichments": {
                    "type": "boolean",
                    "description": "Active les enrichissements automatiques hors SearXNG (défaut: true).",
                    "default": True,
                },
            },
            "required": ["target"],
        },
    },
    {
        "name": "osint_archive_url",
        "description": "Capture une page web hors-ligne via le tunnel VPN avec scellement HMAC-SHA256 et audit passif Web-Check.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "url": {"type": "string", "description": "URL complète (http:// ou https://) à archiver."},
                "target": {"type": "string", "description": "Nom de la cible / dossier associé.", "default": ""},
            },
            "required": ["url"],
        },
    },
    {
        "name": "osint_get_correlations",
        "description": "Récupère le graphe relationnel (nœuds, arêtes, timeline) et les alertes de corrélations critiques.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "inv_id": {"type": "string", "description": "Identifiant d'investigation (optionnel, vide = tout le coffre).", "default": ""},
            },
        },
    },
    {
        "name": "osint_vpn_rotate",
        "description": "Déclenche une rotation d'IP VPN via Sentinel Auto-VPN (optionnellement filtrée par pays).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "country": {"type": "string", "description": "Pays souhaité (ex: JP, US, KR, ou vide pour le plus rapide).", "default": ""},
            },
        },
    },
    {
        "name": "osint_explain_investigation",
        "description": "Génère une synthèse structurée d'enquête prête pour agent IA : preuves à plus fort ancrage, chronologie Chrono-OSINT (created/updated/closed + profil circadien), contradictions CONFLICTS_WITH, pivots clés (e-mails, clés SSH/PGP, rel=me, external_uid, .onion) et pistes restantes.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "inv_id": {"type": "string", "description": "Identifiant d'investigation à synthétiser (vide = dernière investigation ou coffre global).", "default": ""},
            },
        },
    },
    {
        "name": "osint_parse_entropy",
        "description": "Compile une saisie libre (compacte ou paragraphe multi-lignes) via le Compilateur d'Entropie : stratifie les indices (Unique, Rare, Commun, Caractéristique), calcule la résolvabilité R_Q et retourne le plan d'exécution asymétrique.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string", "description": "Requête brute ou paragraphe multi-lignes à analyser."},
                "preset": {"type": "string", "description": "Preset de dorks optionnel (general, social, docs, leaks, all_dorks).", "default": "general"},
            },
            "required": ["query"],
        },
    },
    {
        "name": "osint_get_portrait",
        "description": "Retourne la Fiche Portrait Auto-Assemblée d'une investigation (sous-profil dominant et % de chance, clés uniques validées, répartition % par sphère d'art, bornes temporelles, lieux et conflits).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "inv_id": {"type": "string", "description": "Identifiant d'investigation (vide = dernière investigation).", "default": ""},
            },
        },
    },
    # --- Plan d'amélioration §1.5 : plan de contrôle pour agent IA autonome ---
    {
        "name": "list_connectors",
        "description": "Catalogue complet des connecteurs enregistrés : capacités (input_types/output_types), politique réseau (opsec_route), priorité et état de santé.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "run_investigation_job",
        "description": "Lance une collecte unifiée/ciblée (connecteurs zero-key d'abord, profondeur récursive bornée, budget max) et retourne un job_id suivi en SSE.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "investigation_id": {"type": "string", "description": "Dossier cible (inv_id)."},
                "query": {"type": "string", "description": "Observable (email, domaine, pseudo, IP…)."},
                "entity_type": {"type": "string", "default": "auto"},
                "connectors": {"type": "array", "items": {"type": "string"}, "default": []},
                "recursive_depth": {"type": "integer", "default": 2},
                "max_budget": {"type": "integer", "default": 15},
                "async": {"type": "boolean", "default": True},
            },
            "required": ["investigation_id", "query"],
        },
    },
    {
        "name": "pivot_on_entity",
        "description": "Exécute un playbook de pivot (pivot_playbooks) sur un nœud du coffre.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "inv_id": {"type": "string"},
                "node_id": {"type": "string", "description": "Finding id du nœud cible."},
                "connectors": {"type": "array", "items": {"type": "string"}, "default": []},
            },
            "required": ["inv_id", "node_id"],
        },
    },
    {
        "name": "add_vault_evidence",
        "description": "Ajoute/fusionne une entité-preuve dans le coffre avec attribution explicite (source=ai_agent, confidence, reasoning).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "inv_id": {"type": "string"},
                "entity": {
                    "type": "object",
                    "properties": {
                        "type": {"type": "string"},
                        "value": {"type": "string"},
                        "confidence": {"type": "number", "default": 0.7},
                        "reasoning": {"type": "string", "default": ""},
                        "source": {"type": "string", "default": "ai_agent"},
                        "url": {"type": "string", "default": ""},
                    },
                    "required": ["type", "value"],
                },
            },
            "required": ["inv_id", "entity"],
        },
    },
    {
        "name": "control_ui_view",
        "description": "Pilote l'interface centrale en direct (navigate_view, focus_node, set_search_query, apply_filter, push_feed_insight, open_modal, notify) via SSE control.*.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "inv_id": {"type": "string", "default": ""},
                "action": {"type": "string", "description": "navigate_view | focus_node | set_search_query | apply_filter | push_feed_insight | open_modal | notify"},
                "payload": {"type": "object", "default": {}},
            },
            "required": ["action"],
        },
    },
    {
        "name": "highlight_graph_node",
        "description": "Centre le graphe sur un nœud, ouvre l'inspecteur et affiche une bannière d'analyse IA.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "inv_id": {"type": "string", "default": ""},
                "node_id": {"type": "string"},
                "zoom": {"type": "number", "default": 1.4},
                "open_inspector": {"type": "boolean", "default": True},
                "banner": {"type": "object", "default": {}},
            },
            "required": ["node_id"],
        },
    },
    {
        "name": "rotate_tor_circuit",
        "description": "Rotation du circuit Tor (SIGNAL NEWNYM) avec vérification du changement d'IP de sortie.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "seal_and_export_dossier",
        "description": "Scelle et exporte un dossier : export HMAC + manifeste de chaîne de garde (custody chain) vérifiable hors-ligne.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "inv_id": {"type": "string"},
                "format": {"type": "string", "enum": ["json", "md", "html_bundle", "forensic_archive"], "default": "json"},
            },
            "required": ["inv_id"],
        },
    },
]


def _jsonrpc_ok(req_id, result):
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _jsonrpc_err(req_id, code, message, data=None):
    error = {"code": code, "message": message}
    if data is not None:
        error["data"] = data
    return {"jsonrpc": "2.0", "id": req_id, "error": error}


def _jsonrpc_internal_error(req_id, route_group, exc):
    correlation_id = error_privacy.log_internal_error(
        "mcp", "MCP", route_group, exc
    )
    return _jsonrpc_err(
        req_id,
        -32603,
        error_privacy.GENERIC_MCP_ERROR,
        data=error_privacy.mcp_error_data(correlation_id),
    )


def handle_mcp_request(payload, handlers, resources=None):
    """
    Traite une requête JSON-RPC 2.0 MCP.
    `handlers` est un dict associant chaque nom d'outil à une fonction callable(args) -> dict.
    `resources` est un dict optionnel uri -> callable() -> dict (MCP Resources §1.5).
    """
    if not isinstance(payload, dict) or payload.get("jsonrpc") != "2.0":
        return _jsonrpc_err(None, -32600, "Invalid Request: jsonrpc 2.0 attendu.")

    req_id = payload.get("id")
    method = str(payload.get("method", "")).strip()
    params = payload.get("params") or {}

    if method == "initialize":
        return _jsonrpc_ok(req_id, {
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "osint-hub-mcp", "version": "2.0.0"},
        })

    if method in ("notifications/initialized", "ping"):
        return _jsonrpc_ok(req_id, {})

    if method == "tools/list":
        return _jsonrpc_ok(req_id, {"tools": MCP_TOOLS})

    if method == "resources/list":
        res = []
        for meta in MCP_RESOURCES:
            uri = meta["uri"]
            if resources is None or uri in (resources or {}):
                res.append(meta)
        return _jsonrpc_ok(req_id, {"resources": res})

    if method == "resources/read":
        uri = str((params.get("uri") or "")).strip()
        fn = (resources or {}).get(uri)
        if not fn:
            return _jsonrpc_err(req_id, -32602, f"Ressource MCP inconnue : {uri}")
        try:
            data = fn()
            return _jsonrpc_ok(req_id, {
                "contents": [{
                    "uri": uri,
                    "mimeType": "application/json",
                    "text": json.dumps(data, ensure_ascii=False, indent=2),
                }]
            })
        except Exception as exc:
            return _jsonrpc_internal_error(req_id, "api.mcp.resources_read", exc)

    if method == "tools/call":
        tool_name = str(params.get("name", "")).strip()
        args = params.get("arguments") or {}
        fn = handlers.get(tool_name)
        if not fn:
            return _jsonrpc_err(req_id, -32602, f"Outil MCP inconnu : {tool_name}")
        try:
            result = fn(args)
            if (
                isinstance(result, dict)
                and result.get("error_kind") == "internal_error"
                and isinstance(result.get("correlation_id"), str)
            ):
                return _jsonrpc_err(
                    req_id,
                    -32603,
                    error_privacy.GENERIC_MCP_ERROR,
                    data=error_privacy.mcp_error_data(result["correlation_id"]),
                )
            return _jsonrpc_ok(req_id, {
                "content": [
                    {"type": "text", "text": json.dumps(result, ensure_ascii=False, indent=2)}
                ],
                "isError": False,
            })
        except Exception as exc:
            return _jsonrpc_internal_error(req_id, "api.mcp.tools_call", exc)

    return _jsonrpc_err(req_id, -32601, f"Méthode MCP non supportée : {method}")
