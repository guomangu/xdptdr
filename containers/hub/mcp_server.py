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

PROTOCOL_VERSION = "2024-11-05"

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
        "description": "Lance une investigation OSINT unifiée (SearXNG Dorks + classement SQLite + SpiderFoot + SOCMINT) via le tunnel VPN.",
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
]


def _jsonrpc_ok(req_id, result):
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _jsonrpc_err(req_id, code, message):
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}


def handle_mcp_request(payload, handlers):
    """
    Traite une requête JSON-RPC 2.0 MCP.
    `handlers` est un dict associant chaque nom d'outil à une fonction callable(args) -> dict.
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

    if method == "tools/call":
        tool_name = str(params.get("name", "")).strip()
        args = params.get("arguments") or {}
        fn = handlers.get(tool_name)
        if not fn:
            return _jsonrpc_err(req_id, -32602, f"Outil MCP inconnu : {tool_name}")
        try:
            result = fn(args)
            return _jsonrpc_ok(req_id, {
                "content": [
                    {"type": "text", "text": json.dumps(result, ensure_ascii=False, indent=2)}
                ],
                "isError": False,
            })
        except Exception as exc:
            return _jsonrpc_ok(req_id, {
                "content": [{"type": "text", "text": f"Erreur d'exécution ({tool_name}) : {exc}"}],
                "isError": True,
            })

    return _jsonrpc_err(req_id, -32601, f"Méthode MCP non supportée : {method}")
