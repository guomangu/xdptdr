# 01 — Sommaire Maître : Inventaire Exhaustif des Fichiers, Modules & Services

Ce document constitue le **point d'entrée cartographique** du projet `osint-hub` (stack OSINT isolée V2, **10 conteneurs** Podman *rootless*, 100 % portable). Il est conçu pour permettre à un **agent IA de développement** de localiser instantanément le fichier exact à lire ou modifier.

---

## 1. Matrice de navigation rapide (Quel document lire selon la tâche ?)

| Objectif de développement / maintenance | Documentation de référence | Fichiers sources clés |
| :--- | :--- | :--- |
| Modifier un endpoint REST, un outil MCP ou le schéma SQLite | [03_CONTEXTE_POUR_IA_DEVELOPPEMENT.md](03_CONTEXTE_POUR_IA_DEVELOPPEMENT.md) | `containers/hub/app.py`, `vault.py`, `mcp_server.py` |
| Modifier la détection multi-termes, les tags, le scoring ou l'arbre récursif | [04_MOTEUR_TAXONOMIE_ARBRE_ET_SCORING.md](04_MOTEUR_TAXONOMIE_ARBRE_ET_SCORING.md) | `containers/hub/taxonomy.py`, `tree_engine.py` |
│   └── index.html                         # SPA sans dépendance : page unique « Investigation » (ex-Flux + ex-Recherche fusionnées : barre de recherche + autocomplétion, 4 zones séparées dont ✅ recherchées / 🚫 rejetées, en-tête réductible, 1 recherche max toujours affichée, résultats en cartes par source + cluster « Profil » des résultats validés exportable avec arborescence d'informations parent (profil) → enfants triés du plus rare au moins rare, chaque info avec son type et son lien cliquable vers la source, clic = agrégation des résultats, micro-tags display_chips cliquables dont SIREN/SIRET, pivot sur une info, type modifiable au clic, enrichissement Internet par résultat) + Graphe Canvas & Arbitrage conflits
| Modifier le tunnel dVPN, le Kill Switch, les micro-services, HMAC ou `compose.yml` | [05_INFRASTRUCTURE_SECURITE_MICROSERVICES_ET_INTEGRITE.md](05_INFRASTRUCTURE_SECURITE_MICROSERVICES_ET_INTEGRITE.md) | `compose.yml`, `osint-stack.sh`, `sentinel-entrypoint.sh`, `containers/{sentinel,socmint,renderer,forensics}/*` |

---

## 2. Arborescence complète du projet

```text
osint/
├── README.md                                  # Guide de démarrage rapide (1 commande)
├── compose.yml                                # Orchestration déclarative des 9 conteneurs & limites RAM
├── osint-stack.sh                             # CLI maître portable (up/down/status/export-images/import-images)
├── sentinel-entrypoint.sh                     # Entrypoint du conteneur sentinel-dvpn (Kill Switch + Auto-VPN + WebUI)
├── .env.example                               # Modèle des variables d'environnement portables
├── .env                                       # [GÉNÉRÉ AU RUNTIME] UID, socket Podman, labels SELinux, ports
├── .gitignore                                 # Exclusions Git (données runtime, clés, archives, images tar)
│
├── containers/                                # Sources des 6 images construites localement
│   ├── hub/                                   # [SERVICE #5] OSINT Command Center (:8090) — Python 3.11 stdlib pur
│   │   ├── Containerfile                      # Image python:3.11-alpine (zéro dépendance pip, mem_limit: 128m)
│   │   ├── app.py                             # Serveur HTTP ThreadingHTTPServer, orchestrateur OSINT, API REST & exports
│   │   ├── vault.py                           # Coffre SQLite WAL + FTS5, migrations idempotentes, graphe, archives & HMAC
│   │   ├── taxonomy.py                        # Taxonomie multi-axes (type:*, domain:*, qual:*, src:*), parsing multi-termes & S_anchor
│   │   ├── tree_engine.py                     # Scoring graphe BFS (S_graph), DSU Union-Find P1, arbre récursif H_norm, Radix & cache LRU
│   │   ├── webcheck.py                        # Audit passif TLS/X.509 SAN, HTTP headers, technologies, analytics IDs, rel="me", external_uid
│   │   ├── deep_sources.py                    # Connecteurs Deep Web gratuits sans clé API (Git commits & .keys, PGP HKP, crt.sh, Wayback CDX, Telegram t.me/s/, Pastes)
│   │   ├── darkweb.py                         # Collecteur Dark Web (Ahmia passif + client SOCKS5h RFC 1928 .onion v3 opt-in scellé HMAC)
│   │   ├── apikeys.py                         # Coffre local chiffré par permissions 0600 (api_keys.json) & synchro SpiderFoot
│   │   ├── mcp_server.py                      # Passerelle JSON-RPC 2.0 MCP (/api/mcp) exposant 9 outils OSINT (dont osint_explain_investigation, osint_parse_entropy, osint_get_portrait)
│   │   └── index.html                         # SPA sans dépendance : flux central « Twitter-like » 3 colonnes (barre Token-Chip tag-driven, micro-tags display_chips cliquables, bannière « Nouvelles sources », tiroir, raccourcis clavier, 3 thèmes) + Omni-Input Entropie, Profils Probabilistes, Pivot 6 axes, 3 zones de recherche explicites (barre / ✅ Tags validés / 🚫 Tags refusés), bouton 🔍 Rechercher qui valide les tags saisis, navigateur « Organiser par : » des termes auto-enrichis (dont 👤 Noms nom+prénom appris), Graphe Canvas & Arbitrage conflits
│   │
│   ├── sentinel/                              # [SERVICE #1] Passerelle réseau dVPN + Auto-VPN (:3845)
│   │   ├── Containerfile                      # Base sentinel-dvpncli + OpenVPN 2.7 + iptables + Python stdlib
│   │   └── webui.py                           # Web UI & API contrôle VPN, Auto-VPN 7 essais, Kill Switch, gestion SIGTERM
│   │
│   ├── spiderfoot/                            # [SERVICE #2] Moteur OSINT SpiderFoot 4.0 (:5001)
│   │   └── Containerfile                      # Image python:3.11-slim-bookworm + SpiderFoot 4.0
│   │
│   ├── socmint/                               # [SERVICE #6] Micro-service SOCMINT (:8091 interne)
│   │   ├── Containerfile                      # Maigret (pseudos) + Holehe (e-mails), mem_limit: 192m
│   │   └── worker.py                          # API interne /health, /lookup/username, /lookup/email
│   │
│   ├── renderer/                              # [SERVICE #7] Micro-service Rendu SPA (:8092 interne)
│   │   ├── Containerfile                      # Chromium headless à la demande, mem_limit: 384m, shm_size: 256m
│   │   └── renderer.py                        # API interne /health, /render (DOM + screenshot PNG base64)
│   │
│   ├── forensics/                             # [SERVICE #8] Micro-service Document Forensics (:8093 interne)
│   │   ├── Containerfile                      # Alpine 3.20 + ExifTool + Poppler + Tesseract OCR (fra/eng), mem_limit: 128m
│   │   └── forensics.py                       # API interne /health, /inspect (EXIF/GPS + texte PDF/OCR + entités)
│   │
│   └── tor/                                   # [SERVICE #9] Micro-service Tor-over-VPN (:9050 SOCKS5 interne)
│       └── Containerfile                      # Alpine 3.20 + tor (SocksPort 127.0.0.1:9050, read_only: true, mem_limit: 96m)
│
├── tests/                                     # 8 suites unitaires stdlib (`python3 -m unittest discover -s tests -v`)
│   ├── test_taxonomy.py
│   ├── test_tree_engine.py
│   ├── test_vault_integrity.py
│   ├── test_api_contracts.py
│   ├── test_chrono_and_deep_sources.py        # Tests V2 (Deep Web, Dark Web .onion v3, Chrono-OSINT, E.164, Arbitrage & MCP)
│   ├── test_entropy_and_axes.py               # Tests Spec 06 (Compilateur d'Entropie, Profils Probabilistes, Pivot 6 axes & Portrait)
│   ├── test_flux_chips_and_delta.py           # Spec 06 UX : display_chips, mode incrémental inv_id/append_tokens, anti-faux-positifs nominatifs
│   └── test_term_index_loop.py                # Spec 06 boucle de termes : « 68 000 » -> 68000 -> Colmar/Haut-Rhin, term_index, expansion des requêtes
│
├── docs/                                      # Documentation complète (1 sommaire + 4 facettes)
│   ├── README.md                              # Index des 5 documentations
│   ├── 01_SOMMAIRE_FICHIERS_ET_DOSSIERS.md    # [CE FICHIER] Sommaire maître & inventaire
│   ├── 02_GUIDE_FORMATION_HUMAINS.md          # Facette 1 : Exploitation, UX/UI & Méthodologie OSINT
│   ├── 03_CONTEXTE_POUR_IA_DEVELOPPEMENT.md   # Facette 2 : Architecture, Invariants, API REST & MCP
│   ├── 04_MOTEUR_TAXONOMIE_ARBRE_ET_SCORING.md# Facette 3 : Taxonomie multi-axes, parsing multi-termes & arbre récursif
│   └── 05_INFRASTRUCTURE_SECURITE_MICROSERVICES_ET_INTEGRITE.md # Facette 4 : Podman, dVPN, micro-services & HMAC
│
└── [DONNÉES PERSISTANTES AU RUNTIME — PORTABLES PAR COPIER-COLLER]
    ├── hub-data/                              # osint_vault.db (SQLite WAL+FTS5 + term_index), investigations.json, vault_secret.key (0600), api_keys.json (0600), archives/
    ├── spiderfoot-data/                       # Base SQLite SpiderFoot, logs, cache
    ├── searxng-data/                          # settings.yml (format JSON activé)
    ├── archivebox-data/                       # Snapshots ArchiveBox (Readability + Wget + SQLite)
    ├── sentinel-data/                         # Clés keyring Sentinel, profils VPN
    ├── portainer-data/                        # Configuration Portainer CE
    └── images/                                # [OPTIONNEL] Archives .tar d'images exportées (mode air-gapped)
```

---

## 3. Cartographie des 10 services, ports, réseau et budgets mémoire

| # | Service (`compose.yml`) | Conteneur | Image | Mode réseau | Port(s) | RAM (`mem_limit`) | Persistance |
| :-: | :--- | :--- | :--- | :--- | :--- | :---: | :--- |
| 1 | `sentinel-dvpn` | `sentinel-dvpn` | `localhost/osint-sentinel-dvpn:local` | Passerelle Pod | `127.0.0.1:3845` (+ publie `8090, 5001, 8080, 8000`) | — | `./sentinel-data` |
| 2 | `spiderfoot` | `spiderfoot-osint` | `localhost/osint-spiderfoot:local` | `service:sentinel-dvpn` | `5001` (via #1) | — | `./spiderfoot-data` |
| 3 | `searxng` | `searxng-osint` | `docker.io/searxng/searxng:latest` | `service:sentinel-dvpn` | `8080` (via #1) | — | `./searxng-data` |
| 4 | `archivebox` | `archivebox-osint` | `docker.io/archivebox/archivebox:latest` | `service:sentinel-dvpn` | `8000` (via #1) | — | `./archivebox-data` |
| 5 | `osint-hub` | `osint-hub` | `localhost/osint-hub:local` | `service:sentinel-dvpn` | `8090` (via #1) | `128m` | `./hub-data` |
| 6 | `socmint-worker` | `osint-socmint` | `localhost/osint-socmint:local` | `service:sentinel-dvpn` | `8091` (interne uniquement) | `192m` | `tmpfs:/tmp` |
| 7 | `headless-renderer` | `osint-renderer` | `localhost/osint-renderer:local` | `service:sentinel-dvpn` | `8092` (interne uniquement) | `384m` (`shm: 256m`) | `tmpfs:/tmp` |
| 8 | `doc-forensics` | `osint-forensics` | `localhost/osint-forensics:local` | `service:sentinel-dvpn` | `8093` (interne uniquement) | `128m` | `tmpfs:/tmp` |
| 9 | `osint-tor` | `osint-tor` | `localhost/osint-tor:local` | `service:sentinel-dvpn` | `9050` (SOCKS5 interne uniquement) | `96m` (`read_only`) | `tmpfs:/var/lib/tor` |
| 10 | `portainer` | `osint-portainer` | `docker.io/portainer/portainer-ce:latest` | Bridge local | `127.0.0.1:9000` | — | `./portainer-data` |

---

## 4. Flux de données synthétique d'une investigation

```text
Opérateur / Agent IA (HTTP :8090 ou MCP /api/mcp)
   │
   ▼
[app.py] parse_target_spec(target) ──► Noyau (core_entity) + Qualificateurs (année, métier, lieu, email, @pseudo...)
   │   (+ « 68 000 » normalisé en 68000, + expansion apprise via term_index : 68000 -> colmar, haut-rhin)
   │
   ├──► [SearXNG :8080] Requêtes booléennes ciblées ("noyau" + qualificateurs + expansions apprises) via tunnel VPN
   ├──► [SpiderFoot :5001] Scan sur sf_target (noyau propre) via tunnel VPN
   ├──► [Web-Check interne] Audit passif TLS/SAN + HTTP + Analytics si domaine détecté
   ├──► [socmint-worker :8091] Maigret / Holehe sur pseudo ou e-mail détecté
   ├──► [doc-forensics :8093] EXIF / GPS / PDF / OCR sur Top 3 documents
   └──► [headless-renderer :8092] + [ArchiveBox :8000] Archivage hors-ligne scellé HMAC-SHA256 (S_anchor >= 0.85 seulement)
   │
   ▼
[taxonomy.py] + [tree_engine.py] + [vault.py]
   ├── Classification multi-axes (type:*, domain:*, qual:*, src:*)
   ├── Scoring probabiliste S_anchor + BFS S_graph + Corroboration S_corr -> C(v)
   ├── Résolution d'identités P1 (Union-Find) + Arbre Récursif P0..PN (Entropie H_norm + Radix)
   ├── display_chips (micro-tags serveur) + apprentissage term_index depuis les contenus ingérés
   └── Persistance SQLite WAL + Indexation plein-texte FTS5 + Cache LRU (16 entrées)
```
