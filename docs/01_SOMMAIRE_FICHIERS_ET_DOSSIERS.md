# 01 — Sommaire Maître : Inventaire Exhaustif des Fichiers, Modules & Services

Ce document constitue le point d'entrée cartographique du projet `osint-hub`. `compose.yml` déclare **12 services** : le profil `light` en démarre 9, et le profil `full` ajoute SpiderFoot, ArchiveBox et Portainer. Neuf images utilisent des Containerfiles du projet; trois services utilisent des images amont.

---

## 1. Matrice de navigation rapide (Quel document lire selon la tâche ?)

| Objectif de développement / maintenance | Documentation de référence | Fichiers sources clés |
| :--- | :--- | :--- |
| Modifier un endpoint REST, un outil MCP ou le schéma SQLite | [03_CONTEXTE_POUR_IA_DEVELOPPEMENT.md](03_CONTEXTE_POUR_IA_DEVELOPPEMENT.md) | `containers/hub/app.py`, `vault.py`, `mcp_server.py` |
| Modifier la détection multi-termes, les tags, le scoring ou l'arbre récursif | [04_MOTEUR_TAXONOMIE_ARBRE_ET_SCORING.md](04_MOTEUR_TAXONOMIE_ARBRE_ET_SCORING.md) | `containers/hub/taxonomy.py`, `tree_engine.py` |
| Modifier l'interface graphique (Investigation 3 blocs, Arbre Personnel, Arbre Natif, Coffre & Archives) | [02_GUIDE_FORMATION_HUMAINS.md](02_GUIDE_FORMATION_HUMAINS.md) | `containers/hub/index.html`, `containers/hub/static/css/*`, `containers/hub/static/js/*` (≤ 500 lignes/fichier) |
| Modifier le tunnel dVPN, le Kill Switch, les micro-services, HMAC ou `compose.yml` | [05_INFRASTRUCTURE_SECURITE_MICROSERVICES_ET_INTEGRITE.md](05_INFRASTRUCTURE_SECURITE_MICROSERVICES_ET_INTEGRITE.md) | `compose.yml`, `osint-stack.sh`, `sentinel-entrypoint.sh`, `containers/{sentinel,socmint,renderer,forensics}/*` |

---

## 2. Arborescence complète du projet

```text
osint/
├── README.md                                  # Guide de démarrage rapide (1 commande)
├── compose.yml                                # Orchestration déclarative de 12 services (9 light + 3 full)
├── osint-stack.sh                             # CLI maître portable (up/down/status/export-images/import-images)
├── sentinel-entrypoint.sh                     # Entrypoint du conteneur sentinel-dvpn (Kill Switch + Auto-VPN + WebUI)
├── .env.example                               # Modèle des variables d'environnement portables
├── .env                                       # [GÉNÉRÉ AU RUNTIME] UID, socket Podman, labels SELinux, ports
├── .gitignore                                 # Exclusions Git (données runtime, clés, archives, images tar)
│
├── containers/                                # Sources des 9 images construites localement
│   ├── hub/                                   # [SERVICE #5] OSINT Command Center (:8090) — Python 3.11 stdlib pur
│   │   ├── Containerfile                      # python:3.11.18-alpine3.25 épinglé par digest OCI (stdlib, mem_limit: 128m)
│   │   ├── app.py                             # Serveur HTTP ThreadingHTTPServer, dispatcher async (/api/actions/dispatch), orchestrateur OSINT & API REST
│   │   ├── http_router.py                     # Routage HTTP/REST modulaire, flux SSE (/api/stream) & livraison /static/
│   │   ├── investigation_service.py           # Construction des requêtes OSINT multi-termes & extraction d'entités d'investigation
│   │   ├── export_service.py                  # Génération des exports scellés HMAC-SHA256 (Markdown & JSON hiérarchique)
│   │   ├── vault.py                           # Façade CRUD du Coffre SQLite WAL + FTS5, triage serveur & file pivot_queue
│   │   ├── vault_schema.py                    # Schéma SQLite complet & migrations idempotentes (findings, extracted_entities, pivot_queue, term_index)
│   │   ├── vault_crypto.py                    # Scellement cryptographique SHA-256 / HMAC-SHA256
│   │   ├── vault_correlator.py                # Corrélations graphe (dHash, SSH/PGP/UID) & détection d'alertes critiques
│   │   ├── raw_extractor.py                   # Extraction profonde sur textes bruts (HTML clean, Luhn SIREN/SIRET, mod97 IBAN, RNA, PGP/SSH, GPS, RAKE, S_ctx)
│   │   ├── pivot_playbooks.py                 # Playbooks multi-connecteurs déterministes par type d'entité (email, username, domain, siren, phone, person)
│   │   ├── sse_bus.py                         # Bus événementiel Server-Sent Events borné en mémoire (deque maxlen=256 par inv_id, Last-Event-ID, ping 15 s)
│   │   ├── taxonomy.py                        # Taxonomie multi-axes (type:*, domain:*, qual:*, src:*), parsing multi-termes & S_anchor
│   │   ├── tree_engine.py                     # Scoring graphe BFS (S_graph), DSU Union-Find P1, arbre récursif H_norm, Radix & cache LRU
│   │   ├── webcheck.py                        # Audit passif TLS/X.509 SAN, HTTP headers, technologies, analytics IDs, rel="me", external_uid
│   │   ├── deep_sources.py                    # Connecteurs Deep Web gratuits sans clé API (Git commits & .keys, PGP HKP, crt.sh, Wayback CDX, Telegram t.me/s/, Pastes)
│   │   ├── darkweb.py                         # Collecteur Dark Web (Ahmia passif + client SOCKS5h RFC 1928 .onion v3 opt-in scellé HMAC)
│   │   ├── apikeys.py                         # Clés API stockées en JSON local avec permissions 0600 (non chiffrées au repos) & synchro SpiderFoot
│   │   ├── tor_control.py                     # LOT 1 : client asyncio ControlPort Tor (SIGNAL NEWNYM, cooldown 10 s) + rotation sur 403/429
│   │   ├── keyless_cache.py                   # Cache SQLite versionnée, clé de requête HMAC, payload JSON en clair, TTL/purge par dossier
│   │   ├── keyless_providers.py               # LOT 3 : 6 sources Clearnet zero-key (InternetDB, crt.sh, Wayback, RIPEstat, DoH, OTX)
│   │   ├── connector_result.py                # LOT 2/5 : contrat ConnectorResult + ingestion native Coffre/SSE
│   │   ├── vault_storage.py                   # LOT 5 : couche pure d'accès SQLite (WAL) extraite de vault.py
│   │   └── connectors/                        # LOT 5 : plugins auto-découverts (base.py, registry.py, keyless_net.py, darkweb_search.py, netrecon.py)
│   │   │                                          # Plan §3.3 : + socmint_adapter.py, forensics_adapter.py, renderer_adapter.py, spiderfoot_adapter.py, deep_webcheck_adapter.py (SSE connector.*)
│   │   ├── routes/                            # Plan §2.2.1 : routeurs HTTP extraits de app.py (system/investigations/vault/connectors/control_api_routes), montés via http_router.dispatch_*
│   │   ├── ui_controller.py                   # Plan §1.3.D : UIController (état UI + commandes control.ui.* en SSE)
│   │   ├── control_service.py                 # Plan §1.2 : couche de services unifiée (REST /api/v1/control/* et MCP partagent la même logique)
│   │   ├── agent_audit.py                     # Plan §1.5 : journal append-only hub-data/agent_audit.jsonl des appels agents IA
│   │   ├── opsec_router.py                    # Plan §6 : classification LEVEL_1/2/3, fail-closed .onion, auto-NEWNYM sur 403/429
│   │   ├── evidence_sealer.py                 # Plan §5 : preuve scellée (custody_chain.jsonl append-only)
│   │   ├── pivot_engine.py                    # Plan §4 : pivots récursifs bornés (τ_H=0.65, profondeur, budget, single-flight)
│   │   ├── tree_scoring.py / tree_builder.py  # Plan §2.2.4 : éclatement de tree_engine.py (façade)
│   │   ├── vault_entities.py / vault_timeline.py / vault_graph.py  # Plan §2.2.2 : éclatement de vault.py (façade)
│   │   ├── data/taxonomy_rules.json           # Plan §2.2.3 : règles déclaratives externalisées de taxonomy.py
│   │   ├── data/warning_lists.json            # Spec V2 §1.1/§6 : listes d'alerte (CDN/ASN, résolveurs, e-mails génériques, favicons par défaut, hébergeurs mutualisés, émetteurs TLS)
│   │   ├── warning_matcher.py                 # Spec V2 §1.1 : matching O(1) pré-compilé (CIDR ipaddress) avant insertion Coffre -> shared_infrastructure + warning_reason + tag qual:shared_infra
│   │   ├── triage_service.py                  # Spec V2 §2 : triage binaire pending/validated/rejected, SSE triage.item_queued/item_resolved/pipeline_done, actions post-validation (archive forensique, pipeline réseau passif)
│   │   ├── mcp_server.py                      # Passerelle JSON-RPC 2.0 MCP (/api/mcp): 17 outils et 4 resources; calls/read sous token+scope
│   │   ├── index.html                         # Coque HTML modulaire (≤ 500 lignes) : Topbar, Rail gauche, Investigation 3 blocs, Coffre & Archives, Rail droit
│   │   └── static/                            # Interface orientée composants (zéro bundler, live-mounted, ≤ 500 lignes par fichier)
│   │       ├── css/                           # 01-base.css, 02-layout.css, 03-investigation.css, 04-vault-graph.css
│   │       └── js/                            # 00-templates.js, 01-core.js, 02-health-sentinel.js, 03-dossiers-tools.js, 03b-quick-tools.js, 03c-operations-tools.js, 04-vault-tree.js, 05-vault-page.js, 06-graph-timeline.js, 07-search-bar.js, 07a-investigation-outcome.js, 07b-search-runner.js, 07c-async-actions.js, 08-personal-tree.js, 09-native-tree.js, 10-native-feed.js, 11-events-init.js
│   │
│   ├── sentinel/                              # [SERVICE #1] Passerelle réseau dVPN + Auto-VPN (:3845)
│   │   ├── Containerfile                      # sentinel-dvpncli v5.0.0 épinglé par digest; installe les APK verrouillés sans index
│   │   ├── apk.lock                            # 22 APK x86_64 et 22 aarch64 : versions + SHA-256, signatures vérifiées par apk
│   │   └── webui.py                           # Web UI & API contrôle VPN, Auto-VPN 7 essais, Kill Switch, gestion SIGTERM
│   │
│   ├── spiderfoot/                            # [SERVICE #2] Moteur OSINT SpiderFoot (:5001)
│   │   ├── Containerfile                      # Python 3.11.18 Bookworm épinglé; checkout Git au commit fixe, paquets Debian snapshot signés
│   │   └── requirements.lock                  # Dépendances Python versionnées/hachées, inclut les outils de build verrouillés
│   │
│   ├── socmint/                               # [SERVICE #6] Micro-service SOCMINT (:8091 interne)
│   │   ├── Containerfile                      # Python 3.11.18 Bookworm épinglé, Maigret + Holehe verrouillés par hashes
│   │   ├── requirements.lock                  # Versions Python exactes et SHA-256 des distributions PyPI
│   │   └── worker.py                          # API interne /health, /lookup/username, /lookup/email
│   │       # LOT 4 : + /enum/username, /enum/email (signatures_lite.json, semaphore 10, use_tor optionnel)
│   ├── signatures.py                      # LOT 4 : moteur de signatures déclaratives (asyncio, stdlib pur)
│   ├── torproxy.py                        # LOT 4 : client SOCKS5h stdlib (ATYP=0x03, zéro fuite DNS)
│   └── signatures_lite.json               # LOT 4 : base déclarative <= 300 plateformes (url_template, exist/missing regex)
│   │
│   ├── renderer/                              # [SERVICE #7] Micro-service Rendu SPA (:8092 interne)
│   │   ├── Containerfile                      # Python 3.11.18 Bookworm épinglé; Chromium depuis snapshot Debian signé
│   │   └── renderer.py                        # API interne /health, /render (DOM + screenshot PNG base64)
│   │       # LOT 6 : + /snapshot (SingleFile gzip + SHA-256 dans hub-data/snapshots/)
│   └── singlefile.py                      # LOT 6 : HTML autonome (data: URI bornés) + flags proxy Tor .onion (stdlib pur)
│   │
│   ├── forensics/                             # [SERVICE #8] Micro-service Document Forensics (:8093 interne)
│   │   ├── Containerfile                      # Debian Bookworm épinglé; ExifTool, Poppler et Tesseract depuis snapshot signé
│   │   └── forensics.py                       # API interne /health, /inspect (EXIF/GPS + texte PDF/OCR + entités)
│       # LOT 6 : + /inspect-local (snapshot .html.gz : SHA-256 vs nom de fichier, métadonnées, horodatage)
│   │
│   ├── tor/                                   # [SERVICE #9] Micro-service Tor-over-VPN (:9050 SOCKS5 interne)
│   │   └── Containerfile                      # Debian Bookworm épinglé; Tor et netcat depuis snapshot signé
│   ├── darkweb/                              # [SERVICE #10] Micro-service Dark Web zero-key (:8094 interne, 128m)
│   │   ├── Containerfile                      # Python 3.12.13 Bookworm épinglé; installation binaire par lock hashé
│   │   ├── requirements.lock                  # Versions Python exactes et SHA-256 des distributions PyPI
│   │   ├── worker.py                          # /health, /search, /crawl (aiohttp)
│   │   ├── engines.py                         # adaptateurs Ahmia/Torch/Haystak/Tor66 (SOCKS5h)
│   │   ├── crawler.py                         # mini-crawler .onion v3 (15 s, 1 Mo, dédup URL+SHA-256)
│   │   ├── extractor.py                       # extraction .onion v3/e-mails/PGP/BTC/XMR (stdlib pur)
│   │   ├── engine_runner.py                   # gather(return_exceptions=True) + sémaphores
│   │   └── schemas.py                         # contrat ConnectorResult
│   └── netrecon/                             # [SERVICE #11] Micro-service NetRecon (:8095 interne, 96m)
│       ├── Containerfile                      # Go 1.27.5 et Python 3.11.18 Bookworm épinglés; build Go en lecture seule
│       ├── go.mod                              # Versions explicites des modules Go
│       ├── go.sum                              # Sommes Go vérifiées par `go mod verify`
│       ├── worker.py                          # /health, /recon/domain (asyncio.create_subprocess_exec)
│       ├── jsonl.py                           # parsing JSONL httpx -> ConnectorResult (stdlib pur)
│       └── provider-config.yaml               # sources subfinder 100 % passives sans clé
│
├── .github/workflows/synthetic-tests.yml      # CI sur l'allowlist de tests synthétiques
├── tests/                                     # Tests unittest; commande CI sûre: `python3 tests/run_ci.py`
│   ├── run_ci.py                              # Allowlist revue + garde réseau loopback et SQLite temporaire
│   ├── ci_network_guard.py                    # Refuse DNS/connexions externes et SQLite hors tempdir
│   ├── test_ci_network_guard.py               # Régressions du runner CI
│   ├── test_build_context_fingerprint.py      # Fingerprint stable sur sources, permissions, répertoires et liens symboliques
│   ├── test_build_input_pins.py               # Empêche le retour aux tags flottants et dépendances de build non verrouillées
│   └── test_*.py                              # Modules unitaires et d’intégration; liste exacte via `rg --files tests -g 'test*.py'`
├── docs/                                      # Index et 5 documents de référence
│   ├── README.md                              # Index des documents 01 à 05
│   ├── 01_SOMMAIRE_FICHIERS_ET_DOSSIERS.md    # [CE FICHIER] Sommaire maître & inventaire
│   ├── 02_GUIDE_FORMATION_HUMAINS.md          # Facette 1 : Exploitation, UX/UI & Méthodologie OSINT
│   ├── 03_CONTEXTE_POUR_IA_DEVELOPPEMENT.md   # Facette 2 : Architecture, Invariants, API REST & MCP
│   ├── 04_MOTEUR_TAXONOMIE_ARBRE_ET_SCORING.md# Facette 3 : Taxonomie multi-axes, parsing multi-termes & arbre récursif
│   └── 05_INFRASTRUCTURE_SECURITE_MICROSERVICES_ET_INTEGRITE.md # Facette 4 : Podman, dVPN, micro-services & HMAC
│
└── [DONNÉES PERSISTANTES AU RUNTIME — PORTABLES PAR COPIER-COLLER]
    ├── hub-data/                              # osint_vault.db (WAL+FTS5+term_index), keyless_cache.db (WAL; payloads en clair, TTL/purge par dossier), investigations.json, vault_secret.key (0600), api_keys.json (0600), archives/, snapshots/ (LOT 6)
    ├── spiderfoot-data/                       # Base SQLite SpiderFoot, logs, cache
    ├── searxng-data/                          # settings.yml (format JSON activé)
    ├── archivebox-data/                       # Snapshots ArchiveBox (Readability + Wget + SQLite)
    ├── sentinel-data/                         # Clés keyring Sentinel, profils VPN
    ├── portainer-data/                        # Configuration Portainer CE
    ├── .secrets/searxng.env                     # [LOCAL, 0600] Secret SearXNG ignoré par Git
    └── images/                                # [OPTIONNEL] Jusqu’à 12 archives .tar pour transfert hors-ligne
```

---

## 3. Cartographie des 12 services, ports, réseaux et budgets mémoire

| # | Service (`compose.yml`) | Conteneur | Image | Mode réseau | Port(s) | RAM (`mem_limit`) | Persistance |
| :-: | :--- | :--- | :--- | :--- | :--- | :---: | :--- |
| 1 | `sentinel-dvpn` | `sentinel-dvpn` | `localhost/osint-sentinel-dvpn:local` | Passerelle Pod | `127.0.0.1:3845` (+ publie `8090, 5001, 8080, 8000`) | — | `./sentinel-data` |
| 2 | `spiderfoot` | `spiderfoot-osint` | `localhost/osint-spiderfoot:local` | `service:sentinel-dvpn` | `5001` (via #1) | — | `./spiderfoot-data` |
| 3 | `searxng` | `searxng-osint` | `docker.io/searxng/searxng:2026.12.12-24d2ed53d@sha256:2c7656ab9a5f6d50783c9345174d126c070de859ac784045b603b90db7effcd0` | `service:sentinel-dvpn` | `8080` (via #1) | — | `./searxng-data` |
| 4 | `archivebox` | `archivebox-osint` | `docker.io/archivebox/archivebox:0.9.77@sha256:f63170551ec48d7aa087c71e2d093156dbf4b4ed8680e2f97f22483e3bc71e55` | `service:sentinel-dvpn` | `8000` (via #1) | — | `./archivebox-data` |
| 5 | `osint-hub` | `osint-hub` | `localhost/osint-hub:local` | `service:sentinel-dvpn` | `8090` (via #1) | `128m` | `./hub-data` |
| 6 | `socmint-worker` | `osint-socmint` | `localhost/osint-socmint:local` | `service:sentinel-dvpn` | `8091` (interne uniquement) | `192m` | `tmpfs:/tmp` |
| 7 | `headless-renderer` | `osint-renderer` | `localhost/osint-renderer:local` | `service:sentinel-dvpn` | `8092` (interne uniquement) | `384m` (`shm: 256m`) | `tmpfs:/tmp` |
| 8 | `doc-forensics` | `osint-forensics` | `localhost/osint-forensics:local` | `service:sentinel-dvpn` | `8093` (interne uniquement) | `128m` | `tmpfs:/tmp` |
| 9 | `osint-tor` | `osint-tor` | `localhost/osint-tor:local` | `service:sentinel-dvpn` | `9050` (SOCKS5 interne uniquement) | `96m` (`read_only`) | `tmpfs:/var/lib/tor` |
| 10 | `darkweb` | `osint-darkweb` | `localhost/osint-darkweb:local` | `service:sentinel-dvpn` | `8094` (interne uniquement) | `128m` | `tmpfs:/tmp` |
| 11 | `netrecon` | `osint-netrecon` | `localhost/osint-netrecon:local` | `service:sentinel-dvpn` | `8095` (interne uniquement) | `96m` | `tmpfs:/tmp` |
| 12 | `portainer` | `osint-portainer` | `docker.io/portainer/portainer-ce:2.45.5@sha256:5511b5ce4f5d40edc4cacb639e1e901cb13483caebbe921fd8b2818bfe556d6a` | Bridge local | `127.0.0.1:9000` | — | `./portainer-data` |

> **Profils Compose (LOT 6)** : `spiderfoot`, `archivebox` et `portainer` portent `profiles: ["full"]` — le démarrage standard (`./osint-stack.sh`) ne lance que le cœur léger (hub, sentinel, searxng, darkweb, socmint, renderer, forensics, tor, netrecon) ; `./osint-stack.sh up full` (ou `STACK_PROFILE=full`) ajoute les services lourds.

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
