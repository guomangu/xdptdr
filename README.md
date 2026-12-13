# Stack OSINT Isolée & Portable : Hub Central (8090) + Auto-VPN/Sentinel + SpiderFoot + SearXNG + ArchiveBox + 4 Micro-Services (dont Tor-over-VPN) + Portainer

Ce dossier contient **l'intégralité de la plateforme OSINT V2** (**10 conteneurs** en symbiose : 6 services cœur + 4 micro-services légers `socmint-worker`, `headless-renderer`, `doc-forensics`, `osint-tor`, connecteurs Deep Web sans clé API, moteur Chrono-OSINT, coffre SQLite FTS5 + Graphe relationnel, archives scellées HMAC-SHA256 et passerelle MCP 7 outils). Il est **exportable et importable à la volée** par simple copier-coller sur n'importe quelle machine Linux.

---

## Mode « Zero-API-Key Out-of-the-Box » & profils de démarrage (amélioration autonome LOT 1–8)

La stack fonctionne **sans aucune clé API** : les collecteurs publics sans authentification s'exécutent toujours en priorité (Shodan InternetDB, crt.sh, Wayback CDX, RIPEstat, DNS-over-HTTPS, OTX public, moteurs `.onion` Ahmia/Torch/Haystak/Tor66 via Tor, signatures SOCMINT déclaratives, subfinder+httpx en sources passives). Les clés commerciales éventuelles (`github`, `virustotal`, `shodan`, `hunter`, `hibp`) ne servent que d'enrichissement **optionnel secondaire**.

- **Profil `light` (par défaut)** : cœur ultra-léger — `sentinel-dvpn`, `osint-hub`, `searxng`, `darkweb` (8094 interne), `socmint-worker` (8091), `headless-renderer` (8092), `doc-forensics` (8093), `osint-tor` (9050 SOCKS5 + 9051 ControlPort), `netrecon` (8095 interne). **Aucun port interne n'est publié sur l'hôte.**
- **Profil `full`** : `./osint-stack.sh up full` (ou `STACK_PROFILE=full`) ajoute les services lourds SpiderFoot (5001), ArchiveBox (8000) et Portainer (9000).
- **Rotation Tor NEWNYM** : `containers/hub/tor_control.py` pilote le ControlPort 9051 (`AUTHENTICATE ""` + `SIGNAL NEWNYM`, cooldown 10 s) et déclenche automatiquement une rotation sur HTTP 403/429, avec backoff exponentiel `min(30, 2^n + jitter)` et cache SQLite WAL `hub-data/keyless_cache.db` (TTL par source : 3600 s InternetDB, 86400 s crt.sh, 1800 s Dark Web…).
- **Snapshots forensiques SingleFile** : `POST /api/archive/snapshot` capture une page en **HTML autonome compressé (gzip) + SHA-256** dans `hub-data/snapshots/`, analysée par `doc-forensics` et scellée **HMAC-SHA256** dans le Coffre.
- **Connecteurs auto-découverts** : `containers/hub/connectors/` (registre `registry.py`, bonus de priorité aux connecteurs zero-key), contrat JSON unifié `ConnectorResult` ingéré nativement par le Coffre et le bus SSE.

## Plan de contrôle total pour agent IA autonome (REST + SSE + MCP)

Le Hub est intégralement pilotable par un agent IA via une couche de services unifiée (`containers/hub/control_service.py`) exposée en trois façades synchronisées :

- **REST** : `/api/v1/control/*` (création/activation/export de dossiers, catalogue des connecteurs, jobs asynchrones suivis en SSE, état du coffre consommable par un LLM, ajout de preuves attribuées `ai_agent`, pivots, corrélation, pilotage UI `ui/command`, santé des 9 conteneurs, rotation Tor) — protégé par scopes (`X-Agent-Token` : `read_only` / `analyst` / `ui_pilot` / `admin_opsec`) et audité dans `hub-data/agent_audit.jsonl` ; les suppressions et la bascule `clearnet` exigent `human_confirmed=true` (sinon `pending_approval` notifié dans l'UI).
- **SSE** : événements `control.ui.*` (`11-events-init.js`) pilotent l'interface en direct (navigation, focus nœud, bannière, insight IA) avec acquittement `control.state.sync` ; `connector.*` et `job.*` suivent les collectes.
- **MCP** : `/api/mcp` expose désormais **17 outils** (9 historiques + `list_connectors`, `run_investigation_job`, `pivot_on_entity`, `add_vault_evidence`, `control_ui_view`, `highlight_graph_node`, `rotate_tor_circuit`, `seal_and_export_dossier`) et **4 resources** `xdptdr://ui/state`, `xdptdr://investigations/active`, `xdptdr://vault/active/graph`, `xdptdr://system/health`.

### Accès API et suppression des dossiers

L’interface utilise les routes historiques depuis une origine locale. Les appels JSON sans `Origin`/`Referer` same-origin sont refusés; les clients machine doivent utiliser `/api/v1/control/*` avec un token provisionné et le scope requis. Le premier token se crée hors bande dans le conteneur Hub, puis s’affiche une seule fois :

```bash
podman exec -it osint-hub python3 /opt/osint-hub/apikeys.py issue-token --name local-operator --scopes admin_opsec
```

Les origines d’interface supplémentaires doivent être déclarées dans `HUB_ALLOWED_ORIGINS` sous forme de liste séparée par des virgules. Les mutations historiques exigent `Content-Type: application/json` et un corps limité à 2 Mio. Le script crée le secret SearXNG dans le fichier ignoré `.secrets/searxng.env`; Compose l’injecte comme variable obligatoire `SEARXNG_SECRET`. Les requêtes vers des URL externes sont limitées à HTTP(S) et refusent les destinations IP locales ou privées; le rendu Chromium applique aussi ce filtrage aux sous-ressources.

La suppression d’un dossier exige `human_confirmed: true` et purge ses données locales avant de retirer son entrée. Les archives envoyées au service ArchiveBox partagé ne sont pas supprimées à distance, car leur attribution et leur compteur de références ne sont pas vérifiables; aucune suppression par URL partagée n’est tentée. Dans ce cas la réponse reste `ok: true`, mais contient `complete: false`, `partial: true`, `retained_external_archives` et un avertissement.

Architecture modulaire (plan §2) : `app.py`, `vault.py`, `taxonomy.py` et `tree_engine.py` restent des façades de ré-exportation ; la logique est éclatée dans `routes/`, `vault_entities.py` / `vault_timeline.py` / `vault_graph.py`, `tree_scoring.py` / `tree_builder.py` et `data/taxonomy_rules.json`. Pivots récursifs bornés par entropie (`pivot_engine.py`, τ_H=0.65, profondeur/budget/single-flight), preuve forensique scellée en chaîne de garde (`evidence_sealer.py`, `custody_chain.jsonl`), routeur OPSEC centralisé (`opsec_router.py`, fail-closed `.onion`, auto-NEWNYM sur 403/429) et 5 adaptateurs `BaseConnector` pour les micro-services workers.

## Améliorations V2 — collecte passive zero-key, triage binaire & corrélation déterministe

- **Listes d'alerte avant insertion** : `warning_matcher.py` + `data/warning_lists.json` (CDN/ASN, résolveurs DNS publics, boîtes génériques `contact@`, hébergeurs mutualisés, favicons mmh3 par défaut, émetteurs TLS génériques) → chaque finding reçoit `shared_infrastructure` + `warning_reason` + tag `qual:shared_infra` dès `store_findings`.
- **Triage binaire strict** : `triage_service.py` (`pending` / `validated` / `rejected`, compat `untriaged`), routes `GET /api/vault/triage/queue|stats`, `POST /api/vault/triage/set|relation`, SSE `triage.item_queued` / `triage.item_resolved` / `triage.pipeline_done`, boutons ✓/✗ dans la carte Coffre. Validation → pivots autorisés + archivage forensique ; rejet → exclusion locale (`rejected_items`).
- **Pipeline réseau passif déterministe** sur domaine validé (`connectors/keyless_net.py::passive_network_pipeline`) : CT crt.sh avec circuit-breaker → certspotter, DoH (A/AAAA, TXT SPF/plages/prestataires + jetons SaaS, MX fournisseur), Wayback CDX + fichiers oubliés (`raw_extractor.filter_forgotten_files`) et diff d'identité institutionnelle (`diff_institutional_identity`, SIREN/SIRET Luhn), RIPEstat prefix-overview (ASN + warning), RDAP, registres légaux sans clé avec UA `xdptdr-osint-workbench/2.0`, dorks SearXNG en JSON local.
- **Corrélation par artefact** (`vault_correlator.py` §10.1) : arêtes bidirectionnelles `CORRELATED_BY_ARTIFACT` sur empreinte PGP (0.99), adresse crypto BTC/XMR/ETH (0.99), dHash avatar dH≤4 (0.95), favicon mmh3 non générique (0.90), `rel=me` bidirectionnel (0.92) ; darkweb : extraction ETH, `favicon_mmh3` (MurmurHash3 pur Python), vérification PGP sur keys.openpgp.org.
- **MCP validated-only** (§10.2) : `osint_search_vault` / `osint_get_tree` ne propagent par défaut que les preuves validées (stats globales conservées), bypass `include_unvalidated=true`.
- **Socmint zero_touch** (§7) : `signatures_lite.json` marqué `zero_touch: true`, URLs à risque (reset/OTP/mot de passe) formellement interdites, dhash64 + double hash d'avatar + histogramme horaire (fuseau estimé).

## Fiabilité & reprise (corrections UX)

- **Garde-fou HTTP global** : `do_GET/do_POST` → `http_router.handle_get_safe/handle_post_safe` — toute erreur de route renvoie un **JSON 500 propre** (jamais de connexion coupée qui « tue » la recherche en cours, ex. erreur darkweb).
- **Recherche tolérante aux erreurs** : chaque étape de `/api/investigate` est isolée (champ `errors` dans la réponse, résultats partiels conservés) et le **dossier est persisté dès le départ** — plus besoin de tout recommencer depuis le début après une erreur.
- **Refus persistés** : termes/domaines refusés (`rejected_items`) réappliqués à chaque relance (insert direct en `rejected`) ; la synchro auto de l'UI ne réintègre jamais un refus sans clic explicite.
- **Pause / reprise / arrêt** de l'Auto-Pivot (`/api/investigate/autopivot/pause|resume|stop`, boutons ⏸️/▶️/⏹️) ; le bouton d'arrêt affiche désormais « ⏹️ Aucune recherche active » quand rien ne tourne.
- **Dossier à la volée** : bouton **💾 Dossier** → `POST /api/investigations/save-now` (sauvegarde reprenable à tout moment).
- **Pastille « Stack x/N » profil-aware** : `STACK_PROFILE` exposé par `/api/health` ; en profil `light`, SpiderFoot/ArchiveBox arrêtés ne comptent plus comme une erreur (`Stack 1/1 (light)`).

## Démarrage rapide (1 seule commande)

```bash
./osint-stack.sh
```

Ce script unique installe les dépendances système (`podman`, `podman-compose`, `curl`), active `podman.socket`, détecte votre UID/SELinux, charge ou construit les 9 conteneurs et démarre toute la stack — avec **connexion automatique au tunnel VPN gratuit le plus performant (7 essais en cascade)** dès le démarrage.

> **Mise à jour après un `git pull`** : relancez simplement `./osint-stack.sh`. Les images locales dont les sources sont plus récentes que l'image sont **reconstruites automatiquement**, les conteneurs concernés **recréés sur la nouvelle image**, et le front-end modulaire (`containers/hub/index.html` + `containers/hub/static/`, orienté composants ≤ 500 lignes/fichier) est **monté en lecture seule** dans le conteneur hub — `app.py` relit `/` et `/static/*` à la volée (`Cache-Control: no-store`), donc l'UI affichée est toujours la dernière version du dépôt.

---

## Interfaces graphiques locales (`127.0.0.1` uniquement)

| Service | URL locale | Rôle |
| :--- | :--- | :--- |
| **🛰️ OSINT Command Center (Hub)** | **`http://127.0.0.1:8090`** | **Interface centrale modulaire (≤ 500 lignes/fichier)** : page **Investigation en 3 blocs** (1. Recherche + source/citation + Auto-Pivot 0–5 passes, 2. **Arbre Personnel** avec **Triage rapide par rareté** affichant le 1ᵉʳ résultat non validé par niveau + **Arbre Validé** & **Arbre Refusé**, 3. **Arbre Natif ordonné par rareté** paginé et filtrable), **Coffre & Archives** plein cadre (SQLite FTS5, arbre multi-axes, archives scellées HMAC-SHA256), Graphe & Timeline Canvas, SpiderFoot, Auto-VPN Sentinel, Clés API & passerelle MCP (`/api/mcp`). |
| **🛡️ Sentinel / Auto-VPN** | `http://127.0.0.1:3845` | Tunnel VPN gratuit auto-sélectionné (7 essais), nœuds Sentinel dVPN & Kill Switch `iptables` |
| **🕷️ SpiderFoot OSINT** | `http://127.0.0.1:5001` | Moteur OSINT automatisé (+200 modules et graphes relationnels) |
| **🔍 SearXNG** | `http://127.0.0.1:8080` | Métamoteur privé (70+ moteurs, Google Dorking & API JSON) |
| **📚 ArchiveBox** | `http://127.0.0.1:8000` | Archivage web communautaire hors-ligne (Readability + Wget) isolé dans le tunnel VPN |
| **🧑‍💻 socmint-worker** | `127.0.0.1:8091` *(interne)* | Recherche moderne de pseudos (*Maigret*) & e-mails (*Holehe*) — piloté par le Hub (`192m` RAM) |
| **📸 headless-renderer** | `127.0.0.1:8092` *(interne)* | Rendu JS/SPA & captures visuelles PNG (*Chromium headless*) — piloté par le Hub (`384m` RAM) |
| **🔬 doc-forensics** | `127.0.0.1:8093` *(interne)* | Extraction EXIF/GPS, texte PDF & OCR (*ExifTool + Poppler + Tesseract*) — piloté par le Hub (`128m` RAM) |
| **🕸️ darkweb-worker** | `127.0.0.1:8094` *(interne)* | Moteurs `.onion` 100 % sans clé (Ahmia/Torch/Haystak/Tor66 via Tor) + mini-crawler v3 — piloté par le Hub (`128m` RAM) |
| **🌐 netrecon-worker** | `127.0.0.1:8095` *(interne)* | `subfinder` + `httpx` (binaires Go statiques, sources passives keyless) — piloté par le Hub (`96m` RAM) |
| **🧅 osint-tor** | `127.0.0.1:9050` *(interne)* | Démon Tor SOCKS5h confiné `Tor-over-VPN` pour recherche & archivage `.onion` v3 (`96m` RAM, read-only) |
| **🐳 Portainer CE** | `http://127.0.0.1:9000` | Administration visuelle des 10 conteneurs, logs et ressources |

---

## Exporter / Importer par copier-coller

Toutes les données persistantes vivent dans ce dossier :
- `hub-data/` : coffre SQLite FTS5 + Graphe (`osint_vault.db`), clé HMAC (`vault_secret.key`), clés API (`api_keys.json`), dossiers (`investigations.json`) et pages archivées hors-ligne (`archives/<cible>/` avec `.html`, `.txt`, `.png`).
- `archivebox-data/` : base et snapshots ArchiveBox.
- `sentinel-data/` : configuration et clés locales Sentinel dVPN.
- `spiderfoot-data/` : base SQLite (`spiderfoot.db`), logs et cache SpiderFoot.
- `searxng-data/` : configuration `settings.yml` (JSON activé); `.secrets/searxng.env` contient le secret local généré pour SearXNG.
- `portainer-data/` : configuration Portainer CE.

```bash
# Mode standard (avec Internet à l'import)
./osint-stack.sh stop
# -> Copiez-collez le dossier, puis lancez ./osint-stack.sh

# Mode 100 % hors-ligne (inclut les 9 images conteneurs dans ./images/)
./osint-stack.sh export-images
./osint-stack.sh stop
# -> Copiez-collez le dossier, puis lancez ./osint-stack.sh
```

---

## Documentation complète

Retrouvez la documentation détaillée dans [`docs/`](docs/README.md) :
- [`docs/01_SOMMAIRE_FICHIERS_ET_DOSSIERS.md`](docs/01_SOMMAIRE_FICHIERS_ET_DOSSIERS.md) : inventaire exhaustif de tous les fichiers, dossiers, ports et volumes.
- [`docs/02_GUIDE_FORMATION_HUMAINS.md`](docs/02_GUIDE_FORMATION_HUMAINS.md) : guide pédagogique complet (méthodologie OSINT, classement auto, archives hors-ligne, OpSec, dépannage).
- [`docs/03_CONTEXTE_POUR_IA_DEVELOPPEMENT.md`](docs/03_CONTEXTE_POUR_IA_DEVELOPPEMENT.md) : spécification technique, invariants, contrats d'API et guide d'extension pour les IA de développement.
