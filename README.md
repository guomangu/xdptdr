# Stack OSINT locale : Hub central, Sentinel dVPN et services d’analyse

`compose.yml` déclare **12 services** : le profil `light` en démarre 9, et le profil `full` ajoute SpiderFoot, ArchiveBox et Portainer. Neuf images sont construites depuis les Containerfiles du projet; SearXNG, ArchiveBox et Portainer utilisent des images amont. Le Hub fournit l’interface et l’API, le coffre SQLite FTS5, les connecteurs d’analyse, les archives hors-ligne scellées HMAC-SHA256 v2 avec des états explicites pour les archives legacy v1, et une passerelle MCP.

---

## Mode « Zero-API-Key Out-of-the-Box » & profils de démarrage (amélioration autonome LOT 1–8)

La stack fonctionne **sans aucune clé API** : les collecteurs publics sans authentification s'exécutent toujours en priorité (Shodan InternetDB, crt.sh, Wayback CDX, RIPEstat, DNS-over-HTTPS, OTX public, moteurs `.onion` Ahmia/Torch/Haystak/Tor66 via Tor, signatures SOCMINT déclaratives, subfinder+httpx en sources passives). Les clés commerciales éventuelles (`github`, `virustotal`, `shodan`, `hunter`, `hibp`) ne servent que d'enrichissement **optionnel secondaire**.

- **Profil `light` (par défaut)** : cœur ultra-léger — `sentinel-dvpn`, `osint-hub`, `searxng`, `darkweb` (8094 interne), `socmint-worker` (8091), `headless-renderer` (8092), `doc-forensics` (8093), `osint-tor` (9050 SOCKS5 + 9051 ControlPort), `netrecon` (8095 interne). **Aucun port interne n'est publié sur l'hôte.**
- **Profil `full`** : `./osint-stack.sh up full` (ou `STACK_PROFILE=full`) ajoute les services lourds SpiderFoot (5001), ArchiveBox (8000) et Portainer (9000).
- **Cache réseau keyless** : `hub-data/keyless_cache.db` conserve les réponses JSON avec un TTL par source et une attribution par dossier. La requête normalisée n’est pas stockée comme clé : son identifiant est un HMAC calculé avec la clé locale. Le payload de réponse reste en clair dans SQLite, protégé par les permissions POSIX `0600` du fichier et de ses sidecars (`-wal`/`-shm`) ainsi que `0700` du dossier parent. Il n’y a pas de chiffrement au repos; la purge/expiration et la suppression du fichier ne garantissent pas l’effacement physique des blocs du support.
- **Rotation Tor NEWNYM** : `containers/hub/tor_control.py` pilote le ControlPort 9051 (`AUTHENTICATE ""` + `SIGNAL NEWNYM`, cooldown 10 s) et déclenche automatiquement une rotation sur HTTP 403/429, avec backoff exponentiel `min(30, 2^n + jitter)`.
- **Snapshots forensiques SingleFile** : `POST /api/archive/snapshot` capture une page en **HTML autonome compressé (gzip) + SHA-256** dans `hub-data/snapshots/`, analysée par `doc-forensics` et scellée **HMAC-SHA256** dans le Coffre.
- **Connecteurs auto-découverts** : `containers/hub/connectors/` (registre `registry.py`, bonus de priorité aux connecteurs zero-key), contrat JSON unifié `ConnectorResult` ingéré nativement par le Coffre et le bus SSE.

## Plan de contrôle total pour agent IA autonome (REST + SSE + MCP)

Le Hub est pilotable par un agent IA via une couche de services unifiée (`containers/hub/control_service.py`), exposée en REST, SSE et MCP avec des contrôles d’accès adaptés à chaque interface :

- **REST de contrôle** : `/api/v1/control/*` (dossiers, connecteurs, jobs suivis en SSE, coffre, pivots, corrélation, pilotage UI et état système) exige un token provisionné dans `X-Agent-Token` et le scope requis (`read_only`, `analyst`, `ui_pilot` ou `admin_opsec`). Les appels sont audités dans `hub-data/agent_audit.jsonl`; une suppression requiert aussi `human_confirmed=true`.
- **SSE** : événements `control.ui.*` (`11-events-init.js`) pilotent l'interface en direct (navigation, focus nœud, bannière, insight IA) avec acquittement `control.state.sync` ; `connector.*` et `job.*` suivent les collectes.
- **MCP** : `/api/mcp` expose 17 outils et 4 resources (`xdptdr://ui/state`, `xdptdr://investigations/active`, `xdptdr://vault/active/graph`, `xdptdr://system/health`). La découverte (`initialize`, `tools/list`, `resources/list`) exige une requête locale same-origin avec `Origin` ou `Referer`; `tools/call` et `resources/read` exigent toujours un `X-Agent-Token` et le scope du rôle. Les appels machines sans provenance doivent également fournir le token.

### Accès API et suppression des dossiers

Les routes historiques utilisées par l’interface vérifient que `Host` est autorisé et correspond à l’origine du `Origin` ou du `Referer`. Ces contrôles de provenance réduisent les risques de CSRF et de host rebinding, mais **ne prouvent pas l’identité de l’appelant** et ne remplacent pas une authentification. Les routes UI historiques n’exigent pas de compte utilisateur ni de `X-Agent-Token`; un processus ou utilisateur local peut appeler le port loopback et fournir des en-têtes acceptés. Compose publie par défaut le Hub sur `127.0.0.1:${HUB_PORT:-8090}` : cela réduit la portée réseau, sans isoler le service des autres processus de la machine. `HUB_ALLOWED_ORIGINS`, lorsqu’elle est définie, remplace la liste d’origines locale par la liste configurée; cette variable ne fait que choisir les origines de provenance acceptées et n’ajoute aucune authentification.

L’acquittement de l’état UI envoyé par le navigateur utilise `POST /api/ui/ack`. Cette route applique les gardes Host + Origin/Referer same-origin et les contrôles JSON/taille du corps avant de traiter la requête; elle n’exige pas de token agent. Le chemin destiné aux agents, `POST /api/v1/control/ui/ack`, reste protégé par un token portant le scope `ui_pilot`. Aucun token de contrôle n’est injecté ni exposé au navigateur. La route navigateur demeure un endpoint local sans preuve d’identité : les contrôles de provenance ne corrigent pas le risque général des autres routes UI historiques.

Le REST `/api/v1/control/*` exige un `X-Agent-Token` provisionné et le scope requis. Sur MCP, les actions (`tools/call`) et lectures de resource (`resources/read`) exigent toujours un token scoped; la découverte same-origin peut être autorisée à un navigateur qui fournit une origine locale, tandis que les clients sans `Origin`/`Referer` doivent présenter un token même pour les requêtes de protocole sans action. Les scopes sont `read_only` pour les lectures, `analyst` pour les dossiers/jobs/pivots, `ui_pilot` pour les commandes d’interface et `admin_opsec` pour les actions OPSEC et la rotation VPN/Tor. MCP les applique par outil; la gestion des tokens demande `admin_opsec`. Le premier token se crée hors bande dans le conteneur Hub, puis s’affiche une seule fois :

```bash
podman exec -it osint-hub python3 /opt/osint-hub/apikeys.py issue-token --name local-operator --scopes admin_opsec
```

Le token d’agent est affiché une seule fois à sa création; le Hub n’en conserve que le hash SHA-256. La liste complète des origines de provenance acceptées est déclarée dans `HUB_ALLOWED_ORIGINS` sous forme de liste séparée par des virgules; si elle est non vide, elle remplace les origines locales par défaut. Les mutations historiques exigent `Content-Type: application/json` et un corps limité à 2 Mio. Si le Hub est publié par un proxy ou rendu joignable depuis un réseau local, configurez une authentification au proxy ou une véritable authentification applicative avant tout déploiement de production; l’allowlist d’origine seule ne suffit pas. Dans le déploiement Compose par défaut, le port reste lié à loopback et aucune exposition LAN/Internet n’est affirmée. Pour les contrôles d’origine comme défense en profondeur contre CSRF, voir la [fiche OWASP CSRF](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html) (licence du projet : [CC BY-SA 4.0](https://github.com/OWASP/CheatSheetSeries/blob/master/LICENSE.md)); cette référence n’ajoute pas de code ni de garantie d’authentification au Hub. `osint-stack.sh` génère un secret local dans `.secrets/searxng.env` (répertoire `0700`, fichier `0600`); Compose l’injecte comme variable obligatoire `SEARXNG_SECRET`. Ne commitez pas ce fichier et conservez-le lors d’un transfert sécurisé. Les requêtes sortantes du Hub, de Renderer et de Forensics n’acceptent que HTTP(S) et refusent les destinations privées; Chromium applique la politique aux navigations et sous-ressources.

La suppression d’un dossier exige `human_confirmed: true`. Les fichiers et données possédés localement sont purgés; une archive du service ArchiveBox partagé est conservée lorsque son attribution ou son compteur de références ne peuvent pas être vérifiés. La réponse l’indique avec `complete: false`, `partial: true`, `retained_external_archives` et un avertissement. Le succès local ne signifie donc pas que l’archive distante a été effacée.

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
- **Pastille « Stack x/N » profil-aware** : `STACK_PROFILE` exposé par `/api/health` ; en profil `light`, les services du profil `full` arrêtés ne sont pas comptés comme des erreurs attendues.

## Démarrage rapide (1 seule commande)

```bash
./osint-stack.sh
```

Le script installe les dépendances système manquantes (`podman`, un fournisseur Compose compatible et `curl`), prépare le runtime local, puis charge ou construit les 9 services du profil `light`. Sentinel tente de démarrer le tunnel dVPN; la disponibilité d’un fournisseur VPN dépend du réseau et des nœuds disponibles.

Après `compose up -d`, `./osint-stack.sh` attend une réponse à `GET /` sur `127.0.0.1` avant d’afficher les URL. Ce chemin est le healthcheck HTTP du conteneur Hub : il confirme que l’interface HTTP répond, pas que les API du Hub, les fournisseurs externes ou le tunnel VPN sont prêts. Le délai maximal est de 120 secondes par défaut; vous pouvez le régler entre 1 et 900 secondes avec `HUB_READY_TIMEOUT_SECONDS`. L’intervalle de vérification vaut 2 secondes par défaut et peut être réglé entre 1 et 10 avec `HUB_READY_POLL_INTERVAL_SECONDS`. Par exemple :

```bash
HUB_READY_TIMEOUT_SECONDS=300 ./osint-stack.sh up
```

En cas d’expiration, les conteneurs restent démarrés pour faciliter le diagnostic; utilisez `./osint-stack.sh status` et `./osint-stack.sh logs osint-hub`. `up`, `update` et `restart` attendent tous la réponse du Hub avant d’afficher ses URL.

Pour lancer les 12 services, utilisez `./osint-stack.sh up full`. `./osint-stack.sh update` vérifie les sources locales, provisionne les images requises et recrée les services concernés. Ces commandes sont des opérations de déploiement : elles peuvent télécharger des images et démarrer les services.

> **Mise à jour après un `git pull`** : relancez `./osint-stack.sh`. Le script compare l’empreinte SHA-256 du contexte (chemins, types, contenus et modes) avec le label de l’image locale; une empreinte différente déclenche sa reconstruction et le renouvellement du conteneur concerné. Les assets du front (`containers/hub/index.html` et `static/`) sont aussi montés en lecture seule et servis à la demande. Les images amont et les bases OCI sont référencées avec un tag de version et un digest SHA-256; le fingerprint local ne remplace pas ces verrous.

## Entrées de build verrouillées

Les références amont sont vérifiables et immuables par digest OCI :

| Image | Référence vérifiée |
| :--- | :--- |
| SearXNG | `docker.io/searxng/searxng:2026.12.12-24d2ed53d@sha256:2c7656ab9a5f6d50783c9345174d126c070de859ac784045b603b90db7effcd0` |
| ArchiveBox | `docker.io/archivebox/archivebox:0.9.77@sha256:f63170551ec48d7aa087c71e2d093156dbf4b4ed8680e2f97f22483e3bc71e55` |
| Portainer CE | `docker.io/portainer/portainer-ce:2.45.5@sha256:5511b5ce4f5d40edc4cacb639e1e901cb13483caebbe921fd8b2818bfe556d6a` |
| Python 3.11 Bookworm | `docker.io/library/python:3.11.18-slim-bookworm@sha256:ef56ae98435cc40d8a27020b0b32a9941515acd5840f0fba34858bb34dd362d1` |
| Python 3.11 Alpine | `docker.io/library/python:3.11.18-alpine3.25@sha256:da9a76d02c65b0c36a747267b4fb1947b7809e36fb777451979671f624980db2` |
| Python 3.12 Bookworm | `docker.io/library/python:3.12.13-slim-bookworm@sha256:4766d8b510c428e595d74b9cc5bbb2fae8e26316fffb4adc89908d79aacd58a2` |
| Debian Bookworm slim | `docker.io/library/debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e` |
| Go 1.27.5 Bookworm | `docker.io/library/golang:1.27.5-bookworm@sha256:d4287285014a0f2664e06158c254c19ac707abbdc2120e66cf6a5b6b6d29ed8f` |
| Sentinel dVPN | `ghcr.io/sentinel-official/sentinel-dvpncli:v5.0.0@sha256:53c46ff4f99924307eb5618b5b56a74b7e6f69d3796ddea8ff66d5ae5ff99c6b` |

Les digests des bases OCI sont des références d’index multi-architecture. Les paquets Debian viennent du snapshot officiel `20261212T000000Z` et restent vérifiés par la signature APT. Les dépendances Python des services sont versionnées et verrouillées par hashes dans leurs `requirements.lock`.
SpiderFoot est fixé au commit `0f815a203afebf05c98b605dba5cf0475a0ee5fd`; ses outils de build `setuptools` et `wheel` sont eux aussi verrouillés et l’installation de son lock désactive le build isolation PEP 517. NetRecon conserve `go.mod`/`go.sum`, exécute `go mod verify` et installe en mode lecture seule. Sentinel utilise `containers/sentinel/apk.lock` avec version et SHA-256 par paquet et architecture; `apk` vérifie également les signatures des paquets.

Pour vérifier les tests synthétiques sans démarrer la stack : `python3 tests/run_ci.py`. Les neuf images locales ont été construites deux fois avec les mêmes entrées verrouillées et leurs manifests/couches concordent.
Les huit services autres que Sentinel ont été testés sur amd64; Sentinel a aussi été vérifié en arm64. La commande et les digests de ces builds sont consignés dans [`docs/03_CONTEXTE_POUR_IA_DEVELOPPEMENT.md`](docs/03_CONTEXTE_POUR_IA_DEVELOPPEMENT.md).
Ces digests sont ceux des manifests Docker produits par le build QA, pas des artefacts de release.

---

## Interfaces graphiques locales (`127.0.0.1` uniquement)

| Service | URL locale | Rôle |
| :--- | :--- | :--- |
| **🛰️ OSINT Command Center (Hub)** | **`http://127.0.0.1:8090`** | **Interface centrale modulaire (≤ 500 lignes/fichier)** : page **Investigation en 3 blocs** (1. Recherche + source/citation + Auto-Pivot 0–5 passes, 2. **Arbre Personnel** avec **Triage rapide par rareté** affichant le 1ᵉʳ résultat non validé par niveau + **Arbre Validé** & **Arbre Refusé**, 3. **Arbre Natif ordonné par rareté** paginé et filtrable), **Coffre & Archives** plein cadre (SQLite FTS5, arbre multi-axes, archives v2 scellées HMAC-SHA256 et vérification legacy explicitée), Graphe & Timeline Canvas, SpiderFoot, Auto-VPN Sentinel, Clés API & passerelle MCP (`/api/mcp`). |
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
| **🐳 Portainer CE** | `http://127.0.0.1:9000` | Administration visuelle des conteneurs (profil `full`) |

> **Frontière d’accès ArchiveBox (profil `full`).** Le Compose standard publie son port hôte uniquement sur `127.0.0.1:${ARCHIVEBOX_PORT:-8000}` via `sentinel-dvpn`. Cette liaison loopback n’ajoute pas d’authentification applicative : avec `PUBLIC_INDEX=True`, `PUBLIC_SNAPSHOTS=True` (alias historique de visibilité) et `PUBLIC_ADD_VIEW=True`, l’index, le contenu des snapshots dont la permission effective est publique et le formulaire d’ajout sont accessibles sans connexion depuis ce port local ([ArchiveBox 0.9.77, options d’accès](https://docs.archivebox.io/v0.9.77/Configuration.html)). Le Hub utilise `PUBLIC_ADD_VIEW` : il fait un `GET /add/` pour lire le jeton CSRF, puis un `POST /add/` pour soumettre l’URL (`containers/hub/vault_timeline.py`). Tout utilisateur ou processus ayant accès à l’hôte peut donc appeler ces vues anonymement. Le mapping Compose standard ne publie pas ce port sur l’adresse LAN; il ne permet pas de conclure à une exposition LAN ou Internet, ni à la configuration effective d’une instance en cours. Les permissions ArchiveBox peuvent être remplacées par une permission `PERMISSIONS` ou par des réglages persistés au niveau crawl/snapshot; ces overrides et les accès runtime n’ont pas été vérifiés.


> **Sorties réseau des captures ArchiveBox (profil `full`).** Le Compose standard limite les plugins à `wget`, `readability` et `title` (avec leurs dépendances requises), vide `NO_PROXY/no_proxy` et route Wget ainsi que Chromium vers le filtre du Hub sur `127.0.0.1:8096`. Chromium reçoit aussi `--proxy-bypass-list=<-loopback>` pour retirer ses contournements implicites de loopback. Ce port n’est pas publié sur l’hôte; ArchiveBox ne démarre qu’après le healthcheck du Hub, qui ouvre son interface après le bind du filtre. Le filtre vérifie et épingle les destinations publiques lors de la connexion, y compris les nouvelles cibles de redirection. Cette garantie concerne les fetchers du Compose standard; les overrides ArchiveBox persistés ou propres à un crawl et le comportement de l’instance exécutée n’ont pas été inspectés. L’audit garde donc le constat SSRF P1 #2 au statut partiel.

---

## Données persistées et chiffrement au repos

Les répertoires ci-dessous sont des stockages persistants déclarés par Compose. Le relevé détaillé des fichiers, de leur sensibilité et des limites d’effacement est dans [la section Phase 6 de la documentation sécurité](docs/05_INFRASTRUCTURE_SECURITE_MICROSERVICES_ET_INTEGRITE.md#2quater-inventaire-du-stockage-persistant-et-chiffrement-au-repos-phase-6). En l’état, les permissions `0600`/`0700` restreignent l’accès local, mais **ne chiffrent pas** les données sur le support. Les sceaux HMAC vérifient l’intégrité; ils ne masquent pas le contenu.

- `hub-data/` : base du Coffre et sidecars SQLite, cache keyless et sidecars, clés/secrets, index des dossiers, journaux de contrôle, chaînes de garde, archives HTML/TXT/PNG et snapshots gzip. Ces fichiers peuvent contenir des recherches, coordonnées, identifiants, clés API ou pages complètes.
- `archivebox-data/` : base et contenu ArchiveBox stockés localement. Les archives d’un ArchiveBox distant ou partagé ont leur propre politique de stockage; le Hub ne garantit ni leur chiffrement ni leur suppression sans preuve d’ownership/références.
- `sentinel-data/` : état persistant du client Sentinel dVPN.
- `spiderfoot-data/` : base SQLite, logs et cache SpiderFoot.
- `searxng-data/` : configuration SearXNG. Le contenu runtime de ce répertoire n’est pas inspecté ici.
- `portainer-data/` : état et configuration Portainer CE.
- `.secrets/searxng.env` : secret local Compose, distinct des volumes applicatifs mais pas chiffré par ce projet.

La phase d’évaluation compare SQLCipher pour les bases SQLite avec un stockage chiffré transparent de type FUSE pour un volume complet. **Cette documentation ne signifie pas qu’un chiffrement au repos est déjà activé**; consultez l’état de la Phase 6 avant une migration. Aucun chemin de données runtime ne doit être migré automatiquement sans sauvegarde vérifiée et procédure de reprise.

## Exporter / Importer par copier-coller

Pour une sauvegarde cohérente, arrêtez la stack avant de copier les volumes persistants ci-dessus. En mode `WAL`, conservez la base SQLite avec ses sidecars (`-wal`, `-shm`, et éventuellement `-journal`) ou arrêtez proprement tous les clients avant de ne copier que la base; ne supprimez pas les sidecars à la main. Le fichier secret utilisé pour ouvrir un futur volume chiffré, s’il est configuré, doit être sauvegardé séparément et protégé. Une sauvegarde perdue ou une clé perdue peut rendre la récupération impossible.

```bash
# Mode standard (avec Internet à l'import)
./osint-stack.sh stop
# -> Copiez-collez le dossier, puis lancez ./osint-stack.sh

# Export hors-ligne : exporter les images présentes localement dans ./images/.
# Pour disposer des 12 images, provisionnez d’abord le profil full.
./osint-stack.sh up full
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
- [`docs/04_MOTEUR_TAXONOMIE_ARBRE_ET_SCORING.md`](docs/04_MOTEUR_TAXONOMIE_ARBRE_ET_SCORING.md) : taxonomie, scoring et construction des arbres.
- [`docs/05_INFRASTRUCTURE_SECURITE_MICROSERVICES_ET_INTEGRITE.md`](docs/05_INFRASTRUCTURE_SECURITE_MICROSERVICES_ET_INTEGRITE.md) : déploiement Podman, contrôles d’accès et intégrité des archives.

## Tests et commandes de contrôle

La commande reproductible de CI est :

```bash
python3 tests/run_ci.py
```

Elle exécute une allowlist de tests synthétiques avec résolution et connexions réseau limitées au loopback, et les bases SQLite limitées à un répertoire temporaire. Le test Chromium optionnel utilise un conteneur `--network=none`. Le runner ne requiert pas de dépendance Python externe. En local, Node.js peut être absent (le smoke test JavaScript est alors ignoré) et Podman reste optionnel (le smoke test conteneurisé est ignoré). La CI installe Node.js **22.24.0** et exécute les contrôles JavaScript; le test Chromium est exécuté si Podman est disponible. La découverte globale `python3 -m unittest discover` n’est pas le parcours CI : certains tests historiques restent hors allowlist jusqu’à revue de leurs fixtures.
