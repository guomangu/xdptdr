# 01 — Sommaire Exhaustif des Fichiers et Dossiers

Ce document recense **l'intégralité des fichiers et répertoires** de la plateforme OSINT isolée (9 conteneurs en symbiose : 6 services cœur + 3 micro-conteneurs légers), leur rôle exact, leur statut (source statique vs données générées au runtime) et la cartographie complète des ports, réseaux et volumes.

---

## 1. Arborescence complète du projet

```text
osint/
├── README.md                                                     # Guide rapide (1 commande, URLs, export/import)
├── documentation_architecture_osint_spiderfoot_sentinel_dvpn.md  # Document d'architecture fondateur
├── osint-stack.sh                                                # Script maître unique (dépendances, build, run, export-images, check-ip)
├── compose.yml                                                   # Orchestration Podman/Docker Compose des 6 services
├── sentinel-entrypoint.sh                                        # Entrée Sentinel : portefeuille + Kill Switch iptables + Web UI / Auto-VPN
├── .env.example                                                  # Modèle des variables d'environnement
├── .env                                                          # [Généré] Variables dynamiques adaptées à l'hôte (UID, SELinux, ports)
├── .gitignore                                                    # Fichiers exclus de Git (.env)
│
├── docs/                                                         # Documentation globale approfondie
│   ├── README.md                                                 # Index du dossier documentation
│   ├── 01_SOMMAIRE_FICHIERS_ET_DOSSIERS.md                       # Ce fichier (inventaire complet & cartographie)
│   ├── 02_GUIDE_FORMATION_HUMAINS.md                             # Manuel pédagogique & formation opérateur OSINT
│   └── 03_CONTEXTE_POUR_IA_DEVELOPPEMENT.md                      # Spécification technique pour IA de développement
│
├── containers/                                                   # Définitions locales des images personnalisées
│   ├── hub/                                                      # Service osint-hub (Interface centrale :8090)
│   │   ├── Containerfile                                         # Image Python 3.11 Alpine (zéro dépendance pip)
│   │   ├── app.py                                                # Serveur HTTP/API pont + Auto-Pivot + MCP + orchestration micro-services
│   │   ├── vault.py                                              # Coffre SQLite FTS5, Graphe relationnel, Corrélations critiques & Scellement HMAC-SHA256
│   │   ├── webcheck.py                                           # Audit passif instantané (TLS/SAN, HTTP headers, techs, analytics, robots.txt)
│   │   ├── apikeys.py                                            # Coffre de clés API (api_keys.json 0600) + synchro SpiderFoot
│   │   ├── mcp_server.py                                         # Passerelle JSON-RPC 2.0 Model Context Protocol (/api/mcp)
│   │   └── index.html                                            # Interface Web centrale (7 onglets dont Graphe & Timeline Canvas pur)
│   ├── socmint/                                                  # Micro-service socmint-worker (:8091 interne, 192m RAM)
│   │   ├── Containerfile                                         # Python 3.11 Slim + Maigret + Holehe
│   │   └── worker.py                                             # API interne /lookup/username & /lookup/email
│   ├── renderer/                                                 # Micro-service headless-renderer (:8092 interne, 384m RAM)
│   │   ├── Containerfile                                         # Python 3.11 Slim + Chromium headless (sans Playwright/Node)
│   │   └── renderer.py                                           # API interne /render (DOM JS/SPA + capture PNG)
│   ├── forensics/                                                # Micro-service doc-forensics (:8093 interne, 128m RAM)
│   │   ├── Containerfile                                         # Alpine 3.20 + ExifTool + Poppler + Tesseract OCR (fra/eng)
│   │   └── forensics.py                                          # API interne /inspect (EXIF/GPS + texte PDF/OCR + entités)
│   ├── sentinel/                                                 # Service sentinel-dvpn (Passerelle VPN + Auto-VPN + Kill Switch :3845)
│   │   ├── Containerfile                                         # Basé sur ghcr.io/sentinel-official/sentinel-dvpncli:latest + curl + python3
│   │   └── webui.py                                              # API & Web UI : Auto-VPN gratuit (7 essais), dvpncli, OpenVPN & iptables
│   └── spiderfoot/                                               # Service spiderfoot (Moteur OSINT :5001)
│       └── Containerfile                                         # Build depuis https://github.com/smicallef/spiderfoot.git (Python 3.11 Slim)
│
├── hub-data/                                                     # [Persistant] Coffre central du Hub (:8090)
│   ├── .gitkeep                                                  # Maintient le dossier lors des copies
│   ├── osint_vault.db                                            # [Généré] Base SQLite + FTS5 + table relations (graphe & timeline)
│   ├── vault_secret.key                                          # [Généré] Clé secrète HMAC-SHA256 32 octets (permissions 0600)
│   ├── api_keys.json                                             # [Généré] Clés API OSINT chiffrées/protégées (permissions 0600)
│   ├── investigations.json                                       # [Généré] Historique structuré des dossiers & notes d'analyste
│   └── archives/                                                 # [Généré] Pages web capturées hors-ligne, rangées par cible
│       └── <cible_slug>/
│           ├── <id>.html                                         # Capture HTML brute horodatée
│           ├── <id>.png                                          # [Optionnel] Capture visuelle PNG via headless-renderer
│           └── <id>.txt                                          # Texte propre lisible hors-ligne + bloc d'intégrité HMAC-SHA256
│
├── archivebox-data/                                              # [Persistant] Données communautaires ArchiveBox (:8000)
│   ├── .gitkeep                                                  # Maintient le dossier lors des copies
│   └── (index.sqlite3, archive/...)                              # [Généré] Snapshots Readability / Wget & base ArchiveBox
│
├── sentinel-data/                                                # [Persistant] Données Sentinel dVPN (:3845)
│   ├── .gitkeep                                                  # Maintient le dossier lors des copies
│   └── (config.toml, keyring-file/...)                           # [Généré] Configuration et clés locales Sentinel
│
├── spiderfoot-data/                                              # [Persistant] Données SpiderFoot (:5001)
│   ├── .gitkeep                                                  # Maintient le dossier lors des copies
│   ├── spiderfoot.db (+ -shm / -wal)                             # [Généré] Base SQLite des scans, événements et corrélations
│   ├── log/                                                      # [Généré] Journaux debug & error de SpiderFoot
│   └── cache/                                                    # [Généré] Cache interne des modules SpiderFoot
│
├── searxng-data/                                                 # [Persistant] Configuration SearXNG (:8080)
│   └── settings.yml                                              # Configuration OSINT (JSON actif, limiter off, image_proxy on, clé auto)
│
├── portainer-data/                                               # [Persistant] Données Portainer CE (:9000)
│   ├── .gitkeep                                                  # Maintient le dossier lors des copies
│   └── (portainer.db, certs/, tls/...)                           # [Généré] Comptes admin & configuration Portainer
│
└── images/                                                       # [Optionnel] Cache d'export d'images .tar pour portabilité 100 % hors-ligne
    ├── .gitkeep                                                  # Maintient le dossier lors des copies
    └── (*.tar)                                                   # [Généré par ./osint-stack.sh export-images]
```

---

## 2. Rôle détaillé de chaque composant & symbiose

### `osint-stack.sh`
Script maître unique rendant le dossier 100 % portable :
- Résout dynamiquement `SCRIPT_DIR` (aucun chemin en dur).
- Installe les dépendances hôtes (`podman`, `podman-compose`, `curl`) sur Fedora/Ultramarine (`dnf`), Debian/Ubuntu (`apt-get`), Arch (`pacman`) ou openSUSE (`zypper`).
- Active `podman.socket` pour Portainer CE et vérifie `/dev/net/tun`.
- Génère automatiquement `.env` (UID, socket, labels SELinux `:Z` si actif) et injecte une `secret_key` aléatoire dans `searxng-data/settings.yml` au premier lancement.
- Charge `./images/*.tar` si présent (mode hors-ligne), sinon télécharge/construit les 6 images et démarre la stack.

### `containers/sentinel/webui.py` & `sentinel-entrypoint.sh`
Passerelle réseau unique du Pod OSINT :
- Applique le **Kill Switch `iptables`** (`OUTPUT DROP` hors loopback, tunnels `wg+`/`awg+`/`tun+`/`hyst+`, réseaux privés locaux et IPs résolues des RPC Sentinel / annuaire VPN Gate).
- **Auto-VPN gratuit (7 essais en cascade)** : interroge VPN Gate (gzip + cache 10 min), classe les tunnels gratuits par score composite **débit (Mbps) / latence (ms) / fiabilité**, ouvre une règle `iptables` chirurgicale pour chaque candidat du Top 7, monte OpenVPN, vérifie l'interface `tun0` + l'IP publique réelle, et bascule automatiquement en cas d'échec.
- Expose aussi l'interface de pilotage Sentinel `dvpncli` (`query nodes --page.limit`, `connect`, `keys`).

### `containers/hub/vault.py` & `containers/hub/app.py` & `containers/hub/index.html`
Cerveau central de la plateforme (`http://127.0.0.1:8090`) :
- **Orchestration unifiée** : lance simultanément SearXNG (avec préréglages d'OSINT Dorks) et SpiderFoot (auto-guillemets pour noms/pseudos, gestion exacte des profils `all`/`Passive`/`Footprint`/`Investigate`, repli automatique).
- **Console temps réel résiliente** : affiche les 10 dernières actions en lignes de commande (`$ ...`) directement dans la div d'investigation avec bouton **Arrêter le scan**, durée écoulée et tolérance aux erreurs réseau.
- **Classement automatique OSINT** : trie chaque découverte SearXNG et SpiderFoot dans 6 catégories (`identity`, `contact`, `infra`, `document`, `leak`, `web`) avec tags automatiques et déduplication SHA-256.
- **Archivage hors-ligne ordonné** : capture les pages web trouvées via le tunnel VPN (HTML + texte propre + SHA-256 + IP VPN), les stocke dans `hub-data/archives/<cible>/`, les indexe en **SQLite FTS5** et les transmet automatiquement à **ArchiveBox (`:8000`)**.

---

## 3. Cartographie des 9 services, ports et volumes

| Service Compose | Conteneur | Port (`127.0.0.1`) | Mode réseau | Limite RAM | Volumes montés |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `osint-hub` | `osint-hub` | `:8090` *(via sentinel-dvpn)* | `service:sentinel-dvpn` | `128m` | `./hub-data` → `/data` |
| `sentinel-dvpn` | `sentinel-dvpn` | `:3845` *(+ relais 8090, 5001, 8080, 8000)* | Bridge + Kill Switch + `label=disable` | — | `./sentinel-data` → `/root/.sentinelcli`<br>`./sentinel-entrypoint.sh` → `/entrypoint.sh` |
| `spiderfoot` | `spiderfoot-osint` | `:5001` *(via sentinel-dvpn)* | `service:sentinel-dvpn` | — | `./spiderfoot-data` → `/var/lib/spiderfoot` |
| `searxng` | `searxng-osint` | `:8080` *(via sentinel-dvpn)* | `service:sentinel-dvpn` | — | `./searxng-data` → `/etc/searxng` |
| `archivebox` | `archivebox-osint` | `:8000` *(via sentinel-dvpn)* | `service:sentinel-dvpn` | — | `./archivebox-data` → `/data` |
| `socmint-worker` | `osint-socmint` | `:8091` *(interne uniquement)* | `service:sentinel-dvpn` | `192m` | `tmpfs:/tmp` (stateless) |
| `headless-renderer` | `osint-renderer` | `:8092` *(interne uniquement)* | `service:sentinel-dvpn` | `384m` | `tmpfs:/tmp` (stateless, `shm_size: 256m`) |
| `doc-forensics` | `osint-forensics` | `:8093` *(interne uniquement)* | `service:sentinel-dvpn` | `128m` | `tmpfs:/tmp` (stateless) |
| `portainer` | `osint-portainer` | `:9000` | Bridge local + `label=disable` | — | `${CONTAINER_SOCK}` → `/var/run/docker.sock`<br>`./portainer-data` → `/data` |
