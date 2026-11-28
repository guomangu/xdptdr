# Stack OSINT Isolée & Portable : Hub Central (8090) + Auto-VPN/Sentinel + SpiderFoot + SearXNG + ArchiveBox + 4 Micro-Services (dont Tor-over-VPN) + Portainer

Ce dossier contient **l'intégralité de la plateforme OSINT V2** (**10 conteneurs** en symbiose : 6 services cœur + 4 micro-services légers `socmint-worker`, `headless-renderer`, `doc-forensics`, `osint-tor`, connecteurs Deep Web sans clé API, moteur Chrono-OSINT, coffre SQLite FTS5 + Graphe relationnel, archives scellées HMAC-SHA256 et passerelle MCP 7 outils). Il est **exportable et importable à la volée** par simple copier-coller sur n'importe quelle machine Linux.

---

## Démarrage rapide (1 seule commande)

```bash
./osint-stack.sh
```

Ce script unique installe les dépendances système (`podman`, `podman-compose`, `curl`), active `podman.socket`, détecte votre UID/SELinux, charge ou construit les 9 conteneurs et démarre toute la stack — avec **connexion automatique au tunnel VPN gratuit le plus performant (7 essais en cascade)** dès le démarrage.

> **Mise à jour après un `git pull`** : relancez simplement `./osint-stack.sh`. Les images locales dont les sources sont plus récentes que l'image sont **reconstruites automatiquement**, les conteneurs concernés **recréés sur la nouvelle image** (une image locale n'est pas un volume : supprimer conteneur/volumes ne suffit pas, le script le fait tout seul), et le front-end `containers/hub/index.html` est **monté en lecture seule** dans le conteneur hub — `app.py` le relit à chaque `GET /` (servi avec `Cache-Control: no-store`), donc l'UI affichée est toujours la dernière version du dépôt.

---

## Interfaces graphiques locales (`127.0.0.1` uniquement)

| Service | URL locale | Rôle |
| :--- | :--- | :--- |
| **🛰️ OSINT Command Center (Hub)** | **`http://127.0.0.1:8090`** | **Interface centrale unique** : pilote Auto-VPN/Sentinel, lance SearXNG/Dorks + SpiderFoot + Web-Check + SOCMINT + Forensics, Graphe relationnel & Timeline Canvas pur, Corrélations critiques, Auto-Pivot (+1), Coffre FTS5, archives scellées HMAC-SHA256, Clés API & passerelle MCP (`/api/mcp`), **page « Investigation » unique** (ex-Flux + ex-Recherche fusionnées : barre de recherche + autocomplétion, informations recherchées/rejetées séparées, 1 recherche max à la fois toujours affichée, résultats en cartes par source ordonnées par combinaisons d'informations validées, termes corrélés/restants à valider ou rejeter, rareté des informations, pivot sur une seule information, type modifiable au clic, Auto-Pivot automatique) et boucle de décision des termes (`term_index` : « 68 000 » → Colmar, Haut-Rhin) |
| **🛡️ Sentinel / Auto-VPN** | `http://127.0.0.1:3845` | Tunnel VPN gratuit auto-sélectionné (7 essais), nœuds Sentinel dVPN & Kill Switch `iptables` |
| **🕷️ SpiderFoot OSINT** | `http://127.0.0.1:5001` | Moteur OSINT automatisé (+200 modules et graphes relationnels) |
| **🔍 SearXNG** | `http://127.0.0.1:8080` | Métamoteur privé (70+ moteurs, Google Dorking & API JSON) |
| **📚 ArchiveBox** | `http://127.0.0.1:8000` | Archivage web communautaire hors-ligne (Readability + Wget) isolé dans le tunnel VPN |
| **🧑‍💻 socmint-worker** | `127.0.0.1:8091` *(interne)* | Recherche moderne de pseudos (*Maigret*) & e-mails (*Holehe*) — piloté par le Hub (`192m` RAM) |
| **📸 headless-renderer** | `127.0.0.1:8092` *(interne)* | Rendu JS/SPA & captures visuelles PNG (*Chromium headless*) — piloté par le Hub (`384m` RAM) |
| **🔬 doc-forensics** | `127.0.0.1:8093` *(interne)* | Extraction EXIF/GPS, texte PDF & OCR (*ExifTool + Poppler + Tesseract*) — piloté par le Hub (`128m` RAM) |
| **🧅 osint-tor** | `127.0.0.1:9050` *(interne)* | Démon Tor SOCKS5h confiné `Tor-over-VPN` pour recherche & archivage `.onion` v3 (`96m` RAM, read-only) |
| **🐳 Portainer CE** | `http://127.0.0.1:9000` | Administration visuelle des 10 conteneurs, logs et ressources |

---

## Exporter / Importer par copier-coller

Toutes les données persistantes vivent dans ce dossier :
- `hub-data/` : coffre SQLite FTS5 + Graphe (`osint_vault.db`), clé HMAC (`vault_secret.key`), clés API (`api_keys.json`), dossiers (`investigations.json`) et pages archivées hors-ligne (`archives/<cible>/` avec `.html`, `.txt`, `.png`).
- `archivebox-data/` : base et snapshots ArchiveBox.
- `sentinel-data/` : configuration et clés locales Sentinel dVPN.
- `spiderfoot-data/` : base SQLite (`spiderfoot.db`), logs et cache SpiderFoot.
- `searxng-data/` : configuration `settings.yml` (JSON activé, clé secrète auto-générée).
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
