# 03 — Contexte Technique pour les IA de Développement (LLM / Agents)

Spécification technique de référence pour comprendre, maintenir, déboguer et étendre cette plateforme OSINT (9 conteneurs Podman *rootless*) sans casser aucun invariant.

---

## 1. Architecture système & topologie réseau

- **9 conteneurs** orchestrés par `compose.yml` et `osint-stack.sh` :
  1. `sentinel-dvpn` (`localhost/osint-sentinel-dvpn:local`) — Passerelle réseau unique du Pod, `cap_add: [NET_ADMIN, SYS_MODULE]`, `security_opt: [label=disable]` (requis pour `/dev/net/tun` sous Fedora/SELinux), `/dev/net/tun`, Kill Switch `iptables`, Auto-VPN gratuit OpenVPN (7 essais) + `dvpncli`, Web UI/API sur `:3845`.
  2. `spiderfoot-osint` (`localhost/osint-spiderfoot:local`) — `network_mode: "service:sentinel-dvpn"`, Web UI/API sur `:5001`.
  3. `searxng-osint` (`docker.io/searxng/searxng:latest`) — `network_mode: "service:sentinel-dvpn"`, Web UI + API JSON sur `:8080`.
  4. `archivebox-osint` (`docker.io/archivebox/archivebox:latest`) — `network_mode: "service:sentinel-dvpn"`, Web UI + archivage communautaire (Readability/Wget/SQLite) sur `:8000`.
  5. `osint-hub` (`localhost/osint-hub:local`, `mem_limit: 128m`) — `network_mode: "service:sentinel-dvpn"`, interface centrale + API pont + coffre SQLite FTS5 WAL + Graphe relationnel + Web-Check + Auto-Pivot + scellement HMAC-SHA256 + gestionnaire Clés API + passerelle MCP JSON-RPC 2.0 sur `:8090`.
  6. `osint-socmint` (`localhost/osint-socmint:local`, `mem_limit: 192m`) — `network_mode: "service:sentinel-dvpn"`, API interne `127.0.0.1:8091` (*Maigret* + *Holehe*, stateless `tmpfs:/tmp`).
  7. `osint-renderer` (`localhost/osint-renderer:local`, `mem_limit: 384m`, `shm_size: 256m`) — `network_mode: "service:sentinel-dvpn"`, API interne `127.0.0.1:8092` (*Chromium headless* à la demande DOM + PNG, stateless `tmpfs:/tmp`).
  8. `osint-forensics` (`localhost/osint-forensics:local`, `mem_limit: 128m`) — `network_mode: "service:sentinel-dvpn"`, API interne `127.0.0.1:8093` (Alpine 3.20 + *ExifTool* + *Poppler* + *Tesseract OCR fra/eng*, stateless `tmpfs:/tmp`).
  9. `osint-portainer` (`docker.io/portainer/portainer-ce:latest`) — Bridge local, `security_opt: [label=disable]`, socket `${CONTAINER_SOCK}:/var/run/docker.sock`, Web UI sur `:9000`.
- **Règle réseau fondamentale** :
  - Tous les services en `network_mode: "service:sentinel-dvpn"` communiquent entre eux **en loopback sur `127.0.0.1`** (`3845`, `5001`, `8080`, `8000`, `8090`, et ports internes `8091`, `8092`, `8093`).
  - Seuls les ports opérateur (`8090`, `3845`, `5001`, `8080`, `8000`) sont publiés dans `services.sentinel-dvpn.ports` (liés à `127.0.0.1`). Les micro-services `8091–8093` restent strictement internes.
  - Les variables `HTTP_PROXY`, `HTTPS_PROXY`, `http_proxy`, `https_proxy`, `ALL_PROXY`, `all_proxy` sont explicitement vidées dans `compose.yml`. En complément, tous les clients HTTP Python utilisent `urllib.request.build_opener(urllib.request.ProxyHandler({}))`.

---

## 2. Invariants critiques (NE JAMAIS CASSER)

1. **Portabilité totale par copier-coller** :
   - Zéro chemin absolu codé en dur dans les fichiers sources.
   - `osint-stack.sh` régénère `.env` (`CONTAINER_SOCK`, `VOLUME_LABEL`, `VOLUME_LABEL_COMMA`) selon l'UID et SELinux de la machine courante tout en préservant les ports personnalisés.
   - Toutes les données persistantes vivent dans `hub-data/`, `archivebox-data/`, `sentinel-data/`, `spiderfoot-data/`, `searxng-data/`, `portainer-data/`.
2. **Zéro dépendance pip pour `osint-hub` et `sentinel-dvpn` Web UI** :
   - `containers/hub/app.py`, `containers/hub/vault.py` et `containers/sentinel/webui.py` n'utilisent que la bibliothèque standard Python 3 (`http.server`, `sqlite3` FTS5, `hashlib`, `html.parser`, `urllib`, `subprocess`, `threading`, `csv`, `gzip`, `base64`, `signal`).
3. **Arrêt propre `SIGTERM`** :
   - `webui.py` et `app.py` interceptent `SIGTERM`/`SIGINT` pour quitter immédiatement (évite le délai de 10s avant `SIGKILL` sous Podman). `webui.py` coupe aussi proprement les processus VPN (`disconnect_vpn()`) avant de quitter.
4. **Spécificités amont vérifiées (ne pas régresser)** :
   - **SpiderFoot 4.0 (`/startscan`)** : envoyer `Accept: application/json` pour recevoir du JSON (sinon page HTML) ; le profil `all` doit être en **minuscules** (`"all"`), tandis que `"Passive"`, `"Footprint"`, `"Investigate"` prennent une **majuscule** ; les noms/pseudos nécessitent des guillemets doubles (`"Jean Dupont"`) ; `/scanstatus` retourne `[id, name, created, started, ended, status_str, correlations_dict]` (index `5` = statut !).
   - **Sentinel CLI (`dvpncli`)** : flags réels `--keyring.backend file` (avec un point), `--page.limit`, `--status active`, `--rpc.addrs`, `--output-format json`.
   - **OpenVPN 2.7 + OpenSSL 3.5 (VPN Gate)** : nécessite `--data-ciphers AES-256-GCM:AES-128-GCM:AES-128-CBC:AES-256-CBC:CHACHA20-POLY1305 --data-ciphers-fallback AES-128-CBC --tls-cipher DEFAULT:@SECLEVEL=0`, suppression des directives obsolètes `comp-lzo`/`compress`, et `security_opt: [label=disable]` sur `sentinel-dvpn` pour `/dev/net/tun` sous SELinux.
   - **Images vérifiées** : `ghcr.io/sentinel-official/sentinel-dvpncli:latest`, `docker.io/searxng/searxng:latest`, `docker.io/archivebox/archivebox:latest`, `docker.io/portainer/portainer-ce:latest`, `docker.io/library/python:3.11-slim-bookworm` (SpiderFoot), `docker.io/library/python:3.11-alpine` (Hub).

---

## 3. Contrats d'API complets

### A. Hub Central (`containers/hub/app.py` + `vault.py` + `webcheck.py` + `apikeys.py` + `mcp_server.py` — `127.0.0.1:8090`)

| Méthode | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/` | Sert `containers/hub/index.html` |
| `GET` | `/api/health` | État des 9 services (`sentinel`, `spiderfoot`, `searxng`, `archivebox`, `socmint`, `renderer`, `forensics`), ports, stats du coffre (`findings`, `archives`, `relations`, `by_category`) et tunnel actif |
| `GET` | `/api/activity` | Journal d'activité unifié en temps réel des workers du Hub (50 derniers événements) |
| `POST` | `/api/investigate` | Orchestre SearXNG + classement SQLite FTS5 + triplets graphe + Web-Check (si domaine) + SOCMINT (si pseudo/e-mail) + GitHub API + auto-archive Top 5 + auto-forensics Top 3 PDF + scan SpiderFoot.<br>Body : `{target, name?, run_searxng?, run_spiderfoot?, auto_archive?, auto_forensics?, dork_preset?, categories?, sf_usecase?}` |
| `POST` | `/api/investigate/autopivot` | Lance un auto-pivot récursif borné en arrière-plan : `{inv_id, max_pivots?: 5, min_confidence?: 0.85}` |
| `GET` | `/api/investigate/autopivot/status?inv_id=` | Progression et résultats de l'auto-pivot |
| `POST` | `/api/webcheck` | Audit passif instantané TLS/SAN, HTTP headers, technologies, analytics IDs, `robots.txt` & `security.txt` : `{url, inv_id?, target?}` |
| `POST` | `/api/socmint/lookup` | Appel direct `socmint-worker` (`:8091` Maigret / Holehe) + injection Coffre : `{target, mode?: "auto"\|"username"\|"email", inv_id?}` |
| `POST` | `/api/forensics/inspect` | Appel `doc-forensics` (`:8093` ExifTool + Poppler + Tesseract OCR) + indexation FTS5/Graphe : `{url, inv_id?, target?}` |
| `GET` | `/api/vault/search?q=&category=&inv_id=` | Recherche plein-texte FTS5 (avec fallback LIKE) et filtrage par catégorie + corrélations critiques |
| `GET` | `/api/vault/graph?inv_id=` | Nœuds, arêtes (`relations`), frise chronologique (`timeline`) et corrélations critiques |
| `GET` | `/api/vault/correlations?inv_id=` | Liste des corrélations critiques (`high` et `pivot`) |
| `POST` | `/api/vault/merge` | Fusionne deux nœuds du graphe et réassigne leurs relations : `{keep_id, merge_id}` |
| `POST` | `/api/vault/sync-spiderfoot` | Importe et classe jusqu'à 500 événements d'un scan SpiderFoot dans le coffre SQLite FTS5 : `{scan_id, inv_id?, target?}` |
| `POST` | `/api/archive` | Capture hors-ligne via VPN (HTML + texte + PNG optionnel via `headless-renderer` + SHA-256 + HMAC-SHA256 + Web-Check + ArchiveBox) : `{url, title?, inv_id?, target?, send_to_archivebox?, visual_capture?}` |
| `POST` | `/api/archive/batch` | Archive en arrière-plan jusqu'à 10 URLs : `{urls: [{url, title}], inv_id?, target?}` |
| `GET` | `/api/archives?inv_id=` | Liste ordonnée des pages archivées hors-ligne |
| `GET` | `/api/archives/<id>/view?mode=text\|html\|png` | Sert le contenu archivé 100 % hors-ligne depuis `/data/archives/<slug>/` |
| `POST` | `/api/archives/<id>/verify` | Vérifie sur disque le SHA-256 et le scellement HMAC-SHA256 d'une archive |
| `POST` | `/api/archives/verify-all` | Vérifie en lot l'intégrité cryptographique de toutes les archives (`{inv_id?}`) |
| `GET` / `POST` | `/api/settings/apikeys` | Lecture masquée (`••••1234`) et écriture atomique (`0600`) de `hub-data/api_keys.json` + synchro SpiderFoot |
| `POST` | `/api/mcp` | Passerelle JSON-RPC 2.0 Model Context Protocol (`initialize`, `tools/list`, `tools/call` sur 5 outils OSINT) |
| `GET` | `/api/spiderfoot/scans` / `live` / `summary` / `results` | Pilotage & suivi temps réel SpiderFoot |
| `POST` | `/api/spiderfoot/stop` / `autoconfig-searxng` | Arrêt de scan & auto-config SearXNG dans SpiderFoot |
| `GET` / `POST` | `/api/sentinel/*` | Auto-VPN (`autoconnect`, `autoconnect/status`), `nodes`, `connect`, `disconnect`, `killswitch` |
| `GET` / `POST` | `/api/investigations` / `notes` / `delete` | Gestion des dossiers `hub-data/investigations.json` (écriture atomique) |
| `GET` | `/api/investigations/<id>/export?format=md\|json` | Export rapport unifié (Coffre + Corrélations + Archives) scellé HMAC-SHA256 |

### B. Micro-services internes (`127.0.0.1` dans `service:sentinel-dvpn`)
- **`socmint-worker` (`:8091`)** : `GET /health`, `POST /lookup/username` (`{username, top_sites}`), `POST /lookup/email` (`{email}`).
- **`headless-renderer` (`:8092`)** : `GET /health`, `POST /render` (`{url, screenshot}`) → `{ok, html, screenshot_png_b64, final_url}`.
- **`doc-forensics` (`:8093`)** : `GET /health`, `POST /inspect` (`{url, max_bytes}`) → `{ok, metadata, extracted_text, entities}`.

### C. Schéma SQLite (`hub-data/osint_vault.db`, mode `WAL` + migrations idempotentes)
- `findings(id, inv_id, target, source, category, tags, title, value, url, snippet, engine, created_at, archive_id, dedup_key UNIQUE, confidence REAL DEFAULT 0.85, observed_at TEXT)`
- `archives(id, inv_id, target, url, title, sha256, vpn_ip, captured_at, html_path, text_path, text_excerpt, size_bytes, archivebox_sent, hmac_seal TEXT, screenshot_path TEXT)`
- `relations(id INTEGER PRIMARY KEY AUTOINCREMENT, inv_id, src_finding_id, relation_type, dst_finding_id, confidence, evidence, created_at, UNIQUE(inv_id, src_finding_id, relation_type, dst_finding_id))`
- `vault_fts` (`VIRTUAL TABLE ... USING fts5(ref_type, ref_id, target, category, title, content)`)
- Fichiers secrets protégés (`0600`) dans `hub-data/` : `vault_secret.key` (clé HMAC 32 octets) et `api_keys.json`.

---

## 4. Recette d'extension & validation

### Ajouter un nouvel outil OSINT dans la symbiose
1. Ajouter le service dans `compose.yml` avec `network_mode: "service:sentinel-dvpn"`, variables proxy vidées, `mem_limit` plafonné, volume relatif (ou `tmpfs: [/tmp]` si stateless) et port exposé sur `127.0.0.1` dans `services.sentinel-dvpn.ports` uniquement s'il doit être accessible depuis l'hôte.
2. Mettre à jour `osint-stack.sh` (`IMG_*`, `provision_containers`, `cmd_export_images`, `cmd_status`, `cmd_help`).
3. Connecter l'outil dans `containers/hub/app.py`, stocker ses résultats via `vault.store_findings(...)`, tracer son activité via `log_activity(...)` et ajouter ses contrôles dans `containers/hub/index.html`.
4. Mettre à jour `docs/01_SOMMAIRE_FICHIERS_ET_DOSSIERS.md`, `docs/02_GUIDE_FORMATION_HUMAINS.md`, `docs/03_CONTEXTE_POUR_IA_DEVELOPPEMENT.md` et `README.md`.

### Validation obligatoire avant livraison
```bash
bash -n osint-stack.sh
sh -n sentinel-entrypoint.sh
python3 -m py_compile containers/hub/*.py containers/sentinel/webui.py containers/socmint/worker.py containers/renderer/renderer.py containers/forensics/forensics.py
find containers -name "__pycache__" -exec rm -rf {} +
podman-compose -f compose.yml config >/dev/null
```
Rebuild rapide du Hub uniquement (sans couper le tunnel VPN actif) :
```bash
podman build -t localhost/osint-hub:local -f containers/hub/Containerfile containers/hub
podman-compose -f compose.yml up -d --no-build --force-recreate osint-hub
```
