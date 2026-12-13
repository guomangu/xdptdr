# 05 — Facette 4 : Infrastructure Podman, Sécurité dVPN/OpSec, Micro-services & Intégrité Cryptographique

Référence technique dédiée aux couches **infrastructure, confinement réseau, micro-services spécialisés, cryptographie et portabilité** de la stack `osint-hub`.

---

## 1. Confinement réseau & OpSec (`sentinel-dvpn` + Kill Switch `iptables`)

### Topologie Podman *rootless*
- **`sentinel-dvpn`** est le **seul** conteneur disposant d'une sortie Internet directe, via son interface tunnel (`tun0` / WireGuard) :
  - Capacités : `NET_ADMIN`, `SYS_MODULE`.
  - Périphérique : `/dev/net/tun:/dev/net/tun`.
  - SELinux (Fedora/RHEL) : `security_opt: [label=disable]` requis pour ouvrir `/dev/net/tun` ; volumes montés avec `:Z` / `,Z` (auto-détecté par `osint-stack.sh` dans `.env`).
  - IPv6 désactivé dans le namespace (`net.ipv6.conf.all.disable_ipv6=1`) pour éliminer toute fuite IPv6 hors tunnel.
- **Kill Switch `iptables`** (`sentinel-entrypoint.sh` + `containers/sentinel/webui.py`) :
  - Politique par défaut `OUTPUT DROP` hors loopback (`lo`), LAN/passerelle VPN autorisée et interface tunnel (`tun+` / `wg+`).
  - Tant que le Kill Switch est actif, aucune requête OSINT issue de SearXNG, SpiderFoot, Hub, SOCMINT, Renderer ou Forensics ne peut sortir avec l'IP réelle de l'hôte.
- **Compatibilité OpenVPN 2.7 + OpenSSL 3.5 (Auto-VPN 7 essais)** :
  - `webui.py` classe automatiquement les tunnels gratuits VPN Gate par débit/latence et tente jusqu'à **7 connexions**.
  - Options critiques conservées : `--data-ciphers AES-256-GCM:AES-128-GCM:AES-128-CBC:AES-256-CBC:CHACHA20-POLY1305 --data-ciphers-fallback AES-128-CBC --tls-cipher DEFAULT:@SECLEVEL=0`, et nettoyage automatique des directives obsolètes `comp-lzo`/`compress`.
  - Flags réels `dvpncli` : `--keyring.backend file`, `--page.limit`, `--status active`, `--rpc.addrs`, `--output-format json`.

---

## 2. Contrats des 4 micro-services internes (`127.0.0.1:8091–8093` & `127.0.0.1:9050`)

Ces 4 conteneurs tournent dans `network_mode: "service:sentinel-dvpn"`, **sans port publié sur l'hôte**, avec stockage stateless `tmpfs` et budgets RAM stricts :

| Service | Port interne | RAM / SHM | Endpoints / Protocole | Usage par le Hub (`app.py` / `vault.py` / `darkweb.py`) |
| :--- | :---: | :---: | :--- | :--- |
| **`osint-socmint`** (`containers/socmint/worker.py`) | `127.0.0.1:8091` | `192m` | `GET /health`<br>`POST /lookup/username` (`{username, top_sites}`)<br>`POST /lookup/email` (`{email}`) | Déclenché automatiquement si cible ou qualificateur = pseudo (`@handle`) ou e-mail (Maigret / Holehe), ou manuellement via `POST /api/socmint/lookup`. |
| **`osint-renderer`** (`containers/renderer/renderer.py`) | `127.0.0.1:8092` | `384m`<br>`shm: 256m` | `GET /health`<br>`POST /render` (`{url, screenshot}`) → `{ok, html, screenshot_png_b64, final_url}` | Fallback automatique de `vault.archive_url()` si page SPA JavaScript (`__next_data__`, texte < 1500 car.), échec `urllib`, ou si `visual_capture=true`. |
| **`osint-forensics`** (`containers/forensics/forensics.py`) | `127.0.0.1:8093` | `128m` | `GET /health`<br>`POST /inspect` (`{url, max_bytes}`) → `{ok, metadata, extracted_text, entities}` | Auto-analyse asynchrone des 3 premiers PDF/documents d'une investigation (`run_auto_forensics_async`), ou via `POST /api/forensics/inspect`. Extrait EXIF, GPS, auteurs (`Author`/`Creator`) et texte OCR (`fra`/`eng`). |
| **`osint-tor`** (`containers/tor/Containerfile`) | `127.0.0.1:9050` | `96m`<br>`read_only` | `SOCKS5h` (RFC 1928, `ATYP=0x03`, zéro fuite DNS locale) |
| **`osint-darkweb`** (`containers/darkweb/worker.py`) | `127.0.0.1:8094` | `128m` | `GET /health`<br>`POST /search` (`{query, engines, crawl_depth, max_results}`)<br>`POST /crawl` (`{onion_url, depth}`) → `ConnectorResult[]` | **LOT 2** — moteurs `.onion` zero-key (Ahmia/Torch/Haystak/Tor66 via `socks5h://127.0.0.1:9050`) + mini-crawler v3 (15 s, 1 Mo, dédup URL+SHA-256). Appelé par `darkweb.search_darkweb_service()` (repli Ahmia local). |
| **`osint-netrecon`** (`containers/netrecon/worker.py`) | `127.0.0.1:8095` | `96m` | `GET /health`<br>`POST /recon/domain` (`{domain, max_hosts}`) → `subfinder -silent \| httpx -json` → `ConnectorResult[]` | **LOT 8** — binaires Go statiques, `provider-config.yaml` à sources passives **sans clé** uniquement. Connecteur hub : `connectors/netrecon.py`. | Confiné en `Tor-over-VPN` (circuits Tor établis uniquement à travers `sentinel-dvpn`). **LOT 1** : `ControlPort 0.0.0.0:9051` (`CookieAuthentication 0`, `MaxCircuitDirtiness 60`, aucun port publié sur l'hôte) piloté par `tor_control.py` (`SIGNAL NEWNYM`, cooldown 10 s, rotation auto sur HTTP 403/429). Utilisé par `darkweb.py` en mode actif opt-in (`allow_onion_fetch: true`) pour récupérer le texte brut d'URLs `.onion` v3 (56 car. base32) et le sceller `SHA-256 + HMAC-SHA256`. |

> **Résilience** : si l'un des 4 micro-services est arrêté ou indisponible, `osint-hub` bascule silencieusement sans bloquer l'investigation principale (fallback gracieux).

> **Budget du Hub** : `osint-hub` (`mem_limit: 128m`) sert désormais l'interface flux « Twitter-like » (mono-fichier `index.html`, zéro dépendance, servi avec `Cache-Control: no-store` — l'UI affichée est toujours la dernière poussée, aucun cache navigateur vieilli) et la table `term_index` (boucle d'auto-enrichissement des termes, bornée — voir [03](03_CONTEXTE_POUR_IA_DEVELOPPEMENT.md) §2.4). Le cache d'arbres LRU (16 entrées) reste inchangé. `index.html` est de plus **monté en lecture seule** dans le conteneur hub (`compose.yml`) : toute mise à jour du dépôt est servie en live. Après un `git pull`, `./osint-stack.sh` **reconstruit automatiquement** les images locales dont les sources sont plus récentes que l'image (`should_build_local`) et **recrée les conteneurs** encore accrochés à l'ancienne image (`reconcile_container_image`).

---

## 2bis. Profils Compose (LOT 6)

- `spiderfoot`, `archivebox` et `portainer` portent `profiles: ["full"]` : le démarrage standard (`./osint-stack.sh`) ne lance que le **cœur léger** (hub, sentinel, searxng, darkweb, socmint, renderer, forensics, tor, netrecon). `./osint-stack.sh up full` ou `STACK_PROFILE=full` ajoute les services lourds.
- `STACK_PROFILE` est aussi passée au conteneur `osint-hub` (env `compose.yml`) et exposée par `GET /api/health` (`stack_profile`) : la pastille UI « Stack x/N » ne compte comme attendus que les services du profil actif (en `light`, SpiderFoot/ArchiveBox arrêtés ne sont **pas** une erreur → `Stack 1/1 (light)`).
- **Aucun port interne** (`darkweb:8094`, `socmint:8091`, `renderer:8092`, `forensics:8093`, `netrecon:8095`, `tor:9050/9051`) n'est publié sur l'hôte ; seuls les ports opérateur de `sentinel-dvpn` sont publiés sur `127.0.0.1`.
- LOT 6 : `renderer` monte `./hub-data:/data` (snapshots SingleFile) et `forensics` monte `./hub-data:/data:ro` (lecture des snapshots).

## 3. Intégrité cryptographique (`SHA-256 + HMAC-SHA256`)

Implémentée dans `containers/hub/vault.py` :

1. **Clé secrète locale (`hub-data/vault_secret.key`)** :
   - Générée automatiquement (`os.urandom(32).hex()`, 64 caractères hexadécimaux) au premier démarrage avec permissions POSIX **`0600`**.
2. **Formule de scellement déterministe (`compute_hmac_seal`)** :
   ```python
   msg = f"{sha256_content}|{utc_timestamp}|{vpn_ip}|{target}".encode("utf-8")
   hmac_seal = hmac.new(secret_key, msg, hashlib.sha256).hexdigest()
   ```
3. **Périmètre couvert** :
   - **Archives hors-ligne** (`hub-data/archives/<target_slug>/<arch_id>.{html,txt,png}`) : `sha256` calculé sur les octets bruts HTML, `hmac_seal` stocké en SQLite ET inscrit dans le bloc `=== PREUVE D'INTÉGRITÉ OSINT HUB ===` du fichier `.txt`.
   - **Exports de dossiers** (`/api/investigations/<id>/export?format=md|json`) : scellés via `vault.seal_export_content(raw_bytes, vpn_ip, target)` (bloc texte en fin de `.md`, objet `integrity_seal` en `.json`).
4. **Audit & vérification (`verify_archive`, `verify_all_archives`)** :
   - Recalcule le `SHA-256` réel sur disque, compare en temps constant (`hmac.compare_digest`), recalcule le `HMAC-SHA256` attendu et vérifie la présence du sceau dans le fichier `.txt`. Accessible via `POST /api/archives/<id>/verify` et `POST /api/archives/verify-all`.

---

## 4. Gestionnaire de clés API (`containers/hub/apikeys.py`)

- Stockage local dans `hub-data/api_keys.json` avec écriture atomique (`.tmp` + `os.replace`) et permissions **`0600`**.
- Fournisseurs supportés : `github`, `virustotal`, `shodan`, `hunter`, `hibp`.
- **Lecture masquée** : `GET /api/settings/apikeys` ne renvoie jamais les clés en clair (`••••1234`).
- **Propagation SpiderFoot** : `POST /api/settings/apikeys` synchronise automatiquement les clés vers les modules SpiderFoot correspondants (`/optsraw` → `/savesettingsraw`), et la clé `github` active l'enrichissement asynchrone `run_github_enrichment_async` dans le Hub.

## 4bis. Origines HTTP, tokens de contrôle et requêtes sortantes

- Les routes historiques du Hub restent compatibles avec l’UI same-origin (`api()` en JSON). Les POST exigent `Content-Type: application/json`, un objet JSON d’au plus **2 MiB**, et un `Origin` ou `Referer` autorisé; les GET `/api/*` appliquent le même contrôle d’origine. `Host` doit aussi appartenir à l’allowlist et correspondre à l’origine, mais n’est jamais une source de confiance. Par défaut, les origines sont `http://localhost:8090`, `http://127.0.0.1:8090` et `http://[::1]:8090`; les déploiements derrière un nom/proxy configurent `HUB_ALLOWED_ORIGINS` avec les origines exactes séparées par des virgules. Les erreurs de requête sont `400` (JSON/longueur), `403` (origine/Host), `411` (longueur absente), `413` (trop volumineux) ou `415` (type incorrect). `HEAD`, `OPTIONS`, `PUT`, `PATCH` et `DELETE` répondent `405`.
- Les clients automatisés sans `Origin`/`Referer` utilisent exclusivement `/api/v1/control/*` avec `X-Agent-Token` et le scope requis; aucun accès anonyme n’est accordé même si aucun token n’a encore été provisionné. Amorçage hors bande depuis la machine du Hub : `python3 /opt/osint-hub/apikeys.py issue-token --name local-operator --scopes admin_opsec`; conserver le token affiché une seule fois.
- Le callback SOCMINT n’accepte que le peer loopback avec un capability token éphémère dans `X-SOCMINT-Callback-Token`; le token n’est jamais placé dans l’URL. Les appels et callbacks qui portent ce capability ne suivent aucune redirection HTTP.
- `containers/common/url_security.py` est la politique URL partagée par le Hub, Renderer et Forensics : seules les URL HTTP(S) sans identifiants sont acceptées; les hôtes qui résolvent vers une adresse loopback, privée, réservée, link-local ou multicast sont refusés. Les clients HTTP épinglent une IP publique après résolution et valident de nouveau chaque redirection. Chromium passe par un proxy loopback qui applique cette politique à la navigation et aux sous-ressources; `.onion` n’est autorisé que via le SOCKS5 local configuré.
- Le répertoire `HUB_DATA_DIR` est restreint à **`0700`**; `api_keys.json` et `agent_tokens.json` sont écrits atomiquement en **`0600`**. Une base de clés ou tokens JSON corrompue est conservée et les écritures échouent sans la remplacer. Le `secret_key` SearXNG versionné est un placeholder; `osint-stack.sh` génère une clé locale au premier démarrage et restreint `settings.yml` à `0600`.

---

## 5. Portabilité & exploitation hors-ligne (`osint-stack.sh`)

- **Auto-détection d'environnement** : `osint-stack.sh` détecte automatiquement le socket Podman de l'utilisateur courant (`CONTAINER_SOCK=/run/user/$(id -u)/podman/podman.sock`), la présence de SELinux (`VOLUME_LABEL=:Z`) et génère `.env` sans écraser les ports personnalisés.
- **Export / Import d'images (mode air-gapped)** :
  - `./osint-stack.sh export-images` sauvegarde les images dans `./images/*.tar`.
  - `./osint-stack.sh import-images` recharge les images sur une machine cible sans accès Internet.
- **Sauvegarde complète** : copier simplement les dossiers `*-data/` (dont `hub-data/` contenant `osint_vault.db`, `investigations.json`, `vault_secret.key`, `api_keys.json` et `archives/`).
