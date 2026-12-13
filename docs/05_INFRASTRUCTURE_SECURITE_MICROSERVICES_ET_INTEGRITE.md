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

## 2. Contrats des six services internes (`127.0.0.1:8091–8095` & `127.0.0.1:9050`)

Les six services de support (SOCMINT, Renderer, Forensics, Tor, Darkweb et NetRecon) tournent dans `network_mode: "service:sentinel-dvpn"`, sans port publié sur l’hôte. Leurs ports sont accessibles aux autres services de ce namespace; les seuls ports opérateur sont publiés sur loopback.

| Service | Port interne | RAM / SHM | Endpoints / Protocole | Usage par le Hub (`app.py` / `vault.py` / `darkweb.py`) |
| :--- | :---: | :---: | :--- | :--- |
| **`osint-socmint`** (`containers/socmint/worker.py`) | `127.0.0.1:8091` | `192m` | `GET /health`<br>`POST /lookup/username` (`{username, top_sites}`)<br>`POST /lookup/email` (`{email}`) | Déclenché automatiquement si cible ou qualificateur = pseudo (`@handle`) ou e-mail (Maigret / Holehe), ou manuellement via `POST /api/socmint/lookup`. |
| **`osint-renderer`** (`containers/renderer/renderer.py`) | `127.0.0.1:8092` | `384m`<br>`shm: 256m` | `GET /health`<br>`POST /render` (`{url, screenshot}`) → `{ok, html, screenshot_png_b64, final_url}` | Fallback automatique de `vault.archive_url()` si page SPA JavaScript (`__next_data__`, texte < 1500 car.), échec `urllib`, ou si `visual_capture=true`. |
| **`osint-forensics`** (`containers/forensics/forensics.py`) | `127.0.0.1:8093` | `128m` | `GET /health`<br>`POST /inspect` (`{url, max_bytes}`) → `{ok, metadata, extracted_text, entities}` | Auto-analyse asynchrone des 3 premiers PDF/documents d'une investigation (`run_auto_forensics_async`), ou via `POST /api/forensics/inspect`. Extrait EXIF, GPS, auteurs (`Author`/`Creator`) et texte OCR (`fra`/`eng`). |
| **`osint-tor`** (`containers/tor/Containerfile`) | `127.0.0.1:9050` | `96m`<br>`read_only` | `SOCKS5h` (RFC 1928, `ATYP=0x03`, zéro fuite DNS locale) | Proxy Tor interne; `tor_control.py` utilise aussi son ControlPort `9051` (`CookieAuthentication 0`, `MaxCircuitDirtiness 60`, aucun port publié sur l'hôte) pour demander `SIGNAL NEWNYM` avec cooldown 10 s. Le proxy est confiné derrière Sentinel. |
| **`osint-darkweb`** (`containers/darkweb/worker.py`) | `127.0.0.1:8094` | `128m` | `GET /health`<br>`POST /search` (`{query, engines, crawl_depth, max_results}`)<br>`POST /crawl` (`{onion_url, depth}`) → `ConnectorResult[]` | **LOT 2** — moteurs `.onion` zero-key (Ahmia/Torch/Haystak/Tor66 via `socks5h://127.0.0.1:9050`) + mini-crawler v3 (15 s, 1 Mo, dédup URL+SHA-256). Appelé par `darkweb.search_darkweb_service()` (repli Ahmia local); le fetch `.onion` actif est opt-in (`allow_onion_fetch: true`) et passe par le SOCKS Tor. |
| **`osint-netrecon`** (`containers/netrecon/worker.py`) | `127.0.0.1:8095` | `96m` | `GET /health`<br>`POST /recon/domain` (`{domain, max_hosts}`) → `subfinder -silent \| httpx -json` → `ConnectorResult[]` | **LOT 8** — binaires Go statiques, `provider-config.yaml` à sources passives **sans clé** uniquement. Connecteur Hub : `connectors/netrecon.py`. |

> **Résilience** : les étapes optionnelles signalent les moteurs indisponibles et peuvent laisser des résultats partiels. Consultez le statut de santé/readiness du Hub; une réponse de healthcheck n’implique pas que la collecte externe est fonctionnelle.

> **Budget du Hub** : `osint-hub` (`mem_limit: 128m`) sert l’interface modulaire `index.html` + `static/css/` et `static/js/` (sans bundler, `Cache-Control: no-store`) et le `term_index` borné. Les assets sont montés en lecture seule; le code Python reste dans l’image et requiert un rebuild pour être mis à jour.

---

## 2bis. Profils Compose (LOT 6)

- `spiderfoot`, `archivebox` et `portainer` portent `profiles: ["full"]` : le démarrage standard (`./osint-stack.sh`) ne lance que le **cœur léger** (hub, sentinel, searxng, darkweb, socmint, renderer, forensics, tor, netrecon). `./osint-stack.sh up full` ou `STACK_PROFILE=full` ajoute les services lourds.
- `STACK_PROFILE` est aussi passée au conteneur `osint-hub` (env `compose.yml`) et exposée par `GET /api/health` (`stack_profile`) : la pastille UI « Stack x/N » ne compte comme attendus que les services du profil actif; en `light`, SpiderFoot/ArchiveBox/Portainer arrêtés ne sont **pas** des erreurs attendues.
- **Aucun port interne** (`darkweb:8094`, `socmint:8091`, `renderer:8092`, `forensics:8093`, `netrecon:8095`, `tor:9050/9051`) n'est publié sur l'hôte ; seuls les ports opérateur de `sentinel-dvpn` sont publiés sur `127.0.0.1`.
- LOT 6 : `renderer` monte `./hub-data:/data` (snapshots SingleFile) et `forensics` monte `./hub-data:/data:ro` (lecture des snapshots).

## 2ter. Préflight, healthchecks et empreinte des images

- `osint-stack.sh up` et `update` vérifient Podman **4.6.0 minimum** et un fournisseur Compose compatible : `podman-compose` **1.3.0 minimum** ou Docker Compose **2.0.0 minimum**.
- Les healthchecks Compose sondent : Sentinel sur TCP `3845`, Hub sur `GET /`, SOCMINT/Renderer/Forensics sur `GET /health`, SpiderFoot sur `/scanlist`, SearXNG et ArchiveBox sur `/`, Tor sur TCP SOCKS `9050`, Darkweb sur `/health` (qui vérifie aussi le SOCKS Tor) et NetRecon sur `/health`.
- Les services qui partagent `network_mode: service:sentinel-dvpn` attendent que Sentinel soit healthy; SpiderFoot attend aussi SearXNG, et Darkweb attend Tor. Le healthcheck TCP de Sentinel vérifie que son interface répond; il ne garantit pas qu’un tunnel VPN est connecté. Pour l’état du tunnel, consultez l’API Sentinel locale `http://127.0.0.1:3845/api/status`; le Hub fournit séparément son instantané de santé des services via `/api/health`. La santé d’un service ne garantit pas la disponibilité de ses sources externes.
- Pour les neuf images locales, le script calcule une empreinte SHA-256 déterministe des chemins triés, types, permissions et contenus (la cible pour un lien symbolique), puis l’enregistre sous le label `io.xdptdr.build-context-sha256`. En cas de différence avec le contexte courant, l’image est reconstruite et le conteneur associé recréé; cette décision ne dépend pas des dates de modification des fichiers.
- L’empreinte couvre les fichiers du projet, tandis que les références OCI externes sont verrouillées séparément par tag de version et digest SHA-256.
  Les trois images amont sont SearXNG `2026.12.12-24d2ed53d`, ArchiveBox `0.9.77` et Portainer CE `2.45.5`, chacune fixée par digest.
  Les bases locales ont elles aussi un digest OCI; la matrice détaillée figure dans le guide de développement.
- Forensics, Renderer, SpiderFoot et Tor utilisent le snapshot Debian officiel `20261212T000000Z`, avec versions exactes et vérification APT des signatures conservée.
  Les locks Python utilisent des versions exactes et des hashes SHA-256; SpiderFoot est fixé à un commit Git officiel et ses outils de build sont verrouillés.
  NetRecon conserve `go.mod`/`go.sum`, vérifie les sommes des modules et interdit la modification du manifeste pendant `go install`.
  Sentinel maintient une liste `apk.lock` de paquets Alpine versionnés et hashés par architecture; APK vérifie en plus les signatures des paquets de l’image de base.
- `osint-stack.sh` utilise le format Docker et `--timestamp 0` pour les builds locaux.
  Les neuf images locales ont été construites deux fois sans cache : chaque paire a le même digest de manifest et les mêmes hashes de couches, et les healthchecks Docker sont présents.
  Les digests des manifests Docker produits par cette vérification figurent dans le guide de développement; ce ne sont pas des artefacts de release.
- La commande de tests synthétiques est `python3 tests/run_ci.py`.
  Elle applique des gardes qui limitent le trafic au loopback et SQLite à un répertoire temporaire; elle ne lance pas `compose up` et n’utilise pas les données du déploiement.
  Les Containerfiles peuvent télécharger uniquement les entrées verrouillées nécessaires au build; ne démarrez pas la stack pour valider une image.
- Les comparaisons ont été faites avec Podman 5.8.11 rootless, `--network=host` (utilisé seulement pour télécharger les entrées officielles), `--format docker`, `--timestamp 0` et `--no-cache`; aucun service applicatif n’a été démarré.
  Sentinel a aussi un build arm64 sous QEMU. Les huit autres services locaux ont été vérifiés sur amd64 seulement, même si leurs digests de base OCI couvrent plusieurs architectures.
  La CI épingle les actions et versions de langage, mais le runner `ubuntu-24.04` reste un label hébergé mutable.
  Si Alpine retire un APK versionné, son hash empêche une substitution silencieuse et fait échouer le build.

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
- Les clients automatisés sans `Origin`/`Referer` utilisent exclusivement `/api/v1/control/*` avec `X-Agent-Token` et le scope requis; aucun accès anonyme n’est accordé même si aucun token n’a encore été provisionné. Amorçage hors bande depuis la machine du Hub : `podman exec -it osint-hub python3 /opt/osint-hub/apikeys.py issue-token --name local-operator --scopes admin_opsec`; conserver le token affiché une seule fois. La gestion ultérieure des tokens utilise `POST /api/v1/control/agents/tokens` et `.../revoke` sous `admin_opsec`.
- Le pont MCP `/api/mcp` autorise `initialize`, `tools/list` et `resources/list` seulement avec un Host local autorisé et une provenance same-origin. `tools/call` demande toujours un token et le scope de l’outil; `resources/read` demande `read_only`, même avec une origine locale. Les appels sans Origin/Referer sont acceptés uniquement avec un token valide et scope correspondant. Les méthodes inconnues relèvent de `read_only`. Le mapping des outils figure dans [03_CONTEXTE_POUR_IA_DEVELOPPEMENT.md](03_CONTEXTE_POUR_IA_DEVELOPPEMENT.md).
- Le callback SOCMINT n’accepte que le peer loopback avec un capability token éphémère dans `X-SOCMINT-Callback-Token`; le token n’est jamais placé dans l’URL. Les appels et callbacks qui portent ce capability ne suivent aucune redirection HTTP.
- `containers/common/url_security.py` est la politique URL partagée par le Hub, Renderer et Forensics : seules les URL HTTP(S) sans identifiants sont acceptées; les hôtes qui résolvent vers une adresse loopback, privée, réservée, link-local ou multicast sont refusés. Les clients HTTP épinglent une IP publique après résolution et valident de nouveau chaque redirection. Chromium passe par un proxy loopback qui applique cette politique à la navigation et aux sous-ressources; `.onion` n’est autorisé que via le SOCKS5 local configuré.
- Le répertoire `HUB_DATA_DIR` est restreint à **`0700`**; `api_keys.json` et `agent_tokens.json` sont écrits atomiquement en **`0600`**. `agent_tokens.json` ne contient que les hash SHA-256 des tokens, affichés une seule fois à la création. Une base de clés ou tokens JSON corrompue est conservée et les écritures échouent sans la remplacer. `osint-stack.sh` génère le secret SearXNG dans `.secrets/searxng.env` sous un répertoire `0700`; Compose l’injecte via `SEARXNG_SECRET` obligatoire.
- Le cache réseau keyless séparé (`keyless_cache.db`) ne conserve pas de requête brute comme clé : il utilise un HMAC local dérivé avec séparation de domaine et lie chaque entrée à un `inv_id`. Les payloads de résultat restent en clair dans SQLite; DB et sidecars sont en `0600`, leur dossier parent en `0700`. Les expirations TTL et purges par dossier retirent les entrées, mais il n’y a ni chiffrement au repos ni garantie d’effacement physique des blocs du support. La migration invalide l’ancienne version du cache et ses sidecars, sans toucher à la base principale du Coffre.

---

## 5. Portabilité & exploitation hors-ligne (`osint-stack.sh`)

- **Auto-détection d'environnement** : `osint-stack.sh` détecte automatiquement le socket Podman de l'utilisateur courant (`CONTAINER_SOCK=/run/user/$(id -u)/podman/podman.sock`), la présence de SELinux (`VOLUME_LABEL=:Z`) et génère `.env` sans écraser les ports personnalisés.
- **Export / Import d'images (mode air-gapped)** :
  - `./osint-stack.sh export-images` sauvegarde les images dans `./images/*.tar`.
  - `./osint-stack.sh import-images` recharge les images sur une machine cible sans accès Internet.
- **Sauvegarde complète** : copier simplement les dossiers `*-data/` (dont `hub-data/` contenant `osint_vault.db`, `investigations.json`, `vault_secret.key`, `api_keys.json` et `archives/`).
