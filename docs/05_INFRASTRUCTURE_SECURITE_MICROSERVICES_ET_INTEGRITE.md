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
  - Les destinations réseau externes sont réparties en trois allowlists statiques distinctes dans `webui.py` et `sentinel-entrypoint.sh` : RPC Sentinel, API VPN Gate et LCD Sentinel. Leurs noms sont résolus en IPv4 avant l’application de `OUTPUT DROP`, afin que la résolution ne dépende pas d'une sortie DNS ouverte par le kill switch.
  - La résolution groupée RPC/VPN Gate/LCD utilise une deadline monotone globale de **3 secondes** et accepte au plus **128 IPv4 publiques** au total. Toute erreur, expiration ou sortie invalide vide atomiquement les trois allowlists; l’application continue en fail-closed avec `OUTPUT DROP` en première règle de politique.
  - Les IP RPC résolues sont les seules destinations autorisées sur TCP/26657 et TCP/9090; elles sont également autorisées sur TCP/443. Les IP VPN Gate et LCD sont autorisées sur TCP/443 uniquement. Les exceptions de ports incluent donc toujours une destination IP précise : aucune règle n'accepte globalement TCP/26657, TCP/9090 ou TCP/443. Les autres destinations et ports restent soumis à `OUTPUT DROP`, aux exceptions locales/LAN explicitement configurées et au tunnel.
- **Compatibilité OpenVPN 2.7 + OpenSSL 3.5 (Auto-VPN 7 essais)** :
  - `webui.py` classe automatiquement les tunnels gratuits VPN Gate par débit/latence et tente jusqu'à **7 connexions**.
  - Options critiques conservées : `--data-ciphers AES-256-GCM:AES-128-GCM:AES-128-CBC:AES-256-CBC:CHACHA20-POLY1305 --data-ciphers-fallback AES-128-CBC --tls-cipher DEFAULT:@SECLEVEL=0`, et nettoyage automatique des directives obsolètes `comp-lzo`/`compress`.
  - Le keyring local reste géré par `dvpncli` avec `--keyring.backend file`. La lecture de l’annuaire de nœuds utilise l’API REST LCD Sentinel, sans commande `dvpncli query nodes`.

### Consultation des tarifs Sentinel
- `GET /api/nodes?free=1` interroge en lecture seule `GET /sentinel/node/v3/nodes?status=1` sur les endpoints REST Sentinel publiés dans la [documentation REST](https://docs.sentinel.co/apis/interact-rest) et la [liste des endpoints](https://docs.sentinel.co/networks/endpoints). La liste LCD est statique et distincte des listes RPC et VPN Gate; aucune URL fournie par l’utilisateur n’est utilisée. Les redirections sont suivies uniquement en HTTPS vers les hôtes explicitement autorisés. Le pare-feu résout les hôtes LCD avant `OUTPUT DROP`, puis autorise TCP/443 vers les seules IP résolues; la résolution ne crée pas d'exception DNS générique. Pour `free=1`, chaque appel consulte au plus 100 nœuds actifs en pages d'au plus 10. La première page utilise `pagination.limit` et `pagination.offset`; `pagination.next_key` pilote la continuation via `pagination.key`, avec `pagination.offset` en repli. Le fournisseur choisi reste épinglé pendant tout le scan, y compris les segments repris par curseur; une erreur de page ferme le résultat sans bascule vers un autre hôte.
- La requête LCD n'active pas `pagination.count_total=true`. `pagination.total` est ignoré, même s'il est présent et vaut `"0"`; il n'est ni validé ni conservé dans le curseur. Sans `next_key`, les pages intermédiaires peuvent avancer par offset; une page finale plus courte que la taille demandée termine le catalogue. Une page pleine à la limite des 100 nœuds sans `next_key` (et sans total fiable, puisqu'il n'est pas demandé ni utilisé) ne prouve pas qu'une continuation existe : le résultat échoue fermé avec `page_error` et sans `next_cursor`.
- Le paramètre de query `cursor` sert uniquement à reprendre un segment gratuit. C'est un jeton aléatoire opaque URL-safe (32 octets), validé côté serveur, limité à 8 192 caractères et dépourvu de caractères de contrôle; aucune option d'hôte ou d'URL n'est exposée au client. Le jeton référence un état conservé en mémoire dans un registre plafonné à 1 024 jetons, pendant 30 minutes au plus; il est utilisable une seule fois et n'est pas réutilisable après redémarrage du processus. Les journaux d'accès Sentinel et Hub en masquent la valeur. Un curseur n'est renvoyé qu'avec une réponse réussie après 100 nœuds parcourus et si un `pagination.next_key` valide confirme qu'une suite existe; `pagination.total` n'est pas consulté pour décider d'une continuation. Les réponses de fin de catalogue ou d'erreur n'en renvoient jamais.
- Une réponse réussie conserve le champ `output` historique destiné à l'interface et expose les métadonnées de synthèse `verified_free_node_count`, `nodes_checked`, `unknown_price_count` et `truncated`; `next_cursor` n'est présent que lorsqu'une suite peut être reprise. Le Hub relaie ce parcours via `GET /api/sentinel/nodes?free=1&cursor=…` sans rendre l'hôte LCD configurable. Un jeton inconnu, rejoué, expiré ou mal formé renvoie `status: "invalid_cursor"`; une erreur de page, de transport ou de schéma renvoie `status: "page_error"`. Ces erreurs ne contiennent qu'un message générique dans `error` et dans `output` (identique à `error`), sans adresse ni `remote_addrs`, curseur, compteurs, fournisseur/URL ou détail brut.
- Sur `page_error`, `error_kind` est limité à `command_failed`, `json_missing`, `json_invalid`, `schema_invalid`, `internal_error` ou `upstream_error`. Le proxy Hub ne relaie que ces valeurs et omet toute valeur inconnue. Une erreur n'expose jamais la réponse brute d'un fournisseur, des adresses, des compteurs partiels ou un curseur; le message `error`/`output` reste générique.
- `upstream_error` désigne une enveloppe JSON d’erreur de passerelle reconnue structurellement dans une réponse HTTP 2xx, pas par son texte libre. `cloudflare_error` doit valoir exactement `true`; `error_code` doit être un entier positif (pas un booléen) ou une chaîne de 1 à 64 caractères sans contrôle. Il faut aussi au moins deux champs de corroboration valides : `error_category`, `error_name`, `ray_id` et `what_you_should_do` doivent être des chaînes de 1 à 256 caractères sans contrôle; `retryable` et `owner_action_required` doivent être des booléens exacts. Un texte générique dans `error` ne constitue pas un signal. Le failover continue vers les autres sources LCD autorisées; toute page valide rencontrée l'emporte. Si aucune page valide n'est trouvée et qu'une enveloppe reconnue a été rencontrée, `upstream_error` prévaut dans l'erreur finale sur `command_failed`, `json_missing`, `json_invalid` et `schema_invalid`. Les erreurs HTTP/transport restent `command_failed`; une réponse 2xx dont le contenu ne correspond ni à une page ni à une enveloppe reconnue reste `schema_invalid`. L'enveloppe amont brute n'est jamais transmise.
- La réponse attendue est un JSON avec `nodes` (objets nœud directs) et `pagination`. Les schedules `gigabyte_prices` et `hourly_prices` doivent être présents et lisibles; au moins un tarif doit être déclaré et **tous** les `base_value` doivent être des valeurs décimales finies et explicitement égales à zéro. `denom` doit être une chaîne non vide. `quote_value` ne remplace pas `base_value` pour décider si le coût est nul. Une tarification absente, mal formée ou illisible reste inconnue; elle n'est jamais assimilée à zéro. Les nœuds payants ou inconnus ne remplacent jamais une liste gratuite vide. En cas d’échec HTTP/transport, JSON absent/invalide ou schéma inattendu sur toutes les sources autorisées, le résultat est fermé sans sortie brute ni liste de nœuds.
- `GET /api/nodes?free=0` est le parcours distinct de consultation des nœuds sans filtre gratuit et affiche les tarifs au Go et à l'heure lorsqu'ils sont fournis, ou indique un tarif inconnu.
- Cette lecture ne connecte aucun nœud. Les tests automatisés valident les règles générées avec des commandes `iptables` simulées et la concordance des allowlists statiques; ils ne démontrent pas le comportement du pare-feu dans un namespace Linux réel. Dans cet environnement, l'essai Podman rootless est bloqué avant le démarrage du conteneur par l'indisponibilité du user namespace (`newuidmap`), donc ce contrôle runtime reste non exécuté. La validation du JSON LCD ne prouve pas non plus qu’un tunnel est établi. Vérifier l'interface et la route tunnel ainsi que le kill switch avant d'utiliser un chemin réseau.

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
- Après le démarrage Compose, le script vérifie l’interface Hub sur loopback (`GET /`, comme le `HEALTHCHECK` du `Containerfile`) avant d’annoncer les URL. Cette sonde confirme seulement une réponse HTTP de l’interface; elle n’atteste pas que les routes API, le VPN ou les sources externes sont prêts. Elle évite de dépendre d’une option `--wait` qui n’est pas disponible dans toutes les versions de provider. Le délai est borné à 120 s par défaut et configurable avec `HUB_READY_TIMEOUT_SECONDS` (1–900 s). En cas de timeout, les services restent actifs pour le diagnostic via `./osint-stack.sh status` et `./osint-stack.sh logs osint-hub`.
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

## 2quater. Inventaire du stockage persistant et chiffrement au repos (Phase 6)

Cet inventaire est établi à partir des chemins et écritures du code, de `compose.yml` et de la configuration documentée. Il ne provient pas d’une inspection des fichiers runtime, secrets ou bases déjà présents. Les modes `0600`/`0700` sont des contrôles d’accès par permissions; ils ne chiffrent pas le support. Les empreintes SHA-256 et sceaux HMAC décrits ci-dessous vérifient l’intégrité, pas la confidentialité.

### Chemins du Hub

Tous ces éléments se trouvent sous `HUB_DATA_DIR` (par défaut `./hub-data` sur l’hôte et `/data` dans les conteneurs) :

| Chemin | Données persistées | Protection actuelle au repos |
| :--- | :--- | :--- |
| `osint_vault.db` et `-wal`, `-shm`, `-journal` | Findings, entités, URL/source, décisions de triage, graphe, index FTS5 et métadonnées des archives | SQLite ordinaire en mode WAL; permissions privées, sans chiffrement. FTS5 ajoute des tables d’ombre qui peuvent conserver des traces. |
| `keyless_cache.db` et sidecars SQLite | Payloads JSON de réponses de fournisseurs, scope `inv_id`, source, TTL et compteur de hits | La requête normalisée n’est pas stockée en clair comme clé (son identifiant est un HMAC), mais les payloads restent en clair dans SQLite; permissions privées, sans chiffrement. |
| `vault_secret.key` | Clé HMAC utilisée pour sceller les preuves et exports | Le secret lui-même est stocké en clair avec des permissions privées. HMAC ne chiffre ni les preuves ni ce fichier. Sa perte empêche de vérifier les anciens sceaux. |
| `api_keys.json` | Clés API des fournisseurs configurés | Écrit atomiquement et en `0600`, mais valeurs en clair au repos. Le masquage s’applique aux réponses de l’API, pas au fichier. La lecture durcit aussi le répertoire `HUB_DATA_DIR` à `0700`; ces modes peuvent gêner un autre utilisateur ou service qui partage le volume. |
| `agent_tokens.json` | Hash des tokens d’agents, noms, scopes et dates de création | Les tokens présentés ne sont pas stockés en clair; le fichier reste non chiffré et protégé par permissions. |
| `agent_audit.jsonl` | Horodatages, acteurs, outils, paramètres, résultats et erreurs d’actions de contrôle | Journal en clair avec permissions privées; ses champs peuvent exposer des requêtes, identifiants de dossier et détails d’activité. |
| `investigations.json` | Cibles et état de reprise des investigations, résultats/résumés | JSON en clair, écrit atomiquement; pas de chiffrement. |
| `dossiers/<inv_id>/custody_chain.jsonl` | Provenance, URL, hashes, références de snapshots et événements de chaîne de garde | Fichiers locaux en clair; les hashes et sceaux HMAC ne chiffrent pas les autres champs. |
| `archives/<cible>/*.{html,txt,png}` | Pages complètes capturées, texte extrait, preuves et captures d’écran | Fichiers locaux en clair; SHA-256/HMAC servent à détecter une altération. |
| `snapshots/*.html.gz` | Pages SingleFile autonomes compressées et leur empreinte | Compression gzip et SHA-256 ne sont pas un chiffrement. |

Le Hub et Renderer montent `hub-data` en lecture-écriture; Forensics le monte en lecture seule. La vue en lecture seule empêche Forensics d’écrire, mais ne rend pas les snapshots chiffrés. Une fois le volume monté et la clé accessible, les processus autorisés et les administrateurs privilégiés voient les données en clair en mémoire; le chiffrement au repos ne protège pas contre un processus compromis pendant que le stockage est ouvert.

### Autres volumes persistants déclarés dans Compose

Ces volumes sont distincts de `HUB_DATA_DIR`; le périmètre d’un chiffrement limité au volume Hub ne les couvre pas. Leur contenu runtime n’a pas été inspecté pour cette évaluation.

| Bind mount Compose | Usage déclaré | État vis-à-vis du chiffrement au repos Hub |
| :--- | :--- | :--- |
| `sentinel-data/` → `/root/.sentinelcli` | Configuration et état local Sentinel dVPN | Hors du volume Hub; peut contenir de l’état sensible. Il faut une protection séparée si ce risque entre dans le périmètre. |
| `spiderfoot-data/` → `/var/lib/spiderfoot` | Base SQLite, logs et cache SpiderFoot | Hors du volume Hub; résultats et journaux ne sont pas couverts par son chiffrement éventuel. |
| `searxng-data/` → `/etc/searxng` | Configuration SearXNG persistante | Hors du volume Hub. Seul le chemin du montage est documenté ici; le fichier existant n’a pas été ouvert. |
| `archivebox-data/` → `/data` | Base et snapshots du conteneur ArchiveBox local (`profile: full`) | Stockage local séparé; une solution appliquée à `hub-data` ne le chiffre pas. Les archives référencées dans un service ArchiveBox externe ou partagé sont hors contrôle du Hub. |
| `portainer-data/` → `/data` | État et configuration Portainer (`profile: full`) | Hors du volume Hub; à protéger séparément selon le déploiement. |

`./.secrets/searxng.env` est un secret local utilisé par Compose, séparé de `hub-data` et protégé par permissions documentées; il n’est pas lui-même chiffré par l’application. `./.env` peut conserver la configuration locale du projet et `images/*.tar` les exports d’images générés par `osint-stack.sh export-images`; ces fichiers ne sont pas couverts par un chiffrement limité à `hub-data`. Les mounts `/tmp` et `/var/lib/tor` déclarés en `tmpfs` ne sont pas des volumes persistants sur disque au même titre, mais la mémoire ou le swap du système hôte restent en dehors de cette garantie. Les couches inscriptibles internes des conteneurs et le répertoire de stockage de Podman ne sont pas chiffrés par une configuration de volume Hub.

### Options évaluées et limites

- **SQLCipher** est une variante SQLite établie qui chiffre les pages de base et peut chiffrer les pages WAL/journal avec la même clé. La migration exige de créer une nouvelle base chiffrée, d’y exporter/copier le contenu, de la vérifier, puis de remplacer la source; poser une clé sur une base SQLite ordinaire ne la convertit pas. SQLCipher indique que son édition communautaire est sous licence de type BSD avec exigences d’attribution. Son éditeur précise qu’il ne fournit pas de solution Python « turnkey » et que le raccord entre bindings Python et bibliothèque n’est pas couvert par son support. SQLCipher couvrirait les bases, pas les JSON, journaux, archives ou secrets séparés. Les tables temporaires SQLite doivent rester en mémoire et les stores temporaires sur fichiers doivent être désactivés à la compilation (par exemple `SQLITE_TEMP_STORE=2`); sinon ils sont hors du chiffrement de base. Le master journal ne contient pas les pages, mais son contenu peut révéler les chemins des journaux participants.
- **gocryptfs** fournit un système de fichiers chiffré transparent basé sur FUSE: le dossier monté présente une vue lisible aux processus, tandis que le répertoire sous-jacent stocke le contenu et les noms chiffrés. L’upstream précise que les tailles de fichiers sont déductibles des tailles ciphertexts et peuvent permettre du fingerprinting. Linux est sa plateforme native; l’upstream décrit macOS comme support bêta et Windows comme une réimplémentation indépendante. Le montage dépend du support FUSE et de la disponibilité de la clé côté hôte. Ce choix peut couvrir en bloc un bind mount `hub-data`, mais ne protège pas les données pendant que le volume est monté, les sauvegardes copiées en clair ailleurs, ni les autres mounts Compose non chiffrés. La visibilité d’un mount FUSE hôte dans un bind mount Podman rootless doit être vérifiée pour le fournisseur utilisé.
- **Chiffrement hôte/volume** (par exemple LUKS sur Linux) est une autre couche qui protège tout le système de fichiers sous-jacent sans modifier les formats SQLite ou archive. Il dépend du système d’exploitation, du montage hôte, et du cycle déverrouillage/démarrage; Compose ne peut pas garantir à lui seul que le volume monté est chiffré.

L’intégration d’une de ces options et la migration automatique de données existantes ne sont pas déclarées ici comme livrées. Avant activation, la procédure doit tester un montage/déchiffrement sur un répertoire temporaire, séparer la clé du volume de données, refuser de démarrer si le stockage chiffré requis n’est pas monté, et laisser la source intacte tant que la copie chiffrée n’a pas été vérifiée. Le secret doit être sauvegardé hors du volume chiffré : perdre la clé peut rendre les données irrécupérables; conserver une copie de la clé près des ciphertexts réduit la protection contre la perte ou le vol du support.

### Suppression et récupération

- En mode WAL, le fichier `-wal` est une partie de l’état persistant de la base; il peut contenir les dernières transactions jusqu’au checkpoint et à la fermeture des connexions. SQLite recommande de laisser ses interfaces ouvrir puis fermer la base plutôt que d’effacer les sidecars directement. Les connexions simultanées peuvent retarder un checkpoint complet.
- `PRAGMA secure_delete=ON` écrase les cellules supprimées des tables ordinaires, mais SQLite avertit que les tables d’ombre de tables virtuelles (notamment FTS3/FTS5) peuvent conserver des traces. `VACUUM` reconstruit la base et peut éliminer les contenus supprimés de la copie logique, mais il n’est pas une garantie d’effacement physique sur SSD (wear-leveling), systèmes copy-on-write, snapshots système ou sauvegardes.
- Le chiffrement réduit l’exposition des fichiers hors ligne tant que la clé reste séparée et secrète; la suppression de fichiers seule n’est pas un effacement vérifiable. Une rotation de clé et la suppression de l’ancienne clé doivent tenir compte des sauvegardes et copies de ciphertext, faute de quoi ces copies restent récupérables.
- La suppression Hub retire les fichiers locaux qu’il peut attribuer au dossier et annonce une suppression partielle lorsque des snapshots locaux partagés sont retenus ou qu’une archive ArchiveBox ne peut être rattachée proprement. Une URL vers un ArchiveBox partagé ne prouve ni l’ownership de l’archive ni l’absence d’autres références; aucune suppression distante ne doit être revendiquée sans identifiant et ownership/refcount vérifiables. L’effacement dans un service tiers, ses snapshots et ses sauvegardes dépend de son opérateur.

Références officielles utilisées pour cette évaluation : [SQLCipher — design et fichiers temporaires/WAL](https://www.zetetic.net/sqlcipher/design/), [conversion d’une base SQLite en SQLCipher](https://www.zetetic.net/sqlcipher/encrypting-plaintext-databases/), [SQLCipher et Python](https://www.zetetic.net/sqlcipher/sqlcipher-python/), [licence SQLCipher](https://www.zetetic.net/sqlcipher/license/), [gocryptfs — README et plateformes](https://github.com/rfjakob/gocryptfs), [gocryptfs — threat model et fuite des tailles](https://github.com/rfjakob/gocryptfs-website/blob/master/docs/threat_model.md), [cryptsetup/LUKS](https://gitlab.com/cryptsetup/cryptsetup/-/blob/main/README.md), [SQLite `secure_delete`](https://www.sqlite.org/pragma.html#pragma_secure_delete), [SQLite `VACUUM`](https://www.sqlite.org/lang_vacuum.html), [SQLite WAL](https://www.sqlite.org/wal.html).

## 3. Intégrité cryptographique (`SHA-256 + HMAC-SHA256`)

Implémentée dans `containers/hub/vault.py` :

1. **Clé secrète locale (`hub-data/vault_secret.key`)** :
   - Générée automatiquement (`os.urandom(32).hex()`, 64 caractères hexadécimaux) au premier démarrage avec permissions POSIX **`0600`**.
2. **Formules de scellement déterministes** :
   - Le sceau historique **v1** (`compute_hmac_seal`) couvre seulement le SHA-256 du HTML, l’horodatage, l’IP VPN et la cible :
   ```python
   msg = f"{sha256_content}|{utc_timestamp}|{vpn_ip}|{target}".encode("utf-8")
   hmac_seal = hmac.new(secret_key, msg, hashlib.sha256).hexdigest()
   ```
   - Le sceau **v2** (JSON canonique avec séparation de domaine) couvre le hash du HTML, les hashes texte/capture, la date, l’IP VPN, la cible, l’URL, le titre, le dossier, l’identifiant d’archive, les chemins HTML/texte/capture et le chemin du snapshot source.
3. **Périmètre couvert** :
   - **Archives hors-ligne** (`hub-data/archives/<target_slug>/<arch_id>.{html,txt,png}`) : `sha256` calculé sur les octets bruts HTML, `hmac_seal` stocké en SQLite et inscrit dans le bloc `=== PREUVE D'INTÉGRITÉ OSINT HUB ===` du fichier `.txt`. Les archives v2 scellent le contenu, les fichiers annexes et les métadonnées décrites ci-dessus. Les archives v1 restent lisibles selon leur portée historique, mais une URL, un titre, un dossier, les chemins et les sidecars ne sont pas prouvés par le HMAC v1.
   - **Exports de dossiers** (`/api/investigations/<id>/export?format=md|json`) : scellés via `vault.seal_export_content(raw_bytes, vpn_ip, target)` (bloc texte en fin de `.md`, objet `integrity_seal` en `.json`).
4. **Audit & vérification (`verify_archive`, `verify_all_archives`)** :
   - Les statuts sont explicites : `verified` (v2 entièrement vérifiée), `legacy_content_only` (HMAC v1 vérifié dans sa portée limitée), `unsigned_legacy` (SHA-256 éventuellement correspondant, mais aucune preuve HMAC), `tampered` (incohérence attestée), `unsupported_version` et `invalid` (éléments absents ou illisibles). Seul `verified` donne `valid: true`; l’absence d’une preuve n’est pas assimilée à une altération établie. `verify-all` sépare les compteurs par état. Accessible via `POST /api/archives/<id>/verify` et `POST /api/archives/verify-all`.
   - La vérification est en lecture seule : elle ne modifie ni ne re-signe une archive historique. Une ancienne archive non vérifiée reste inchangée; l’opérateur conserve l’original et choisit explicitement toute nouvelle capture.

---

## 4. Gestionnaire de clés API (`containers/hub/apikeys.py`)

- Stockage local dans `hub-data/api_keys.json` avec écriture atomique (`.tmp` + `os.replace`) et permissions **`0600`**.
- Fournisseurs supportés : `github`, `virustotal`, `shodan`, `hunter`, `hibp`.
- La lecture du stockage durcit `HUB_DATA_DIR` à **`0700`** et `api_keys.json` à **`0600`**. Cela limite l’accès local, mais peut retirer l’accès à un autre utilisateur ou service si le volume est partagé.
- **Lecture masquée et état explicite** : `GET /api/settings/apikeys` distingue `state: "absent"`, `"valid"` et `"invalid"`; une configuration valide ne renvoie jamais les clés en clair (`••••1234`). En cas de JSON illisible ou invalide, la réponse utilise `ok:false`, `state:"invalid"` et un message générique sans chemin local ni détail du parseur.
- **Protection et récupération** : `POST /api/settings/apikeys` répond HTTP **409** avec `state:"invalid"` si le fichier n’est pas lisible/valide; il refuse l’écriture et conserve le fichier. Pour récupérer, corriger ou restaurer localement `hub-data/api_keys.json` avec un éditeur de confiance, puis rouvrir le panneau afin qu’il relise la configuration. Ne pas copier des secrets dans des tickets, dépôts ou conversations. Quand aucune clé n’est configurée, l’état `absent` reste utilisable et les champs peuvent être renseignés après le GET sain.
- **Limite au repos** : `api_keys.json` reste un JSON en clair sur disque. Les permissions ne sont pas un chiffrement; l’ajout d’un chiffrement ou d’une migration de format est hors du correctif qui protège les fichiers invalides.
- **Limite de synchronisation** : après l’écriture, `sync_keys_to_spiderfoot()` suppose que la configuration reste lisible. Une corruption concurrente immédiatement après la sauvegarde pourrait faire échouer cette synchronisation; ce scénario n’a pas été reproduit et le correctif n’élargit pas sa portée pour le traiter.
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
