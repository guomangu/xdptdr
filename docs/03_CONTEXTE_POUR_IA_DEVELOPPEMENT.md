# 03 — Facette 2 : Contexte Technique pour Agents IA (Architecture, Invariants, API REST & MCP)

Document de référence conçu spécifiquement pour les **agents IA de développement (LLM / agents de code)** afin de comprendre, maintenir, déboguer et étendre `osint-hub` sans jamais régresser ni violer un invariant architectural.

---

## 1. Architecture système & topologie réseau

- **12 services** déclarés par `compose.yml` : le profil `light` en démarre 9 (`sentinel-dvpn`, `osint-hub`, SearXNG, SOCMINT, Renderer, Forensics, Tor, Darkweb et NetRecon). Le profil `full` ajoute SpiderFoot, ArchiveBox et Portainer.
  - Dix services partagent le namespace réseau de `sentinel-dvpn`; Portainer utilise son propre réseau et son port opérateur est lié à `127.0.0.1:9000`.
  - Neuf images sont construites depuis les Containerfiles du projet; SearXNG, ArchiveBox et Portainer utilisent trois images amont. Les ports opérateur publiés sont liés à `127.0.0.1`.
- **Communication inter-services** :
  - Tous les services partageant `service:sentinel-dvpn` se parlent en **loopback `127.0.0.1:<port>`**.
  - Les variables `HTTP_PROXY`, `HTTPS_PROXY`, `http_proxy`, `https_proxy`, `ALL_PROXY`, `all_proxy` sont vidées dans `compose.yml` et contournées côté Python via `urllib.request.build_opener(urllib.request.ProxyHandler({}))`.

---

## 2. Invariants critiques (NE JAMAIS CASSER)

1. **Zéro dépendance `pip` dans `osint-hub` et `sentinel-dvpn/webui.py` & Front-end modulaire (≤ 500 lignes/fichier)** :
   - Tous les modules de `containers/hub/` (`app.py`, `http_router.py`, `investigation_service.py`, `export_service.py`, `vault.py`, `vault_schema.py`, `vault_crypto.py`, `vault_correlator.py`, `raw_extractor.py`, `pivot_playbooks.py`, `sse_bus.py`, `taxonomy.py`, `tree_engine.py`, `webcheck.py`, `deep_sources.py`, `darkweb.py`, `apikeys.py`, `mcp_server.py`, `tor_control.py`, `keyless_cache.py`, `keyless_providers.py`, `connector_result.py`, `vault_storage.py` et le package `connectors/`) reposent **exclusivement sur la bibliothèque standard Python 3.11**.
   - Tout nouveau fichier `.py` ajouté dans `containers/hub/` **DOIT** être ajouté via une directive `COPY` explicite dans `containers/hub/Containerfile`. (y compris les packages `connectors/`, `routes/` et le dossier `data/` via `COPY connectors|routes|data /opt/osint-hub/...`)
   - **Façades de ré-exportation (plan §2)** : `app.py`, `vault.py`, `taxonomy.py`, `tree_engine.py` restent les points d'entrée importables ; la logique est éclatée dans `routes/`, `vault_entities.py`/`vault_timeline.py`/`vault_graph.py`, `tree_scoring.py`/`tree_builder.py` et `data/taxonomy_rules.json`. Les sous-modules accèdent à l'état partagé via `import <façade> as A` (`A.X` résolu à l'appel, compatible avec le monkeypatching des tests) ; ne jamais copier les globales dans les sous-modules.
   - L'interface graphique centrale est **strictement modulaire orientée composants** (`containers/hub/index.html` + `containers/hub/static/css/*.css` + `containers/hub/static/js/*.js`), **sans bundler**, live-mounted dans `compose.yml`, et **chaque fichier front-end doit rester ≤ 500 lignes** (vérifié automatiquement par `tests/test_modular_ui.py`).
2. **Portabilité totale par copier-coller** :
   - Zéro chemin absolu codé en dur dans les sources. Toutes les données résident dans `HUB_DATA_DIR=/data` (`./hub-data`).
   - Les migrations SQLite dans `vault.init_db()` doivent être **100 % idempotentes** (`_ensure_column` + `CREATE INDEX IF NOT EXISTS` après ajout des colonnes).
3. **Rétrocompatibilité ascendante stricte** :
   - Préserver les 6 catégories historiques (`identity`, `contact`, `infra`, `document`, `leak`, `web`), la colonne `dedup_key UNIQUE`, la table `relations` et les signatures HMAC-SHA256.
   - `vault.classify_finding(...)` reste rétrocompatible `(cat, tags)` tout en déléguant à `taxonomy.classify_and_tag(...)`.
4. **Budget mémoire & gestion cache** :
   - `osint-hub` est plafonné à `mem_limit: 128m`. Le cache d'arbres dans `tree_engine.py` est un LRU borné à **16 entrées**, invalidé systématiquement sur toute écriture SQLite (`store_findings`, `merge_findings`, `archive_url`, `reclassify_investigation`).
   - La table `term_index` (boucle d'auto-enrichissement des termes) reste bornée : termes normalisés ≤ 80 caractères, sources plafonnées à 12, pas de contenu brut stocké — aucun impact sur le budget `128m`.
5. **Arrêt propre `SIGTERM`** :
   - `app.py` et `webui.py` interceptent `SIGTERM`/`SIGINT` pour quitter sans délai de 10 s sous Podman.
6. **Spécificités amont vérifiées** :
   - **SpiderFoot 4.0** : header `Accept: application/json` requis sur `/startscan` ; usecase `"all"` en minuscules, `"Passive"`/`"Footprint"`/`"Investigate"` avec majuscule ; noms/pseudos encadrés de guillemets doubles (`sf_target`) ; `/scanstatus` retourne le statut à l'index `5`.
   - **OpenVPN 2.7 + OpenSSL 3.5** : voir [05_INFRASTRUCTURE_SECURITE_MICROSERVICES_ET_INTEGRITE.md](05_INFRASTRUCTURE_SECURITE_MICROSERVICES_ET_INTEGRITE.md).
7. **Fiabilité HTTP & persistance des décisions (corrections fiabilité)** :
   - `HubHandler.do_GET/do_POST` délèguent à `http_router.handle_get_safe/handle_post_safe`. Une erreur interne HTTP renvoie un message générique et un `correlation_id`; aucune exception, route détaillée ni donnée de requête n’est renvoyée. Les verrous (`_INVESTIGATE_LOCK`) sont toujours relâchés par les routes qui les prennent.
   - `perform_investigation` isole **chaque étape** (SearXNG, SpiderFoot, stockage, archives, forensics, webcheck, enrichissements, reclassification, arbre, auto-pivot) : une panne d'une étape n'abandonne plus la recherche — la réponse reste `ok: true` avec un champ `errors: [...]` et les résultats partiels sont stockés. Le **dossier est persisté immédiatement** à la création de l'`inv_id` (`_upsert_investigation`, jamais de doublon), donc une recherche interrompue se reprend sans perte via le mode incrémental (`inv_id` + `append_tokens`).
   - **Refus persistés à la relance** : `vault.store_findings` marque `triage_state/triage_status = 'rejected'` à l'insertion de tout item correspondant à un terme ou domaine de `rejected_items` (`is_rejected_value` sur url + valeur + titre) ; côté UI, `fluxAddToken(..., explicit=false)` (synchro auto de recherche) ne réintègre jamais un token `exclude` — seul un clic explicite de l'opérateur le fait.
   - `GET /api/health` isole les sondes par service et expose `stack_profile`; les clés de services sont `sentinel`, `spiderfoot`, `searxng`, `archivebox`, `socmint`, `renderer`, `forensics`, `tor`, `darkweb` et `netrecon`. Les composants du profil `full` peuvent être arrêtés quand le profil `light` est actif.
   - `routes/__init__._modules` journalise (`print`) tout échec d'import d'un module de routes au lieu d'un 404 silencieux ; la route `/api/darkweb/search` renvoie un JSON d'erreur propre (`ok:false, results:[]`) si le service darkweb plante.

---

## 3. Contrats d'API REST complets du Hub (`containers/hub/app.py` — `127.0.0.1:8090`)

### Erreurs HTTP/MCP et diagnostic corrélé

Les erreurs internes HTTP 500 utilisent une enveloppe générique `{ok:false, error:"Une erreur interne est survenue.", correlation_id:"<16 caractères hexadécimaux minuscules>"}`. L’erreur 502 du renderer conserve le statut 502, le même message générique et `error_kind:"renderer_unavailable"`. Les réponses 4xx et leurs `error_kind` restent distinctes et ne sont pas transformées en erreur 500. Une erreur interne JSON-RPC conserve le code `-32603`, le message `Erreur interne.` et place l’identifiant dans `error.data.correlation_id`.

Le `correlation_id` peut être rapproché de l’événement d’activité du Hub; si ce journal n’est pas disponible, le diagnostic est écrit sur stderr. Le contexte interne corrélable se limite à l’identifiant, la méthode HTTP sûre, un groupe de route statique et la classe d’exception. Les access logs ne gardent que le statut et la méthode. Aucune réponse HTTP/MCP ni message utilisateur ne révèle le texte de l’exception, le chemin, la query string, le corps ou les paramètres de requête. Les nouvelles lignes `agent_audit.jsonl` ne gardent que `ts`, `actor` authentifié (contrôles retirés, 80 caractères max), `tool`, `scope`, `ok` et `duration_ms`; `params` sont réduits à leur forme/compte, `result` à un outcome/shape, et seuls `error_kind` allowlistés et `correlation_id` valides sont conservés. `add_vault_evidence` conserve une catégorie canonique ou `other`, jamais la valeur libre `entity_type`. Une erreur de pivot transmet un message générique et l’identifiant séparé dans SSE et `action.ack`; `queue.error_msg` ne contient que le texte générique et l’identifiant. `read_audit()` n’a pas d’appelant API/UI actuel. La rétention et la rotation de `agent_audit.jsonl` ne sont pas décidées : les lignes existantes sont des preuves append-only et ne doivent pas être supprimées ou réécrites rétroactivement. Elles ne sont pas projetées par l’API/UI.

L’UI conserve son toast accessible `#toast` (`role="status"`, `aria-live="polite"`) et utilise `textContent`. Pour un 5xx HTTP avec identifiant valide, elle affiche le message générique suivi du texte copiable `Référence : <correlation_id>`; l’objet API garde `error` générique séparé de `correlation_id`. Elle n’expose aucun détail interne. Aucun identifiant n’est ajouté aux réponses 4xx ou aux succès.

### A. Investigation unifiée, parsing multi-termes & enrichissements
| Méthode | Endpoint | Paramètres / Corps | Réponse & comportement |
| :--- | :--- | :--- | :--- |
| `GET` | `/` | — | Sert `containers/hub/index.html` (coque HTML modulaire, `Cache-Control: no-store`). |
| `GET` | `/static/<path>` | — | Sert les composants CSS/JS de `containers/hub/static/` (protégé contre la traversée de répertoire, `Cache-Control: no-store`). |
| `GET` | `/api/health` | — | Instantané des 10 entrées de services (`sentinel`, `spiderfoot`, `searxng`, `archivebox`, `socmint`, `renderer`, `forensics`, `tor`, `darkweb`, `netrecon`), profil Compose, ports, statistiques du coffre et état du tunnel. Les services `full` peuvent être arrêtés en profil `light`. |
| `GET` | `/api/activity` | — | 40 derniers événements du journal temps réel unifié du Hub. |
| `GET` | `/api/terms` | `q?` (autocomplétion globale) ou `inv_id` + `kind?` (catégories du dossier) | **Spec 06 — boucle d'auto-enrichissement des termes** : sans `inv_id`, suggestions `term_index` (preuve d'abord) + indices statiques (CP → département, villes connues) ; avec `inv_id`, termes du dossier regroupés par catégorie (`location`, `postal_code`, `role`, `year`…), enrichis et triés par fréquence puis preuve. |
| `POST` | `/api/terms/confirm` | `{term, expansion?, kind?, label?, inv_id?}` | Confirmation opérateur d'un terme : **+1 preuve** dans `term_index` (`source=user_confirm`) — fiabilisation progressive. Retourne la ligne à jour. |
| `GET` | `/api/parse-target` | `q`, `preset?` | Compilateur d'Entropie (`taxonomy.parse_target_spec`) → `{ok, parsed: {kind, is_raw_dump, core_entity, sf_target, qualifiers, resolvability, tiered_tokens, execution_plan, queries_preview}}`. |
| `POST` | `/api/investigate` | `{target, name?, run_searxng?, searxng_engines?: string[], run_external_enrichments?: boolean, run_spiderfoot?, run_socmint?, auto_archive?, auto_forensics?, dork_preset?, categories?, sf_usecase?, autopivot_depth?: 2, inv_id?, append_tokens?}` | Crée/persiste le dossier **avant** les appels réseau (`inv_id` déjà connu pour `executed_queries`), parse la cible composée et exécute SearXNG selon `run_searxng`. `run_external_enrichments` est un garde global des enrichissements automatiques hors SearXNG. La réponse conserve `enrichment_status` et les autres champs historiques, puis ajoute `enrichment_controls`, `enrichment_job_id` (identifiant opaque), `tracked_enrichment_status`, `enrichment_tasks` (noms autorisés, état et compteurs) et `autonomous_monitors` (indicateurs booléens SpiderFoot/AutoPivot). Le suivi applicatif utilise `pending`, `running`, `complete` ou `failed`; il reflète les callbacks réels des tâches et n'est pas marqué complet au seul démarrage d'un thread. **Mode incrémental (Spec 06 §6.1)** : si `inv_id` existe dans `investigations.json` et `append_tokens` est fourni, le dossier est **réutilisé** (pas de nouveau dossier), seules les requêtes delta inédites sont lancées (cache `external_call_cache` anti-doublon), les nouvelles entrées sont marquées `qual:delta_new`, la cible racine évolue (`vault.extend_investigation_root_target`) et `reclassify_investigation` met à jour `S_graph`/`S_corr` ; la réponse contient en plus `incremental: true` et `delta: {inv_id, append_tokens, new_findings, queries, reclassified}`. |
| `GET` | `/api/investigate/status` | `job_id?` identifiant opaque | Sans `job_id`, conserve le comportement single-flight historique et expose l'état de la recherche principale (`running`, `target`, `inv_id`, `started_at`, `finished_at`, `ok`, `error`) pour que l'UI la ré-affiche après rechargement. Le champ additif `status.enrichment_job_id` contient uniquement l'identifiant opaque du job associé tant qu'il est `pending` ou `running`, y compris après le retour du POST principal; il est absent lorsque le job est terminal ou expiré. Avec un unique `job_id` valide, retourne uniquement la projection du suivi (`enrichment_job_id`, `tracked_enrichment_status`, `enrichment_tasks`, `autonomous_monitors`), sans cible ni résultats. Identifiant mal formé ou répété : **400 générique**; inconnu/expiré : **404 générique**. Le registre est en mémoire, borné, avec TTL appliqué aux tâches terminales; sa durée de conservation après redémarrage n'est pas garantie. SpiderFoot et AutoPivot conservent leurs endpoints de statut séparés; les indicateurs du job ne signifient pas que ces moniteurs sont terminés. `POST /api/investigate` répond **409 `{ok:false, busy:true, running:{...}}`** si une recherche principale est déjà en cours (verrou non bloquant `_INVESTIGATE_LOCK`, toujours libéré). |
| `GET` | `/api/stream` | `inv_id`, header `Last-Event-ID?` | **Lot 4 — Bus Server-Sent Events (SSE)** (`sse_bus.py`, `deque(maxlen=256)` par `inv_id`, `: ping` toutes les 15 s) : diffuse `action.ack`, `finding.upserted`, `triage.updated`, `pivot.progress`, `tree.invalidated` vers `07c-async-actions.js`. |
| `POST` | `/api/actions/dispatch` | `{inv_id, action, payload, client_seq}` | **Lot 4 — Dispatcher unifié de micro-actions asynchrones (`202 Accepted`)** sur `ThreadPoolExecutor(max_workers=4)` indépendant de `_INVESTIGATE_LOCK` (jamais 409 busy) avec déduplication en vol (`_INFLIGHT_ACTIONS`). Actions : `pivot_entity`, `archive_url`, `enrich_deep`, `webcheck`, `socmint`, `forensics`, `triage_set`, `triage_reject_source`, `confirm_term`. |
| `GET` | `/api/pivot-queue` / `/api/extracted-entities` | `inv_id`, `status?` / `finding_id?` | Lecture de la file persistante `pivot_queue` (Lot 3) et des entités extraites des textes bruts `extracted_entities` (Lot 2). |
| `POST` | `/api/investigate/autopivot` | `{inv_id, max_depth?: 2, max_pivots?: 5, min_confidence?: 0.55}` | Auto-pivot récursif multi-niveaux (1..5) classé du plus probable au moins probable, dédupliqué via `autopivot_history` et croisant SearXNG + SOCMINT + Web-Check + BFS entre chaque niveau. |
| `POST` | `/api/investigate/autopivot/stop` | `{inv_id}` | Demande l'arrêt gracieux d'un auto-pivot récursif en cours (réveille aussi un worker en pause). |
| `POST` | `/api/investigate/autopivot/pause` / `resume` | `{inv_id}` | **Mise en pause / reprise** de l'auto-pivot : aucune requête externe pendant la pause, les pivots déjà faits (`autopivot_history`) ne sont jamais refaits à la reprise. |
| `GET` | `/api/investigate/autopivot/status` | `inv_id` | État détaillé (`running`, `paused`, `stop_requested`, `stop_reason`, `current_level`, `max_depth`, `current_entity`, `pivots`, `findings_added`, `correlations_count`, `log`). |
| `POST` | `/api/webcheck` | `{url, inv_id?, target?}` | Audit passif TLS/X.509 SAN, HTTP headers, technologies, Analytics IDs, `robots.txt` & `security.txt` + injection Coffre. |
| `POST` | `/api/socmint/lookup` | `{target, mode?: "auto"\|"username"\|"email", inv_id?}` | Appel `socmint-worker` (`:8091` Maigret / Holehe) + injection Coffre. |
| `POST` | `/api/forensics/inspect` | `{url, inv_id?, target?}` | Appel `doc-forensics` (`:8093` ExifTool + Poppler + OCR) + injection Coffre. |
| `POST` | `/api/deep/enrich` | `{source: "git"\|"pgp"\|"crtsh"\|"wayback"\|"telegram"\|"pastes"\|"all", query, inv_id?, target?, platform?, is_dead?}` | Déclenche les connecteurs Deep Web gratuits sans clé API (`deep_sources.py`) + injection Coffre. |
| `POST` | `/api/darkweb/search` | `{query?, onion_url?, allow_onion_fetch?: false, inv_id?, target?}` | Mode passif Ahmia par défaut (`domain:darkweb`, `src:ahmia`), ou mode actif `.onion` v3 opt-in via SOCKS5h (`osint-tor:9050`) scellé `SHA-256 + HMAC-SHA256`. |
| `POST` | `/api/darkweb/search` *(LOT 2)* | idem + moteurs `darkweb:8094` d'abord | Le micro-service `darkweb` (Ahmia/Torch/Haystak/Tor66, zéro clé) est interrogé **d'abord** ; repli sur le mode passif local Ahmia si indisponible. Chaque hit publie `darkweb_hit` (SSE) + ingère un `ConnectorResult` dans le Coffre. |
| `POST` | `/api/socmint/callback` | `ConnectorResult` ou `{results: [...]}`, `inv_id?` (corps ou query string) | **LOT 4** — réception des hits streamés par `socmint-worker` (`/enum/*`) : ingestion Coffre + SSE `socmint_hit` + `finding.upserted`. |
| `POST` | `/api/archive/snapshot` | `{url, inv_id?, target?, use_tor?}` | **LOT 6** — snapshot SingleFile (HTML autonome gzip + SHA-256) via `renderer:8092/snapshot`, analyse forensique `forensics:8093/inspect-local`, preuve `hub-data/snapshots/` scellée HMAC-SHA256 dans le Coffre (`vault.store_snapshot_archive`). |
| `POST` | `/api/pivot/zero-key` | `{inv_id, entity_type, entity_value, max_depth?, target?}` | **LOT 7** — playbook `zero_key_auto_pivot` : BFS de pivots zero-key (socmint/darkweb/keyless), profondeur max 3, dédup `(type, valeur)` par investigation, résultats en `pivot_queue`. |
| `POST` | `/api/deep/enrich` | `source` += `keyless` \| `internetdb` \| `ripestat` \| `doh` \| `otx` \| `connectors` | **LOT 3/5** — sources publiques zero-key (`keyless_providers.py`) ou exécution via le registre de connecteurs auto-découverts (`connectors/registry.py`, zero-key d'abord). |

**Contrat des états de `/api/investigate` :** `search_status` et `enrichment_controls.searxng.status` décrivent uniquement la recherche SearXNG synchrone (`not_run`, `no_results`, `results` ou `degraded`); un état terminal ici ne signifie pas que l'investigation globale est terminée. Le `enrichment_status` de premier niveau résume les enrichissements connus à la fin du POST (`pending` si des enrichissements ont été lancés en arrière-plan, `degraded` en cas d'erreur/incomplétude, sinon `complete`). `tracked_enrichment_status` suit uniquement les workers avec callbacks enregistrés et peut rester `running` après la fin de la recherche principale; il ne couvre pas SpiderFoot/AutoPivot, dont `autonomous_monitors` signale la demande sans annoncer leur fin. Le `searxng.enrichment_status` imbriqué décrit seulement l'état des moteurs SearXNG. Un identifiant de suivi expiré ou introuvable répond 404 et ne vaut pas confirmation de fin.

#### Annuaire Sentinel

`GET /api/sentinel/nodes?free=1` relaie la requête vers `GET /api/nodes?free=1` de l’interface Sentinel. Cette interface interroge en lecture seule l’API REST LCD Sentinel `GET /sentinel/node/v3/nodes?status=1`; elle utilise les endpoints publics documentés dans la [référence REST](https://docs.sentinel.co/apis/interact-rest) et la [liste officielle des endpoints](https://docs.sentinel.co/networks/endpoints), avec une allowlist statique et des redirections HTTPS limitées aux hôtes documentés. Les listes statiques RPC Sentinel, VPN Gate et LCD sont distinctes et partagées entre le backend et `sentinel-entrypoint.sh`. Leurs noms sont résolus en IPv4 avant `OUTPUT DROP`; les IP RPC seules sont autorisées en TCP/26657 et TCP/9090 (et TCP/443), tandis que les IP VPN Gate et LCD ne sont autorisées qu'en TCP/443. Aucune règle n'ouvre ces ports globalement. Les autres destinations et ports restent soumis au kill switch et à la politique du tunnel. Pour `free=1`, chaque appel consulte au plus 100 nœuds actifs en pages d'au plus 10. La réponse JSON LCD amont contient directement `nodes` et `pagination`; `pagination.next_key` pilote la continuation via `pagination.key`, avec `pagination.offset` en repli. Le fournisseur choisi sur la première page reste épinglé pendant tout le scan, y compris les segments repris; si une page suivante échoue, le résultat est fermé sans basculer vers un autre hôte.

La requête LCD n'active pas `pagination.count_total=true`. `pagination.total` est donc ignoré, même s'il est présent et vaut `"0"`; il n'est ni validé ni conservé dans le curseur. Sans `next_key`, les pages intermédiaires peuvent avancer par offset; une page finale plus courte que la taille demandée termine le catalogue. En revanche, une page pleine atteignant la limite de 100 sans `next_key` (et sans total fiable, puisqu'il n'est pas demandé ni utilisé) ne prouve pas qu'une continuation existe : le résultat échoue fermé avec `page_error` et sans `next_cursor`.

La continuation d'un scan gratuit utilise le paramètre de query `cursor` sur les deux routes : `GET /api/nodes?free=1&cursor=<jeton>` et `GET /api/sentinel/nodes?free=1&cursor=<jeton>`. Il s'agit d'un jeton aléatoire opaque URL-safe (32 octets), validé côté serveur, limité à 8 192 caractères et sans caractères de contrôle; aucune option d'hôte ou d'URL n'est exposée au client. Le Hub transmet le jeton à l'interface Sentinel. L'état de continuation est conservé uniquement en mémoire dans un registre plafonné à 1 024 jetons, pendant 30 minutes au plus; chaque jeton est à usage unique et ne survit pas au redémarrage du processus. Sa valeur est masquée dans les journaux d'accès Sentinel et Hub.

Une réussite garde le champ `output` historique et fournit les métadonnées scalaires `verified_free_node_count`, `nodes_checked`, `unknown_price_count` et `truncated`. `next_cursor` n'est renvoyé qu'après un segment réussi de 100 nœuds lorsqu'un `pagination.next_key` valide confirme qu'une suite existe; `pagination.total` n'est jamais utilisé à cette fin. Une fin de catalogue ne renvoie pas de `next_cursor`. Un jeton inconnu, rejoué, expiré ou mal formé répond avec `status: "invalid_cursor"`; une erreur de page, de transport ou de schéma répond avec `status: "page_error"`. Ces erreurs ne contiennent qu'un message générique dans `error` et dans `output` (identique à `error`), sans adresse ni `remote_addrs`, curseur, compteurs, fournisseur/URL ou détail brut.

Sur `page_error`, `error_kind` est limité à `command_failed`, `json_missing`, `json_invalid`, `schema_invalid`, `internal_error` ou `upstream_error`. Le proxy Hub ne relaie que ces valeurs et omet toute valeur inconnue. Une erreur n'expose jamais la réponse brute d'un fournisseur, des adresses, des compteurs partiels ou un curseur; le message `error`/`output` reste générique.

`upstream_error` indique une enveloppe JSON de passerelle reconnue structurellement dans une réponse HTTP 2xx, pas par son texte libre. `cloudflare_error` doit valoir exactement `true`; `error_code` doit être un entier positif (pas un booléen) ou une chaîne de 1 à 64 caractères sans contrôle. Il faut aussi au moins deux champs structurels de corroboration valides : `error_category`, `error_name`, `ray_id` et `what_you_should_do` doivent être des chaînes de 1 à 256 caractères sans contrôle; `retryable` et `owner_action_required` doivent être des booléens exacts. Un champ texte générique `error` seul ne suffit pas. Après une enveloppe reconnue, le scan essaie les autres sources LCD autorisées; toute page valide trouvée ensuite l'emporte. Si aucune source n'a fourni de page valide et qu'une enveloppe reconnue a été vue, le résultat final préfère `upstream_error` aux autres erreurs (`command_failed`, `json_missing`, `json_invalid` ou `schema_invalid`). Les erreurs HTTP/transport restent `command_failed`; une réponse 2xx dont le contenu ne correspond ni à une page ni à une enveloppe reconnue reste `schema_invalid`. L’enveloppe amont elle-même n’est jamais renvoyée.

`free=1` ne renvoie que les nœuds dont les schedules `gigabyte_prices` et `hourly_prices` sont présents, lisibles et explicitement nuls pour chaque `base_value`; `denom` doit aussi être lisible. Les tarifs absents ou mal formés restent inconnus et ne sont jamais assimilés à zéro. En cas d’échec de page ou de réponse JSON inattendue, le résultat reste fermé : aucune sortie brute, URL d’hôte ou détail technique de transport n’est renvoyé à l’API/UI. Les règles de pare-feu ont été validées par des tests simulés; lors d’un jalon ultérieur, un conteneur rootless sous pasta a aussi démarré, passé le healthcheck local et confirmé OUTPUT DROP ainsi qu’un préflight synthétique d’échec de règle. Son unique candidat a été rejeté avant le démarrage d’OpenVPN (`profile_rejected`); aucun tunnel, aucune route VPN ni aucun egress via VPN n’a été validé, et le motif détaillé reste inconnu. La lecture de l’annuaire ne confirme pas à elle seule qu’un tunnel ou le kill switch fonctionne; aucun nœud dVPN Sentinel n’est connecté.

L’auto-connexion VPN Gate locale se déclenche par `POST /api/autoconnect`; `GET /api/autoconnect/status` expose l’état asynchrone. Pour un rejet par le parseur OpenVPN strict, `error_kind` reste le code générique `profile_rejected` utilisé par l’UI et l’état ajoute `profile_rejection_kind`, limité à `none`, `base64_invalid`, `utf8_invalid`, `candidate_invalid`, `remote_invalid`, `remote_candidate_mismatch`, `directive_rejected`, `inline_invalid`, `size_limit`, `required_fields_missing`, `configuration_invalid`, `internal_error` ou `cleanup_failed`. Ce sous-code ne contient ni directive, hôte, adresse, profil, secret ni texte d’exception; le rendu UI continue d’utiliser le message générique associé à `error_kind`. Le sous-code décrit uniquement la branche du parseur synthétiquement observée, pas la cause d’un rejet historique dont le profil n’est plus disponible.

`run_external_enrichments` est facultatif et vaut `true` par défaut, afin de préserver le comportement historique. Le même champ est accepté par l'outil MCP `osint_investigate`. Quand il vaut `false`, une requête SearXNG demandée (`run_searxng`) reste disponible, mais les enrichissements automatiques hors SearXNG sont ignorés : SpiderFoot, SOCMINT et ses variantes, Auto-Archive, forensics, Web-Check, Gravatar/dHash, enrichissements entreprises/ORCID, GitHub, sources deep et keyless, Auto-Pivot, rotation VPN Sentinel automatique et sondes locales de santé non nécessaires. Ce garde n'empêche pas la création ou la mise à jour du dossier ni la persistance locale des résultats/faits/candidats issus de SearXNG et des termes associés à l'investigation. Les paramètres historiques `run_spiderfoot`, `run_socmint`, `auto_archive`, `auto_forensics` et `autopivot_depth` ne réactivent pas ces tâches lorsque le garde vaut `false`.

`searxng_engines` est accepté par REST et par MCP `osint_investigate` sous forme d'un tableau de 0 à 5 chaînes uniques issues de l'allowlist `google cse`, `duckduckgo`, `braveapi`, `mojeek`, `startpage`, `github`; ce sont les noms exacts attendus par SearXNG. Sur l'image épinglée `2026.12.12-24d2ed53d`, un contrôle local `/config` avec une configuration synthétique et les overrides Mojeek/Startpage a montré 79 moteurs actifs sur 260. Parmi l'allowlist, Google CSE, DuckDuckGo, Mojeek et Startpage étaient actifs; BraveAPI était inactif. Ce constat décrit cette image et cette configuration seulement : le préflight doit toujours vérifier l'instance réellement utilisée. Dans cette image, GitHub est actif et son module upstream annonce `require_api_key: false`; il recherche des dépôts publics via l'API GitHub, pas des profils utilisateurs ni des coordonnées. Il peut apporter des traces de projets ou d'organisations, sans garantir une adresse e-mail ou un téléphone. Les moteurs actifs hors allowlist sont spécialisés (par exemple actualités, images, recherche académique, dictionnaire ou traduction) et ne constituent pas tous des sources générales pertinentes pour l'identité. Le fichier de configuration versionné `searxng-data/settings.yml` active Mojeek et Startpage (`inactive: false`, `disabled: false`), qui ne nécessitent pas de clé. Une configuration locale préexistante peut différer des defaults versionnés; dans ce cas, le préflight échoue fermé jusqu'à ce que le moteur demandé soit activé dans cette configuration. Google CSE et Brave ne sont utilisables que si SearXNG les a effectivement chargés comme actifs; le préflight empêche donc l'utilisation d'un moteur absent ou inactif. L'omission du champ ou une liste vide (`[]`) conserve le comportement général historique. Avec une sélection explicite non vide, le Hub omet `categories`, puis vérifie `/config` avant toute recherche et exige que chaque moteur demandé soit présent et actif. Si un moteur manque ou est inactif, l'API renvoie un état dégradé sans envoyer `/search`; SearXNG ne peut donc pas remplacer silencieusement une sélection sans moteur actif par les moteurs généralistes. Les réponses ne gardent que les résultats attribués exclusivement à un moteur demandé; les résultats non attribuables ou issus d'un moteur non demandé sont rejetés, y compris ceux du cache. Une valeur scalaire, hors allowlist, dupliquée ou une liste de plus de cinq moteurs est rejetée : REST répond HTTP 400 et MCP retourne `{ok:false,error}`. Sans sélection explicite, le filtre `categories` historique reste appliqué. Même en sélection stricte, la disponibilité des sources peut laisser `search_status: "degraded"`.

La clé HMAC domain-separated de `external_call_cache` inclut la requête, les catégories et les moteurs; son empreinte opaque pseudonymise la clé de cache, mais ne chiffre ni le JSON réponse ni les autres colonnes. Changer de moteurs ne crée donc ni collision de cache ni besoin de migration.

`executed_queries` utilise une migration idempotente marquée `executed_queries_scoped_hmac_v1`. Elle remplace la déduplication historique par une signature HMAC-SHA256 versionnée et domain-separated, calculée avec le secret local sur le dossier (`inv_id`), le moteur et la requête canonique. Les lignes en collision après canonicalisation sont regroupées en conservant le compteur et la date les plus élevés; `query_norm` legacy est privilégié et `query_raw` ne sert de repli que lorsqu’il manque. Après migration, `query_raw` est vidé dans toute la table et l’écriture ne conserve pas de texte brut. L’API conserve le nom de champ `query_norm`, mais sa valeur est désormais l’empreinte opaque; elle ne projette que `id`, `inv_id`, `engine`, `query_norm`, `result_count` et `executed_at`, sans `query_raw`. Le HMAC est une pseudonymisation déterministe, pas du chiffrement ou une anonymisation. Au rechargement, `fluxLoadInv` ne précharge pas l’historique via `GET /api/vault/executed-queries`. Le `qSig` composé reste en mémoire uniquement après une recherche réussie pour éviter un doublon pendant la session; il n’est pas restauré depuis le serveur et ne constitue pas l’autorité persistante. `filter_unexecuted_queries` côté serveur décide la déduplication par dossier et moteur.

`external_call_cache` expire 24 h après son dernier `created_at` (un hit seul ne prolonge pas le TTL). L’initialisation, la lecture et l’écriture purgent les entrées expirées; le cache est borné globalement par base à 512 entrées et 32 MiB cumulés de JSON UTF-8, avec éviction des entrées les moins récemment utilisées. Une entrée est limitée à 400 000 octets. Ce budget compte les payloads JSON, pas les pages, index, journaux ni autres surcoûts SQLite. Les réponses JSON restent en clair dans SQLite et peuvent contenir des informations comme une DOB. SQLite utilise WAL et des permissions privées, mais la purge du cache et la migration de `executed_queries` ne garantissent pas l’effacement physique des anciennes valeurs dans les pages libérées, les fichiers WAL/SHM ou les sauvegardes; aucune expiration ou suppression automatique des sauvegardes n’est promise.

La réponse REST et MCP ajoute `enrichment_controls` sans retirer les champs de réponse existants. Sa forme est `{searxng: {requested: boolean, status: <search_status>, engines: string[]}, external_enrichments: {requested: boolean, status: "enabled"|"ignored"}, automatic_tasks_suppressed: string[]}`. `searxng.status` recopie le `search_status` de SearXNG; `searxng.engines` reflète les moteurs explicitement demandés et vaut `[]` si `searxng_engines` est absent ou vide; `external_enrichments.status` vaut `enabled` si le garde est actif et `ignored` s'il est désactivé. En mode limité, `automatic_tasks_suppressed` contient les identifiants stables `spiderfoot`, `socmint`, `auto_archive`, `forensics`, `webcheck`, `gravatar_dhash`, `person_enrich`, `github`, `deep_sources`, `keyless_sources`, `auto_pivot`, `sentinel_vpn_rotation` et `service_health_probes`; cette liste est vide lorsque les enrichissements sont activés. L'identifiant `github` dans cette liste désigne l'enrichissement GitHub direct hors SearXNG; il ne désactive pas une recherche SearXNG explicitement sélectionnée avec `searxng_engines: ["github"]`.

Pour les recherches par nom, contact ou emploi, chaque requête généraliste conserve la source brute dédupliquée, la forme ISO `YYYY-MM-DD`, six variantes numériques jour/mois (`DD<sep>MM<sep>YYYY` et `D<sep>M<sep>YYYY`, avec `<sep>` `/`, `-` ou `.`), ainsi que `D Month YYYY`, `Month D, YYYY` et `D mois YYYY` avec le mois écrit en anglais ou en français. Aucune variante numérique mois/jour ni aucun essai de repli sans DOB n'est lancé. Le comportement général des requêtes sans date de naissance reste inchangé.

#### Enrichissements ORCID et entreprises : règles d’attribution

ORCID est un enrichissement facultatif configuré par l’administrateur avec `ORCID_CLIENT_ID` et `ORCID_CLIENT_SECRET`. `compose.yml` transmet ces variables uniquement au service `hub`; elles ne sont pas intégrées dans l’image ni transmises aux autres services. Le Hub utilise OAuth `client_credentials` avec le scope `/read-public`; le jeton est gardé en mémoire du processus. Si les deux variables sont absentes ou si la configuration est partielle, aucune requête ORCID n’est lancée : la fonction renvoie `0` et l’activité du Hub indique un avertissement générique `warn`, sans détail du fournisseur. Aucune recherche étendue ne part sans jeton. Le cache utilise l’engine `orcid:authenticated-v2`, avec `cache_filter` limité à `target_kind`, `query` et `name_tokens`; ORCID ne recherche pas par date de naissance et le mois n’entre pas dans la clé. L’ancien cache ORCID n’est pas repris. Les e-mails ORCID ne sont ni mis en cache ni ajoutés aux découvertes ordinaires : ils deviennent des candidats de contact distincts en attente de revue (`pending`), liés au `finding_id` exact du profil source (`orcid-authenticated-v2`) et marqués `identity_match=candidate_match` après correspondance exacte des tokens du nom. Cette correspondance exacte ne confirme pas la personne : le profil reste une source associée (`RELATED_SOURCE`) et n’apporte aucune preuve d’affiliation. La décision de revue porte sur l’e-mail uniquement. Les identifiants sont fournis par l’administrateur : l’application ne les demande pas et ne les crée pas. Les credentials de la Public API sont personnels, soumis aux [conditions officielles ORCID](https://info.orcid.org/public-client-terms-of-service/), réservés à un usage non commercial et interdits dans le cadre d’un produit ou service générant des revenus. Vérifier ces conditions avant d’activer l’intégration; les credentials ne sont pas partageables.

L’enrichissement des entreprises utilise l’API officielle Recherche d’Entreprises. Pour son endpoint `/search`, les filtres de partie prenante sont `nom_personne`, `prenoms_personne`, `date_naissance_personne_min`, `date_naissance_personne_max` et `type_personne`; ce dernier vaut `dirigeant` ou `elu`. La requête textuelle passe par `q`, et `per_page` est limité à 25. Les dates de naissance acceptent `aaaa-mm-jj` ou `aaaa-mm`, mais le jour éventuel est ignoré : la recherche reste au mois près. Le connecteur cible les dirigeants (`type_personne=dirigeant`) et vérifie côté Hub les mandataires de chaque résultat. Pour une cible personne, il essaie les deux ordres prénom/nom et ne fixe min=max qu’au mois de naissance fourni. Une relation `AFFILIATED_WITH` n’est créée que si les critères exacts de personne et de mois concordent avec un dirigeant; elle représente un mandat légal, jamais un emploi salarié. Pour une organisation explicitement identifiée (type d’organisation, forme juridique, SIREN ou SIRET), la requête utilise `q` seule et les résultats restent des sources `RELATED_SOURCE`, sans filtre personne ni rattachement à l’identité. Une simple dénomination d’entreprise sans type d’organisation explicite, forme juridique ou SIREN/SIRET peut rester ambiguë selon le parseur actuel; même dans ce cas, les enregistrements restent `RELATED_SOURCE` et ne sont jamais présentés comme une affiliation de la personne. Une cible textuelle ou keyword ambiguë utilise également `q` seule. Ces données ne forment pas un annuaire des salariés. Le Hub ne doit pas déduire un jour ou une année absents; une date limitée au mois peut encore confondre deux homonymes nés le même mois et ne prouve aucune relation d’emploi. Les champs et limites sont dans la [spécification OpenAPI officielle](https://recherche-entreprises.api.gouv.fr/openapi.json).

### B. Coffre OSINT, Arbre Récursif, Taxonomie, Graphe & Archives
| Méthode | Endpoint | Paramètres / Corps | Réponse & comportement |
| :--- | :--- | :--- | :--- |
| `GET` | `/api/vault/tree` | `inv_id?`, `q?`, `tags?` (CSV), `family?`, `axis?` (`profiles`\|`identity`\|`art`\|`time`\|`rarity`\|`evidence`), `min_split?` (`6`), `max_depth?` (`7`) | Retourne `{ok, inv_id, target, root_axis, stats, tree, profiles, labels, correlations}` (arbre récursif multi-paliers + pivot 6 axes + cache LRU). Chaque feuille porte `display_chips`, `tags_count`, `validated_count`, `created_at_ext`/`updated_at_ext`/`closed_at_ext`/`external_uid`/`ref_year`. Chaque nœud identité/cluster et chaque profil porte `reliability` (`{reliability_pct, sources_count, validated_sum, tags_sum, max_confidence}`) ; `stats.reliability` agrège la **chaîne de fiabilité globale** (`sources_total`, `sources_corroborated`, `validated_sum`, `reliability_pct`). |
| `GET` | `/api/vault/profiles` | `inv_id?` | Arbre hiérarchique des profils probabilistes (`Profil` → `Sous-Profil` → `Sous-Sous-Profil`, `chance_pct`, `dominant_profile`, `soft_candidates`). |
| `POST` | `/api/vault/profiles/confirm` | `{inv_id?, finding_id, profile_path, action: "confirm"\|"reject"}` | Valide ou écarte une hypothèse de sous-profil ambiguë et invalide le cache LRU. |
| `GET` | `/api/investigations/<id>/portrait` | — | Portrait Auto-Assemblé (API/MCP uniquement — la carte auto-résumé a été retirée de l'UI) : `dominant_profile`, `unique_keys`, `art_distribution`, `temporal_bounds`, `locations`, `unresolved_conflicts`, **`reliability`** — chaîne de fiabilité quantifiée du dossier). |
| `GET` | `/api/vault/tags` | `inv_id?`, `family?` | Retourne `{ok, inv_id, total, by_type, by_domain, by_family, labels}` pour la barre bi-axiale. |
| `POST` | `/api/vault/reclassify` | `{inv_id?}` | Recalcule tags multi-axes, scores $S_{\text{anchor}} / S_{\text{graph}} / C$, familles $P_0$, clusters $P_1$ et réindexe `vault_fts`. |
| `GET` | `/api/vault/search` | `q?`, `category?`, `inv_id?`, `tags?` (CSV) | Recherche FTS5 (fallback `LIKE`) filtrable par catégorie historique et/ou tags multi-axes (`type:*`, `domain:*`, `qual:*`, `family:*`). Chaque finding est enrichi de `display_chips`, `tags_count`, `validated_count` (micro-tags cliquables + fiabilité quantifiée du flux). |
| `GET` | `/api/vault/graph` | `inv_id?`, `signal_only?` (`0\|1`) | Retourne `{ok, nodes, edges, timeline, correlations}` (avec `signal_only=1`, ne conserve que `target_root`, `family:direct` et `family:ecosystem`). |
| `GET` | `/api/vault/correlations` | `inv_id?` | Corrélations critiques (`severity: "high"` ou `"pivot"`). |
| `GET` | `/api/vault/conflicts` | `inv_id?` | Liste les paires `CONFLICTS_WITH` (actives et arbitrées) avec métadonnées des nœuds. |
| `POST` | `/api/vault/conflict/resolve` | `{inv_id?, src_id, dst_id, action: "confirm_homonym"\|"force_merge"}` | Arbitrage humain explicite : confirme deux homonymes distincts (`qual:human_verified_homonym`) ou lève le conflit et fusionne. |
| `POST` | `/api/vault/merge` | `{keep_id, merge_id}` | Fusionne deux nœuds dans SQLite, réassigne les relations, met à jour FTS5 et invalide le cache d'arbre. |
| `POST` | `/api/vault/sync-spiderfoot` | `{scan_id, inv_id?, target?}` | Importe et classifie jusqu'à 500 événements SpiderFoot dans le Coffre. |
| `POST` | `/api/archive` / `/api/archive/batch` | `{url, title?, inv_id?, target?, visual_capture?}` ou `{urls: [...], inv_id?, target?}` | Capture hors-ligne via VPN (HTML + texte + PNG optionnel), scellement HMAC-SHA256, tag `qual:archived_offline`, envoi ArchiveBox. |
| `GET` | `/api/archives` / `/api/archives/<id>/view` | `inv_id?` / `mode=text\|html\|png` | Liste ou lecture 100 % hors-ligne des archives capturées. |
| `POST` | `/api/archives/<id>/verify` / `verify-all` | `{inv_id?}` | Retourne `verification_status` (`verified`, `legacy_content_only`, `unsigned_legacy`, `tampered`, `unsupported_version` ou `invalid`), `valid` (vrai uniquement pour une v2 entièrement vérifiée), `tampered`, les correspondances SHA/HMAC et la portée déclarée. v1 signée reste à portée limitée (empreinte, date, IP VPN, cible; métadonnées et sidecars non scellés comme en v2); v1 sans HMAC reste non vérifiée même si son SHA-256 correspond. `verify-all` fournit des compteurs distincts pour chaque état. Les versions inconnues échouent fermées. Ces routes sont en lecture seule : aucune archive historique n’est automatiquement modifiée ou re-signée. |

### C. Dossiers, Exports scellés, Clés API, Ponts & Passerelle MCP
| Méthode | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/api/investigations` | Liste les dossiers de `hub-data/investigations.json`. |
| `GET` | `/api/investigations/<id>/export?format=md\|json` | Export hiérarchique (arbre récursif + sommaire + annexe homonymes/bruit en `.md` ; clé `hierarchical_tree` en `.json`) scellé **HMAC-SHA256**. |
| `POST` | `/api/investigations/notes` / `delete` | Mise à jour atomique des notes ou suppression d'un dossier. |
| `POST` | `/api/investigations/save-now` | `{target?, inv_id?, name?}` | **Dossier à la volée** : crée (ou met à jour) un dossier immédiatement pendant une recherche en cours — sauvegarde reprenable plus tard même si la recherche plante ensuite. Réutilise `inv_id` si fourni, sinon crée un dossier + nœud racine Coffre. Réponse `{ok, created, investigation}`. |
| `GET` / `POST` | `/api/settings/apikeys` | GET distingue `state: "absent"`, `"valid"` et `"invalid"`; les clés valides sont masquées (`••••1234`). POST met à jour `hub-data/api_keys.json` (`0600`) et synchronise SpiderFoot. Si la configuration est invalide/illisible, GET renvoie `ok:false`, `state:"invalid"` et un message générique; POST répond HTTP 409 avec cet état sans modifier le fichier. |
| `GET`/`POST` | `/api/v1/control/*` | API machine protégée par `X-Agent-Token` et scopes, sans exception anonyme : lectures `read_only`; actions d’investigation `analyst`; commandes d’interface `ui_pilot`; suppression, OPSEC et gestion des tokens `admin_opsec`. Appels audités dans `agent_audit.jsonl`; voir `routes/control_api_routes.py` et `http_router.py` pour le mapping exact des routes. |
| `POST` / `GET` | `/api/v1/control/jobs/run`, `/api/v1/control/jobs/<id>`, `/api/v1/control/jobs/<id>/cancel` | Lancement (`analyst`, HTTP 202), lecture de `job_status` (`read_only`) et demande d’annulation (`analyst`). GET expose les états `queued`, `running`, `cancel_requested`, `done`, `error` ou `cancelled`. Une demande acceptée renvoie `status:"cancel_requested"` et ne renseigne pas `finished_at`; le statut terminal `cancelled` et l’événement SSE `job.cancelled` ne sont publiés qu’après observation de la demande par le worker et sortie de ses opérations. Un connecteur ou pivot synchrone déjà engagé n’est pas interruptible: ses résultats retournés sont conservés/ingérés, puis aucune nouvelle opération ne démarre. Une erreur pendant une opération active termine en `error`/`job.failed`. Répéter une demande ou annuler un état terminal est idempotent. |
| `GET` / `POST` | `/api/cache/stats` / `/api/cache/clear` | Statistiques et purge optionnelle du cache persistant `external_call_cache` (SearXNG, SOCMINT, Web-Check, Forensics). |
| `GET` / `POST` | `/api/spiderfoot/*` & `/api/sentinel/*` | Ponts transparents vers SpiderFoot (`:5001`) et Sentinel dVPN (`:3845`). |
| `POST` | `/api/mcp` | Passerelle **JSON-RPC 2.0 MCP** (`protocolVersion: 2024-11-05`) exposant **17 outils** (9 historiques + plan de contrôle §1.5 : `list_connectors`, `run_investigation_job`, `pivot_on_entity`, `add_vault_evidence`, `control_ui_view`, `highlight_graph_node`, `rotate_tor_circuit`, `seal_and_export_dossier`) + **4 resources** `xdptdr://ui/state`, `xdptdr://investigations/active`, `xdptdr://vault/active/graph`, `xdptdr://system/health`. `initialize`, `tools/list` et `resources/list` sont réservés au same-origin local; `tools/call` et `resources/read` exigent `X-Agent-Token` et scope. Les appels sans provenance navigateur exigent aussi un token. Délégation à `control_service.py` + audit `agent_audit.jsonl`; voir §1.5 et §3 pour les scopes. |

Si le panneau Clés API signale une configuration invalide, les champs restent vides et verrouillés; le texte de l’erreur n’expose ni chemin ni détail du parseur. Corriger ou restaurer localement `hub-data/api_keys.json` avec un éditeur de confiance, sans copier les secrets dans un ticket, un dépôt ou une conversation, puis rouvrir le panneau. Une configuration absente est un état pris en charge et permet de repartir sans clé. Le fichier reste en clair au repos.

Les scopes de `tools/call` sont appliqués par nom d’outil :

| Scope | Outils MCP |
| :--- | :--- |
| `read_only` | `osint_search_vault`, `osint_get_tree`, `osint_get_correlations`, `osint_explain_investigation`, `osint_parse_entropy`, `osint_get_portrait`, `list_connectors` |
| `analyst` | `osint_investigate`, `osint_archive_url`, `run_investigation_job`, `pivot_on_entity`, `add_vault_evidence`, `seal_and_export_dossier` |
| `ui_pilot` | `control_ui_view`, `highlight_graph_node` |
| `admin_opsec` | `osint_vpn_rotate`, `rotate_tor_circuit` |

`resources/read` exige `read_only`. Le bootstrap se fait hors bande dans le conteneur Hub, et le token n’est affiché qu’une fois : `podman exec -it osint-hub python3 /opt/osint-hub/apikeys.py issue-token --name local-operator --scopes admin_opsec`. La création et la révocation ultérieures passent par `/api/v1/control/agents/tokens` et `/api/v1/control/agents/tokens/revoke`, sous `admin_opsec`. Les appels MCP de méthode inconnue sont refusés avec le scope `read_only`.

---

## 4. Schéma SQLite (`hub-data/osint_vault.db`, mode WAL + FTS5)

```sql
-- Table findings (colonnes historiques + migrations multi-axes)
findings(
  id TEXT PRIMARY KEY, inv_id TEXT, target TEXT, source TEXT,
  category TEXT, tags TEXT, title TEXT, value TEXT, url TEXT, snippet TEXT,
  engine TEXT, created_at TEXT, archive_id TEXT, dedup_key TEXT UNIQUE,
  confidence REAL DEFAULT 0.85, observed_at TEXT,
  family TEXT DEFAULT 'family:ecosystem',
  cluster_id TEXT DEFAULT '',
  data_type TEXT DEFAULT 'type:web_page',
  data_domain TEXT DEFAULT 'domain:web_presence',
  anchor_score REAL DEFAULT 0.50,
  avatar_dhash TEXT DEFAULT '',
  created_at_ext TEXT DEFAULT '',   -- Date de création source (ISO-8601 UTC)
  updated_at_ext TEXT DEFAULT '',   -- Dernière activité / modification source
  closed_at_ext  TEXT DEFAULT '',   -- Date de fermeture / expiration / HTTP 410
  external_uid   TEXT DEFAULT '',   -- Identifiant numérique immuable de plateforme
  specificity_tier     TEXT DEFAULT 'tier:common',
  specificity_score    REAL DEFAULT 0.40,
  art_domain           TEXT DEFAULT 'art:general',
  temporal_era         TEXT DEFAULT 'era:date_inconnue',
  triage_state         TEXT DEFAULT 'untriaged', -- untriaged | validated | rejected (Lot 4)

-- Lot 2 : entités structurées et mots-clés extraits des textes bruts (raw_extractor.py)
extracted_entities(
  id INTEGER PRIMARY KEY AUTOINCREMENT, inv_id TEXT NOT NULL, finding_id TEXT NOT NULL,
  entity_type TEXT NOT NULL, value_raw TEXT NOT NULL, value_norm TEXT NOT NULL,
  tier TEXT DEFAULT 'tier:characteristic', context_score REAL DEFAULT 0.50,
  snippet_ctx TEXT DEFAULT '', promoted_to_pivot INTEGER DEFAULT 0, created_at TEXT NOT NULL,
  UNIQUE(inv_id, finding_id, entity_type, value_norm)
);

-- Lot 3 : file persistante de pivots multi-connecteurs (pivot_playbooks.py)
pivot_queue(
  id INTEGER PRIMARY KEY AUTOINCREMENT, inv_id TEXT NOT NULL,
  entity_type TEXT NOT NULL, entity_raw TEXT NOT NULL, entity_norm TEXT NOT NULL,
  source_finding_id TEXT DEFAULT '', priority_score REAL DEFAULT 0.50,
  depth INTEGER DEFAULT 1, status TEXT DEFAULT 'pending',
  connectors_run TEXT DEFAULT '[]', findings_produced INTEGER DEFAULT 0,
  error_msg TEXT DEFAULT '', created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
  UNIQUE(inv_id, entity_type, entity_norm)
);
  vitality_state       TEXT DEFAULT 'vitality:date_inconnue',
  characteristics      TEXT DEFAULT '[]',
  primary_profile_path TEXT DEFAULT '',
  profile_hypotheses   TEXT DEFAULT '[]'
);
-- Index : idx_findings_cat, idx_findings_inv, idx_findings_target,
--         idx_findings_inv_family, idx_findings_inv_cluster,
--         idx_findings_inv_art, idx_findings_inv_tier, idx_findings_inv_profile

-- Table archives
archives(
  id TEXT PRIMARY KEY, inv_id TEXT, target TEXT, url TEXT, title TEXT,
  sha256 TEXT, vpn_ip TEXT, captured_at TEXT, html_path TEXT, text_path TEXT,
  text_excerpt TEXT, size_bytes INTEGER, archivebox_sent INTEGER DEFAULT 0,
  hmac_seal TEXT DEFAULT '', screenshot_path TEXT DEFAULT ''
);

-- Table relations (graphe orienté dédupliqué)
relations(
  id INTEGER PRIMARY KEY AUTOINCREMENT, inv_id TEXT NOT NULL,
  src_finding_id TEXT NOT NULL, relation_type TEXT NOT NULL,
  dst_finding_id TEXT NOT NULL, confidence REAL DEFAULT 0.85,
  evidence TEXT DEFAULT '', created_at TEXT NOT NULL,
  UNIQUE(inv_id, src_finding_id, relation_type, dst_finding_id)
);

-- Index plein-texte FTS5 (inclut les tags normalisés type:*, domain:*, qual:*, family:*)
vault_fts USING fts5(ref_type, ref_id, target, category, title, content);

-- Historique persistant des pivots automatiques (anti-redondance multi-sessions)
autopivot_history(
  id INTEGER PRIMARY KEY AUTOINCREMENT, inv_id TEXT NOT NULL,
  entity_norm TEXT NOT NULL, entity_raw TEXT NOT NULL, entity_type TEXT NOT NULL,
  depth INTEGER DEFAULT 1, score REAL DEFAULT 0.0, findings_added INTEGER DEFAULT 0,
  created_at TEXT NOT NULL, UNIQUE(inv_id, entity_norm)
);

-- Index des termes auto-enrichi (boucle CP <-> ville <-> département + boucle nom+prénom
-- via vault.learn_name_pairing : « guillaume anguenot » apprend guillaume ↔ anguenot,
-- kind='name', libellé « Nom complet : ... » ; alimentée par les requêtes saisies
-- (chaque clic « Rechercher » alimente la boucle et rattache les termes au dossier inv_id)
-- et les contenus ingérés ; +1 preuve par co-occurrence ou confirmation)
term_index(
  term_norm TEXT PRIMARY KEY, kind TEXT DEFAULT '', label TEXT DEFAULT '',
  expansions TEXT DEFAULT '[]',          -- JSON: expansions apprises (ex. ["colmar","haut-rhin"])
  evidence INTEGER DEFAULT 1,            -- nombre de preuves cumulées
  sources TEXT DEFAULT '', inv_id TEXT DEFAULT '',
  first_seen TEXT, last_seen TEXT
);

-- LOT 1 : cache keyless persistant dans hub-data/keyless_cache.db (SQLite WAL, TTL par source,
--   géré par keyless_cache.py ; rotation Tor NEWNYM sur 403/429 via tor_control.py)
-- Cette base distincte est versionnée et scoped par inv_id. La clé de requête est un HMAC
-- domain-separated; le payload JSON reste en clair. Le parent est 0700, la DB et ses
-- sidecars 0600; la purge par dossier et le TTL suppriment les entrées logiques, sans
-- chiffrement au repos ni garantie d'effacement physique des blocs du support.
-- Au premier démarrage avec l'ancien schéma, la DB de cache dérivable et ses sidecars
-- sont invalidés/supprimés puis recréés. Aucune base du coffre n'est affectée.
-- Cache persistant des appels externes réussis (SearXNG, Maigret, Holehe, Web-Check, Forensics)
external_call_cache(
  call_key TEXT NOT NULL, inv_id TEXT NOT NULL DEFAULT '', engine TEXT NOT NULL,
  query_norm TEXT NOT NULL, response_json TEXT NOT NULL, result_count INTEGER DEFAULT 0,
  created_at TEXT NOT NULL, hit_count INTEGER DEFAULT 0, last_hit_at TEXT NOT NULL,
  PRIMARY KEY(inv_id, call_key)
);
```

---

## 5. Tests CI, contrôles locaux et déploiement

### Tests sans données runtime ni trafic externe

La commande reproductible utilisée par la CI est :

```bash
python3 tests/run_ci.py
```

Le runner utilise une allowlist de tests synthétiques, installe sa garde réseau avant l’import des modules, autorise les sockets uniquement sur loopback et limite les connexions SQLite à son répertoire temporaire. Les tests Chromium utilisent `--network=none`. Le Hub et ses tests n’ont pas de dépendance Python externe. Pour une exécution locale, Node.js peut être absent (smoke test JavaScript ignoré) et Podman reste optionnel (smoke test conteneurisé ignoré); la CI installe Node.js **22.24.0** et exécute les contrôles JavaScript. Le smoke test Chromium est exécuté si Podman est disponible. Ne remplacez pas cette commande par une découverte globale des tests tant que les fixtures des modules historiques hors allowlist n’ont pas été revues.

Contrôles statiques complémentaires (ne démarrent pas les services) :

```bash
bash -n osint-stack.sh
sh -n sentinel-entrypoint.sh
python3 -m compileall -q containers/hub containers/common containers/renderer containers/forensics containers/socmint containers/darkweb containers/netrecon containers/sentinel
for f in containers/hub/static/js/*.js; do node --check "$f"; done
```

### Déploiement

`./osint-stack.sh` démarre le profil `light`; `./osint-stack.sh up full` démarre aussi SpiderFoot, ArchiveBox et Portainer. `./osint-stack.sh update` compare l’empreinte SHA-256 du contexte (chemins triés, types, modes et contenu, ou cible des liens symboliques) stockée sous le label `io.xdptdr.build-context-sha256`, reconstruit les images dont l’empreinte diffère, puis recrée les conteneurs concernés. Ces commandes peuvent télécharger des images et démarrer les services; elles ne font pas partie des tests CI. Pour construire les images hors-ligne, provisionnez-les à l’avance et utilisez `./osint-stack.sh export-images` puis `./osint-stack.sh import-images` sur la machine cible.

Après un démarrage ou une mise à jour réussis, le script sonde `GET http://127.0.0.1:${HUB_PORT:-8090}/` avant d’afficher les URL, sur le même chemin que le healthcheck déclaré dans `containers/hub/Containerfile`. Le délai total `HUB_READY_TIMEOUT_SECONDS` vaut 120 secondes par défaut (bornes autorisées : 1–900); `HUB_READY_POLL_INTERVAL_SECONDS` vaut 2 secondes par défaut (bornes : 1–10). Ce test confirme uniquement que la réponse HTTP de l’interface du Hub est disponible; il ne teste pas ses API, le tunnel VPN ni les fournisseurs et services optionnels. En cas de timeout, le script retourne une erreur sans arrêter les conteneurs; consultez `./osint-stack.sh status` et `./osint-stack.sh logs osint-hub`.

Les contextes de build sont définis par `compose.yml` et `osint-stack.sh`. En particulier, Hub, Renderer et Forensics utilisent `containers/` comme contexte afin d’inclure les modules partagés; utilisez le script de déploiement pour éviter un contexte incomplet.

### Entrées de build reproductibles

Les bases des Containerfiles et les trois images amont sont fixées à un tag de version et à un digest OCI SHA-256. Les digests des bases sont des index multi-architecture; le tag aide à identifier la version, le digest détermine les octets demandés.

| Source | Référence verrouillée |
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

- **Paquets Debian** : les Containerfiles Forensics, Renderer, SpiderFoot et Tor utilisent l’archive snapshot officielle `20261212T000000Z`; les versions demandées sont exactes et APT conserve sa vérification des signatures et des hashes.
  Les sources HTTP du snapshot ne désactivent pas cette vérification cryptographique.
- **Python** : les dépendances applicatives de Darkweb, SOCMINT et SpiderFoot sont épinglées par version et hash SHA-256 dans les locks de build.
  SpiderFoot est téléchargé depuis son dépôt officiel au commit `0f815a203afebf05c98b605dba5cf0475a0ee5fd`.
  Ses `setuptools`/`wheel` sont hashés et installés avant les dépendances; pip utilise `--no-build-isolation --require-hashes --no-compile` pour empêcher les dépendances PEP 517 flottantes.
- **NetRecon** : `go.mod` et `go.sum` verrouillent les modules; le build exécute `go mod download all`, `go mod verify` puis `go install -mod=readonly` avec `GOTOOLCHAIN=local`.
- **Sentinel** : `containers/sentinel/apk.lock` décrit les versions et SHA-256 des APK pour `x86_64` et `aarch64`.
  Le build télécharge les artefacts versionnés depuis Alpine v3.24/main, vérifie le hash de chaque fichier et utilise `apk add --no-network`.
  Les signatures APK sont contrôlées avec les clés de l’image Sentinel verrouillée; le build ne consulte pas d’index apk mutable.
- **Horodatages d’image** : `osint-stack.sh` construit les images locales en format Docker avec `--timestamp 0`.
  Les neuf images locales ont chacune été construites deux fois sans cache avec les mêmes entrées verrouillées; pour chaque paire, le digest du manifest et toutes les couches concordent.
  Les healthchecks Docker ont été conservés.

La vérification rootless a utilisé Podman 5.8.11 et `podman build --pull=always --network=host --format docker --timestamp 0 --no-cache`, avec le contexte Compose prévu.
`--network=host` a servi uniquement aux téléchargements officiels nécessaires pendant le build; aucun service ou conteneur applicatif n’a été démarré.
Les digests ci-dessous sont ceux des manifests Docker locaux produits par cette vérification, pas des artefacts de release.

| Image construite | Plateforme vérifiée | Digest du manifest Docker | Couches |
| :--- | :--- | :--- | ---: |
| Hub | `linux/amd64` | `sha256:69711c991317cf607b9a363ca737a477e81a42168a69d8755504293cf9003803` | 47 |
| Forensics | `linux/amd64` | `sha256:088b8e2ad02e5d630f1082431a9f77c96742e465678fe55ab7e2e450f63d0774` | 5 |
| Tor | `linux/amd64` | `sha256:98c9ca1f25d4b0f7b3ca439959b07e857c2124ccfdf34e21d8e67f45a6307d1f` | 2 |
| Renderer | `linux/amd64` | `sha256:2d60c4678ba50db87f95ed3d8f4f0418603119babf5f958dc814deabb76bc3f5` | 9 |
| Sentinel | `linux/amd64` | `sha256:999de9febb30312ebd546365f1fe0a1bb899bbf2af6ca04995b396d9ef8ba4d9` | 12 |
| Sentinel | `linux/arm64` (QEMU) | `sha256:3ddf0aa7da3dd2710d98263750dd24c39fee8523af8288d5e7208563280adc92` | 12 |
| SOCMINT | `linux/amd64` | `sha256:c6e49efbb2cb658f81ac7f8ca045d97ffb0c610933ea4c6f7c7b6cd1155c48e9` | 10 |
| SpiderFoot | `linux/amd64` | `sha256:71dd4d51d829fc31cb0efe417531314de59d99ab78dc50de8bc65cff494fb78e` | 10 |
| Darkweb | `linux/amd64` | `sha256:6956395631580993f490b82ae5f372dc7754541d9bac940bab201a377f8203fa` | 12 |
| NetRecon | `linux/amd64` | `sha256:fa78d0f189ff9fec338ebda1f7fad491e451adb2ff75ef19fccd6abea27386ec` | 10 |

Les huit services locaux autres que Sentinel ont seulement été vérifiés sur amd64.
Les digests OCI de leurs images de base sont multi-architecture, mais cela ne valide pas les builds arm64 de ces services.
Les actions et versions de langage de la CI sont épinglées, mais son runner utilise le label hébergé mutable `ubuntu-24.04`.
Les URL APK Sentinel sont versionnées et vérifiées par hash; si Alpine retire un artefact, le build échouera sans accepter un contenu différent.
Les résultats bit à bit sont limités à l’environnement, à la plateforme et au format de build précisés ici.

Le contexte de build fingerprinté contrôle les fichiers locaux, pas les entrées externes. La CI synthétique se lance avec `python3 tests/run_ci.py`; elle n’effectue aucune recherche OSINT et ne démarre pas la stack. Pour une restauration hors-ligne, exportez et transférez les images déjà provisionnées plutôt que de les retélécharger.
