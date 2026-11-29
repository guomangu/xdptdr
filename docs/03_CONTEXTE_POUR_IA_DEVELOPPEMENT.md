# 03 — Facette 2 : Contexte Technique pour Agents IA (Architecture, Invariants, API REST & MCP)

Document de référence conçu spécifiquement pour les **agents IA de développement (LLM / agents de code)** afin de comprendre, maintenir, déboguer et étendre `osint-hub` sans jamais régresser ni violer un invariant architectural.

---

## 1. Architecture système & topologie réseau

- **10 conteneurs** orchestrés par `compose.yml` et `osint-stack.sh` :
  - **Passerelle réseau unique** : `sentinel-dvpn` (`:3845`) porte `/dev/net/tun`, le Kill Switch `iptables` et publie sur `127.0.0.1` les ports opérateur (`8090`, `3845`, `5001`, `8080`, `8000`).
  - **8 conteneurs en `network_mode: "service:sentinel-dvpn"`** : `spiderfoot-osint` (`:5001`), `searxng-osint` (`:8080`), `archivebox-osint` (`:8000`), `osint-hub` (`:8090`, `128m`), `osint-socmint` (`:8091`, `192m`), `osint-renderer` (`:8092`, `384m`), `osint-forensics` (`:8093`, `128m`), `osint-tor` (`:9050` SOCKS5h interne, `96m`, `read_only: true`).
  - **LOT 1–8** : `osint-tor` expose aussi le **ControlPort `:9051`** (NEWNYM) ; deux nouveaux micro-services internes `osint-darkweb` (`:8094`, `128m`, zéro clé API) et `osint-netrecon` (`:8095`, `96m`, subfinder+httpx) ; `spiderfoot`/`archivebox`/`portainer` passent sous le **profil Compose `full`** (cœur `light` par défaut, `STACK_PROFILE=full` ou `./osint-stack.sh up full`).
  - **1 conteneur d'administration isolé (bridge local)** : `osint-portainer` (`127.0.0.1:9000`).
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
   - `HubHandler.do_GET/do_POST` délèguent à `http_router.handle_get_safe/handle_post_safe` : **toute exception de route renvoie un JSON 500 `{"ok": false, "error": ...}`** — jamais de connexion coupée sans réponse (sinon l'UI perdrait la recherche en cours). Les verrous (`_INVESTIGATE_LOCK`) sont toujours relâchés par les routes qui les prennent.
   - `perform_investigation` isole **chaque étape** (SearXNG, SpiderFoot, stockage, archives, forensics, webcheck, enrichissements, reclassification, arbre, auto-pivot) : une panne d'une étape n'abandonne plus la recherche — la réponse reste `ok: true` avec un champ `errors: [...]` et les résultats partiels sont stockés. Le **dossier est persisté immédiatement** à la création de l'`inv_id` (`_upsert_investigation`, jamais de doublon), donc une recherche interrompue se reprend sans perte via le mode incrémental (`inv_id` + `append_tokens`).
   - **Refus persistés à la relance** : `vault.store_findings` marque `triage_state/triage_status = 'rejected'` à l'insertion de tout item correspondant à un terme ou domaine de `rejected_items` (`is_rejected_value` sur url + valeur + titre) ; côté UI, `fluxAddToken(..., explicit=false)` (synchro auto de recherche) ne réintègre jamais un token `exclude` — seul un clic explicite de l'opérateur le fait.
   - `get_global_health` sonde chaque service via `_safe_probe` (jamais d'exception globale) et expose `stack_profile` (env `STACK_PROFILE` passée au conteneur hub par `compose.yml`) : en profil `light`, SpiderFoot/ArchiveBox arrêtés ne comptent pas comme erreur (pastille `Stack 1/1 (light)`).
   - `routes/__init__._modules` journalise (`print`) tout échec d'import d'un module de routes au lieu d'un 404 silencieux ; la route `/api/darkweb/search` renvoie un JSON d'erreur propre (`ok:false, results:[]`) si le service darkweb plante.

---

## 3. Contrats d'API REST complets du Hub (`containers/hub/app.py` — `127.0.0.1:8090`)

### A. Investigation unifiée, parsing multi-termes & enrichissements
| Méthode | Endpoint | Paramètres / Corps | Réponse & comportement |
| :--- | :--- | :--- | :--- |
| `GET` | `/` | — | Sert `containers/hub/index.html` (coque HTML modulaire, `Cache-Control: no-store`). |
| `GET` | `/static/<path>` | — | Sert les composants CSS/JS de `containers/hub/static/` (protégé contre la traversée de répertoire, `Cache-Control: no-store`). |
| `GET` | `/api/health` | — | État des 9 services, ports publics, stats coffre (`findings`, `archives`, `relations`, `by_category`, `terms`, `term_evidence`) et tunnel VPN actif. |
| `GET` | `/api/activity` | — | 40 derniers événements du journal temps réel unifié du Hub. |
| `GET` | `/api/terms` | `q?` (autocomplétion globale) ou `inv_id` + `kind?` (catégories du dossier) | **Spec 06 — boucle d'auto-enrichissement des termes** : sans `inv_id`, suggestions `term_index` (preuve d'abord) + indices statiques (CP → département, villes connues) ; avec `inv_id`, termes du dossier regroupés par catégorie (`location`, `postal_code`, `role`, `year`…), enrichis et triés par fréquence puis preuve. |
| `POST` | `/api/terms/confirm` | `{term, expansion?, kind?, label?, inv_id?}` | Confirmation opérateur d'un terme : **+1 preuve** dans `term_index` (`source=user_confirm`) — fiabilisation progressive. Retourne la ligne à jour. |
| `GET` | `/api/parse-target` | `q`, `preset?` | Compilateur d'Entropie (`taxonomy.parse_target_spec`) → `{ok, parsed: {kind, is_raw_dump, core_entity, sf_target, qualifiers, resolvability, tiered_tokens, execution_plan, queries_preview}}`. |
| `POST` | `/api/investigate` | `{target, name?, run_searxng?, run_spiderfoot?, run_socmint?, auto_archive?, auto_forensics?, dork_preset?, categories?, sf_usecase?, autopivot_depth?: 2, inv_id?, append_tokens?}` | Crée/persiste le dossier **avant** les appels réseau (`inv_id` déjà connu pour `executed_queries`), parse la cible composée, lance SearXNG (dorks ciblés + repli contrôlé sans guillemets si 0 résultat, en-têtes `X-Forwarded-For`/`X-Real-IP`, toujours filtré par `filter_name_collisions`), classe & trie par pertinence probabiliste, stocke en SQLite/FTS5, lance SpiderFoot sur `sf_target` (erreur isolée remontée dans `errors` si profil `light`), Web-Check, SOCMINT (`run_socmint`), GitHub API, Auto-Archive Top 5 (uniquement `S_anchor >= 0.85`), Auto-Forensics Top 3 PDF et **Auto-Pivot récursif multi-niveaux** dès que `autopivot_depth > 0` (même si SearXNG initial est vide, avec attente brève `wait_for_enrichments` des enrichissements async). Retourne `{ok, investigation, searxng, spiderfoot, correlations, tree, autopivot, auto_archiving, errors}`. **Mode incrémental (Spec 06 §6.1)** : si `inv_id` existe dans `investigations.json` et `append_tokens` est fourni, le dossier est **réutilisé** (pas de nouveau dossier), seules les requêtes delta inédites sont lancées (cache `external_call_cache` anti-doublon), les nouvelles entrées sont marquées `qual:delta_new`, la cible racine évolue (`vault.extend_investigation_root_target`) et `reclassify_investigation` met à jour `S_graph`/`S_corr` ; la réponse contient en plus `incremental: true` et `delta: {inv_id, append_tokens, new_findings, queries, reclassified}`. |
| `GET` | `/api/investigate/status` | — | **Une seule recherche à la fois** : état exposé de la recherche en cours (`running`, `target`, `inv_id`, `started_at`, `finished_at`, `ok`, `error`) pour que l'UI la ré-affiche toujours (même après rechargement, sans jamais forcer de changement d'onglet grâce à `NAV_STATE`). `POST /api/investigate` répond **409 `{ok:false, busy:true, running:{...}}`** si une recherche est déjà en cours (verrou non bloquant `_INVESTIGATE_LOCK`, toujours libéré). |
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
| `POST` | `/api/archives/<id>/verify` / `verify-all` | `{inv_id?}` | Contrôle d'intégrité cryptographique SHA-256 + HMAC-SHA256 sur disque. |

### C. Dossiers, Exports scellés, Clés API, Ponts & Passerelle MCP
| Méthode | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/api/investigations` | Liste les dossiers de `hub-data/investigations.json`. |
| `GET` | `/api/investigations/<id>/export?format=md\|json` | Export hiérarchique (arbre récursif + sommaire + annexe homonymes/bruit en `.md` ; clé `hierarchical_tree` en `.json`) scellé **HMAC-SHA256**. |
| `POST` | `/api/investigations/notes` / `delete` | Mise à jour atomique des notes ou suppression d'un dossier. |
| `POST` | `/api/investigations/save-now` | `{target?, inv_id?, name?}` | **Dossier à la volée** : crée (ou met à jour) un dossier immédiatement pendant une recherche en cours — sauvegarde reprenable plus tard même si la recherche plante ensuite. Réutilise `inv_id` si fourni, sinon crée un dossier + nœud racine Coffre. Réponse `{ok, created, investigation}`. |
| `GET` / `POST` | `/api/settings/apikeys` | Gestion masquée (`••••1234`) de `hub-data/api_keys.json` (`0600`) + synchro automatique SpiderFoot. |
| `GET`/`POST` | `/api/v1/control/*` | **Plan d'amélioration §1.3 (Sprint 2)** — API de contrôle total protégée par scopes (`X-Agent-Token`, `apikeys.py`) et auditée (`agent_audit.jsonl`) : `GET /investigations` (liste + métriques + hash d'intégrité), `POST /investigations` (créer/activer), `POST /investigations/{id}/activate|export|delete`, `GET /connectors` (catalogue + capacités + politique réseau + santé), `POST /jobs/run` + `GET /jobs/{id}` + `POST /jobs/{id}/cancel` (jobs SSE, budget, profondeur bornée), `GET /vault/{inv}/state`, `POST /vault/{inv}/entities|pivot|correlate`, `GET /ui/state`, `POST /ui/command` + `/ui/ack` (pilotage UI via SSE `control.*`), `GET /system/health` (9 conteneurs + Tor + cache), `POST /opsec/rotate-tor` + `/opsec/policy`. Logique dans `control_service.py`, routes dans `routes/control_api_routes.py`. |
| `GET` / `POST` | `/api/cache/stats` / `/api/cache/clear` | Statistiques et purge optionnelle du cache persistant `external_call_cache` (SearXNG, SOCMINT, Web-Check, Forensics). |
| `GET` / `POST` | `/api/spiderfoot/*` & `/api/sentinel/*` | Ponts transparents vers SpiderFoot (`:5001`) et Sentinel dVPN (`:3845`). |
| `POST` | `/api/mcp` | Passerelle **JSON-RPC 2.0 MCP** (`protocolVersion: 2024-11-05`) exposant **17 outils** (9 historiques + plan de contrôle §1.5 : `list_connectors`, `run_investigation_job`, `pivot_on_entity`, `add_vault_evidence`, `control_ui_view`, `highlight_graph_node`, `rotate_tor_circuit`, `seal_and_export_dossier`) + **4 resources** `xdptdr://ui/state`, `xdptdr://investigations/active`, `xdptdr://vault/active/graph`, `xdptdr://system/health` (`resources/list`, `resources/read`). Sans logique métier propre : délégation à `control_service.py` + audit `agent_audit.jsonl`. |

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
-- Cache persistant des appels externes réussis (SearXNG, Maigret, Holehe, Web-Check, Forensics)
external_call_cache(
  call_key TEXT PRIMARY KEY, engine TEXT NOT NULL, query_norm TEXT NOT NULL,
  response_json TEXT NOT NULL, result_count INTEGER DEFAULT 0,
  created_at TEXT NOT NULL, hit_count INTEGER DEFAULT 0, last_hit_at TEXT NOT NULL
);
```

---

## 5. Commandes de validation obligatoires pour les agents IA

```bash
# 1. Contrôle syntaxique complet (shell + Python) + suite de tests unitaires
bash -n osint-stack.sh
sh -n sentinel-entrypoint.sh
python3 -m py_compile containers/hub/*.py containers/hub/connectors/*.py containers/sentinel/webui.py containers/socmint/*.py containers/renderer/*.py containers/forensics/forensics.py containers/darkweb/*.py containers/netrecon/*.py
python3 -m unittest discover -s tests -v
find containers tests -name "__pycache__" -exec rm -rf {} +
podman-compose -f compose.yml config >/dev/null

# 2. Rebuild & redéploiement du Hub
podman build -t localhost/osint-hub:local -f containers/hub/Containerfile containers/hub
podman-compose -f compose.yml up -d --no-build --force-recreate osint-hub
```
