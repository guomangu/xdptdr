# Audit du projet xdptdr

Date : 13 décembre 2026  
Périmètre : code et documentation versionnés de l’API, de la recherche, du stockage, de la sécurité, du déploiement, des tests et de l’interface.

## Méthode et limites

Audit statique en lecture seule, réparti entre les couches backend, stockage, frontend et tests. Aucun fichier runtime (base, cache, archive, clé ou `.env`) n’a été consulté; aucune recherche d’identité, aucun test, build ou lint n’a été exécuté pendant cette phase. Les défauts décrits comme des risques à reproduire ne sont pas présentés comme des exploitations constatées.

La revue visuelle BrowserOS n’a pas été exécutée : le Hub n’était pas démarré et `127.0.0.1:8090` refusait la connexion. Le serveur sera démarré dans un environnement temporaire isolé pour les phases d’utilisation et d’UX.

## Constats prioritaires

### P1 — Sécurité, confidentialité et intégrité

1. **Routes API historiques sans contrôle d’accès cohérent.** L’authentification `X-Agent-Token` existe pour `/api/v1/control/*`, mais pas dans les handlers historiques d’investigation et de connecteurs. Le Hub écoute sur `0.0.0.0`; Compose publie ses ports sur `127.0.0.1`, ce qui limite mais ne neutralise pas les risques d’accès local et de CSRF, à reproduire. `containers/hub/routes/control_api_routes.py:28`; `routes/investigations_routes.py:89`; `routes/connectors_routes.py:40`; `containers/hub/app.py:3090`; `compose.yml:37-42`.

2. **SSRF possible via des URL fournies par requête.** Webcheck, archivage, Chromium et forensics transmettent des URL à des clients réseau sans contrôle visible de résolution privée, ni garde complète sur les redirections. Accès réel à des services internes non testé. `containers/hub/routes/connectors_routes.py:40,149,203`; `webcheck.py:34,248`; `containers/renderer/renderer.py:31`; `containers/forensics/forensics.py:113`.

3. **Injection possible dans du JavaScript inline.** Des valeurs de résultat sont interpolées dans `onclick` après `esc()`, qui échappe le HTML et non un littéral JavaScript. Le défaut de contexte est confirmé; l’exécution dépend d’une donnée malveillante et n’a pas été reproduite. `static/js/07-search-bar.js:252,279-287`; `01-core.js:12-14`.

4. **Schémas d’URL non filtrés dans des liens de résultat.** L’échappement HTML ne bloque pas des protocoles actifs. La provenance nécessaire à une exploitation n’a pas été vérifiée. `static/js/10-native-feed.js:256,260`; `04-vault-tree.js:159`; `08-personal-tree.js:178,335`; `11-events-init.js:34`.

5. **Suppression incomplète des dossiers.** La suppression retire l’entrée de l’index JSON, mais les tables, résultats, archives et exports peuvent rester sur disque; un chemin historique n’exige pas de confirmation. `routes/investigations_routes.py:216-220`; `control_service.py:182-203`; `vault_schema.py:12-193`.

6. **Données en clair et permissions non garanties.** SQLite, réponses externes et archives ne sont pas chiffrées par ces modules. HMAC garantit une intégrité limitée, pas la confidentialité. Le code ne fixe pas les permissions privées de la base et des archives et ne resserre pas celles d’une clé HMAC déjà présente. `vault_storage.py:29-45,105-133`; `vault_timeline.py:121-133`; `vault_crypto.py:18-30`.

7. **Fuite de contexte entre dossiers via l’index des termes.** La clé primaire est le terme normalisé seul, les suggestions ne sont pas filtrées par dossier et l’apprentissage conserve le premier `inv_id`. `vault_schema.py:122-133`; `vault_entities.py:811-825,895-914,990-1010`.

8. **Scellement des archives incomplet.** Le HMAC ne couvre pas l’URL, le titre et l’identifiant du dossier. Pour les fichiers texte, la vérification se limite à la présence de la chaîne HMAC. `vault_crypto.py:34-37`; `vault_timeline.py:295-329`.

### P1 — Qualité des recherches d’identité

9. **Plan de recherche général trop court et non spécialisé.** Le preset général produit au plus deux requêtes; le parcours immédiat classe surtout les titres, URL et extraits. Les enrichissements entreprise ciblent peu de sociétés et leurs dirigeants, ORCID les profils académiques. Le faible rappel pour les coordonnées et emplois est probable, mais la couverture réelle doit être mesurée. `investigation_service.py:26-90`; `app.py:623,662,1183`.

10. **Les téléphones ne sont pas remontés par le résumé d’entités.** L’extracteur identifie notamment e-mails, IP et domaines, mais n’a pas de champ téléphone. `investigation_service.py:93-112`.

11. **La recherche peut annoncer sa fin avant les enrichissements.** Les enrichissements sont lancés dans des threads détachés et ne sont pas inclus dans le statut de fin de `/api/investigate`. `app.py:1328-1357,2508,2608`.

12. **Risque d’attribution ORCID à un homonyme.** Jusqu’aux cinq premiers résultats et leurs e-mails sont stockés sans contrôle de correspondance du nom, avec une confiance élevée. `app.py:1271-1306`.

13. **Affiliation professionnelle non étayée possible.** Le connecteur entreprise peut créer une relation `AFFILIATED_WITH` avec confiance 0,65 même sans correspondance de dirigeant; il couvre peu les salariés ordinaires. `app.py:1196-1244`.

14. **Le filtre d’homonymes peut écarter des résultats pertinents.** Il élimine les pages qui ne contiennent pas le nom complet ou son ordre inversé. Le repli n’est tenté qu’avant le filtre et si les résultats bruts sont vides; les rejets ne déclenchent pas une recherche de secours. `taxonomy.py:126-156`; `app.py:801-825`.

15. **Scores d’ancrage non calibrés comme probabilités.** Des correspondances lexicales de sous-chaînes, sans frontière de mots ni indépendance des sources, peuvent produire des scores élevés. Les faux positifs d’homonymes restent à mesurer. `taxonomy.py:1062-1082,1188-1248`.

16. **Représentation partielle des noms et des dates.** Le parseur réduit souvent le noyau aux deux premiers tokens restants; la date complète est extraite, mais seuls les éléments de type année servent de qualificateurs. `taxonomy.py:482,561,622,696`.

### P2 — API, stockage, exploitation

17. **Validation HTTP et limites de ressources insuffisantes.** Pas de plafond visible de taille du corps ni de contrôle de `Content-Type`; le JSON invalide devient `{}`. Certaines conversions peuvent renvoyer 500 et le serveur crée un thread par connexion. `app.py:3058,3090`; `routes/investigations_routes.py:107-110`.

18. **État des jobs volatile; annulation coopérative.** Les jobs restent en mémoire et utilisent des threads daemon, donc ils ne survivent pas aux redémarrages. Une demande d’annulation est maintenant distincte de son état terminal; elle ne peut pas interrompre un connecteur ou pivot synchrone déjà engagé, qui doit rendre ses résultats avant l’arrêt des opérations suivantes. `control_service.py`; `pivot_engine.py`.

19. **Rétention non bornée de plusieurs données.** Le cache des appels externes a un TTL de 24 h et des plafonds globaux, mais ses JSON restent en clair et la purge logique ne garantit pas l’effacement des pages SQLite/WAL ou des sauvegardes. `executed_queries` utilise désormais une signature HMAC locale scoped par dossier et moteur; la migration vide `query_raw` et l’API ne renvoie que l’empreinte opaque et des métadonnées. Le HMAC pseudonymise sans chiffrer, et l’ancienne valeur peut subsister dans les pages SQLite/WAL ou sauvegardes. Côté UI, l’historique n’est pas préchargé au rechargement; un `qSig` composé n’est gardé qu’en mémoire après une recherche réussie pour éviter les doublons dans la session, tandis que le filtre serveur par dossier/moteur reste l’autorité persistante. Les nouvelles lignes JSONL d’audit sont limitées à une forme (shape) et les anciennes restent append-only; leur politique de rétention/rotation n’est pas décidée. `vault_schema.py:110-120,171-181`; `vault_storage.py`; `agent_audit.py:21-27,34-49`.

20. **Corrigé — configuration de clés API invalide signalée et protégée.** GET distingue `absent`, `valid` et `invalid`; l’état invalide renvoie une erreur générique sans chemin ni détail de parsing, et POST le refuse sans modifier le fichier. L’interface efface les anciennes valeurs et verrouille les champs jusqu’à une nouvelle lecture saine. La lecture applique les permissions `0700` au répertoire et `0600` au fichier, ce qui peut affecter un volume partagé. Limites restantes : `api_keys.json` n’est pas chiffré au repos; `sync_keys_to_spiderfoot()` suppose que la configuration reste lisible après la sauvegarde, et une corruption concurrente peut faire échouer la synchronisation. Cette course n’a pas été reproduite et n’est pas traitée par ce correctif. Voir la procédure dans la documentation de sécurité.

21. **Pas d’attente de disponibilité applicative au démarrage.** `depends_on` vérifie l’ordre, pas l’état prêt; le script affiche les URL après lancement sans sonder le Hub. `compose.yml:59-60,80-82,146-147`; `osint-stack.sh:492-525`.

22. **Installation avec effets sur l’hôte.** `up` tente l’installation de dépendances, active le socket Podman et peut lancer `sudo modprobe tun`. Ces effets n’ont pas été exécutés pendant l’audit. `osint-stack.sh:63,113,492-496`.

23. **Builds non reproductibles.** Images `latest`, paquets Python sans versions et clone SpiderFoot depuis la branche courante. `compose.yml:78,106,324`; `containers/socmint/Containerfile:9`; `containers/darkweb/Containerfile:11-13`; `containers/spiderfoot/Containerfile:25-27`.

24. **Portée réseau large et paramètres ArchiveBox publics.** Plusieurs services partagent le namespace réseau de Sentinel; ArchiveBox configure `ALLOWED_HOSTS=*`, index/snapshots publics et validation TLS désactivée. Les effets concrets n’ont pas été reproduits. `compose.yml:58-60,80-82,106-126,145-147,183,206,236,263,280,305`.

### P2 — UX et accessibilité

25. **Navigation mobile incomplète.** Sous 768 px, le rail est masqué et la barre mobile n’offre que trois entrées, alors que le bureau en propose sept. `static/css/04-vault-graph.css:118-121`; `index.html:37-43,343-346`.

26. **Noms, états et progression peu accessibles.** Champ principal sans libellé, état de recherche non annoncé par région live, vues sans état de sélection ARIA, modales sans sémantique de dialogue/focus. À certaines largeurs, des boutons icônes n’ont plus de nom. `index.html:36-43,76-80,125-141,193-198,362-404`; `static/css/04-vault-graph.css:110-115`; `static/js/07b-search-runner.js:284-308`; `static/js/03-dossiers-tools.js:393-407`.

27. **Guide de formation désynchronisé du vrai parcours.** Il décrit un champ multilignes, des exemples rapides, et « Entrée inspecter », alors que l’interface utilise un champ texte simple où Entrée ajoute un terme. `docs/02_GUIDE_FORMATION_HUMAINS.md:26,30-35,73`; `index.html:51,76-82`; `static/js/09-native-tree.js:133-141`.

28. **Pas de préférence de réduction des animations visible.** Pulse, spinner et shimmer sont animés sans règle `prefers-reduced-motion` trouvée dans le périmètre examiné. `static/css/02-layout.css:75-76`; `03-investigation.css:271-272`; `01-base.css:163-166`.

### P2/P3 — Tests, documentation et maintenabilité

29. **Absence de tests navigateur sur le parcours humain.** Le test UI vérifie surtout les fichiers, chaînes et un handler simulé; il ne couvre pas les interactions réelles, l’accessibilité ou l’ergonomie. `tests/test_modular_ui.py:16-96`.

30. **Un test de profondeur récursive n’exerce pas la limite.** L’assertion compare des valeurs constantes au lieu de mesurer la profondeur parcourue. `tests/test_control_api_ui_sync.py:284-298`.

31. **Pas de CI ni de commande de test documentée identifiées.** Le dépôt compte 30 modules Python `unittest`, mais l’inventaire ne montre pas de workflow CI, de manifeste verrouillé des dépendances de test ou de commande de tests dans le README. `README.md:45-53`.

32. **Peu de tests d’intégration de la stack.** Routes et échanges HTTP sont mockés; aucune validation complète ne couvre démarrage Compose, disponibilité des services et flux recherche → stockage → UI. `tests/test_control_api_ui_sync.py:50-67`; `tests/test_v2_passive_pipeline.py:9`.

33. **Fuites d’état et délais fixes possibles dans les tests.** Certains tests laissent `HUB_DATA_DIR` dans l’environnement; d’autres utilisent `sleep` et polling. L’instabilité n’a pas été confirmée par exécution. `tests/test_api_contracts.py:15-29`; `tests/test_async_actions_sse.py:76-89`.

34. **Documentation contradictoire sur la stack et MCP.** Le README annonce 10 conteneurs, puis décrit 9 services light + 3 full et mentionne 9 ailleurs; les nombres d’outils MCP varient entre 7 et 17. `README.md:3,11-12,21,23,51,72`; `docs/02_GUIDE_FORMATION_HUMAINS.md:10-11`; `docs/README.md:9`.

35. **Corrigé via `env_file` — secret SearXNG fixe.** À l’audit initial, la valeur statique versionnée dans `searxng-data/settings.yml` n’était pas remplacée par le script. Le chemin pris en charge injecte maintenant un secret local via `SEARXNG_SECRET`; cette variable surcharge officiellement `server.secret_key`. Compose exige `.secrets/searxng.env`, donc la valeur versionnée n’est pas utilisée par le chemin `osint-stack.sh`/Compose.

## Plan de correction proposé

1. Sécuriser les routes historiques, les URL sortantes, la validation HTTP et les contextes HTML/JavaScript.
2. Rendre la suppression, la confidentialité, l’isolation des dossiers, la rétention et le scellement cohérents.
3. Revoir la recherche de personnes : stratégie de requêtes par objectif, extraction des coordonnées depuis les résultats et pages publiques, vérification des homonymes, scores interprétables et état de progression fidèle.
4. Tester l’API avec l’application dans une base temporaire vierge, puis mesurer le cas autorisé par le demandeur sans consulter les données locales existantes.
5. Simplifier la saisie et le cycle recherche → résultats → validation → sauvegarde; rendre toutes les vues accessibles sur mobile et au clavier/lecteur d’écran.
6. Ajouter readiness checks, tests navigateur/intégration, CI et verrouillage des dépendances; corriger la documentation.

## État

Les 35 constats statiques sont des défauts de code/documentation ou des risques clairement signalés comme non reproduits. Les résultats réseau réels, la disponibilité des sources de coordonnées, l’exposition réseau effective, les scénarios SSRF/XSS/CSRF et les parcours visuels restent à vérifier pendant les phases suivantes.

## Addendum — vérification API isolée

Le 13 décembre 2026, Hub et SearXNG ont été démarrés depuis une copie temporaire du dépôt, avec coffre vide, secret SearXNG temporaire et noms de conteneurs distincts. Aucune base, archive, clé, configuration locale ou investigation préexistante n’a été réutilisée.

- **Le parse-target confirme la perte de précision de la date.** Pour une cible personne avec une date de naissance complète, l’API conserve l’année mais découpe jour et mois en mots-clés indépendants. L’aperçu ne génère que deux requêtes : nom avec ces termes reliés par `OR`, puis nom sans aucun qualificateur.
- **La recherche ne permet pas de confirmer des coordonnées.** Dix-neuf requêtes SearXNG portant le nom et une variante de date exacte n’ont renvoyé aucune page présentant ensemble le nom complet et la date. Aucun téléphone ni e-mail n’a été validé ou attribué.
- **Disponibilité SearXNG dégradée dans cette instance.** Pour une requête exacte, un seul résultat venait de Wikipedia; les moteurs DuckDuckGo et Wikidata étaient suspendus (« access denied ») et Google CSE suspendu (« too many requests »). Une requête Brave explicite a renvoyé des résultats, mais aucun n’a passé le filtre strict d’identité. Ces observations décrivent l’instance de test à cette date, pas tous les déploiements.
- **Le Hub ne signale pas cette qualité de service au même endroit que son résultat de recherche.** La réponse SearXNG contient les moteurs en panne; le parcours d’investigation ne transforme pas ces statuts en erreur claire ou en indication de couverture limitée.

Ce contrôle a également confirmé que poursuivre avec les seules pages trouvées par nom, sans date ou autre ancre d’identité, risquerait de confondre des homonymes. La phase de recherche personnelle reste à reprendre avec un lien public fourni par l’utilisateur ou un domaine/nom d’employeur qu’il confirme publiquement.

## Addendum — corrections de sécurité Phase 4

Le 13 décembre 2026, le backend a reçu des garde-fous de routes, d’URL sortantes, de callbacks et de stockage de secrets. Cette mise à jour a été vérifiée statiquement; elle n’inclut pas de tests d’intégration réseau ni de démarrage de conteneurs.

- Les routes API historiques vérifient l’hôte et l’origine locale/configurée; les POST exigent un objet JSON avec `Content-Type` et une taille maximale de 2 Mio. `HEAD`, `OPTIONS` et les autres méthodes non prises en charge ne livrent pas de contenu privé. `/api/v1/control/*` exige un token provisionné et le scope correspondant.
- Les clients HTTP Hub, forensics et archives valident les URL, rejettent les hôtes privés et épinglent les connexions aux adresses DNS validées. Le proxy utilisé par Chromium réapplique la politique aux navigations et sous-ressources. Les callbacks SOCMINT utilisent une capacité temporaire, liée à un pair loopback, et refusent les redirections.
- Les fichiers de clés/API tokens sont écrits atomiquement en mode `0600`; `HUB_DATA_DIR` est durci en `0700` et les chemins contenant un lien symbolique sont refusés. Une configuration de clés corrompue est conservée et signalée, sans remplacement silencieux. Le secret SearXNG est généré dans `.secrets/searxng.env`, ignoré par Git, et injecté comme `SEARXNG_SECRET` obligatoire via `env_file` Compose. La variable surcharge officiellement `server.secret_key`; l’absence du fichier `env_file` fait échouer Compose. Le constat #35 est corrigé par cette injection, sans modifier `settings.yml`.
- La suppression confirmée purge les données locales avant de retirer l’entrée d’enquête. Une purge locale incomplète garde le dossier pour permettre une nouvelle tentative. Les éléments déjà envoyés à ArchiveBox partagé restent à distance, car ownership et refcount ne sont pas vérifiables; aucune suppression distante par URL partagée n’est tentée. La réponse indique `complete: false`, `partial: true`, le nombre `retained_external_archives` et les raisons de rétention.

Les échanges avec des services tiers gardent leurs propres comportements de redirection et de rétention. La vérification de ces politiques en exécution, les tests SSRF/CSRF isolés et la revue visuelle restent à effectuer par l’étape QA.

## Réconciliation des 35 constats avec `main`

Relecture statique du commit `696b314` et de ses tests/documents versionnés, le 14 décembre 2026. Cette table corrige les statuts historiques ci-dessus; elle ne prétend pas avoir exécuté les tests ou reproduit une exploitation. « Corrigé » désigne le défaut initial précis dans les surfaces examinées, pas une garantie globale du projet.

| # | Statut | Preuve actuelle et limite restante |
|---|---|---|
| 1 | Partiel | `http_router.py` vérifie hôte/origine et Control API exige un token (`test_phase4_storage_security.py`, `test_phase5_mcp_security.py`). Les routes UI same-origin historiques restent sans authentification par token. |
| 2 | Partiel | `common/url_security.py` valide les destinations publiques, épingle les connexions Hub et contrôle les redirections; les cas synthétiques privés/redirections sont dans `test_phase4_storage_security.py`. ArchiveBox récupère l’URL par son propre service, dont la politique SSRF/redirection n’est pas établie ici. |
| 3 | Corrigé dans les surfaces auditées | `01-core.js` sépare l’échappement HTML des actions enregistrées par identifiant opaque; `07-search-bar.js` n’interpole pas de données dans `onclick`. Aucun test adversarial XSS dédié n’a été identifié. |
| 4 | Corrigé dans les renderers audités | `safeHttpUrl()` dans `01-core.js` n’autorise que HTTP(S) sans identifiants et est utilisé par les renderers cités. Pas de test renderer dédié `javascript:`/`data:`; l’exploitation initiale n’avait pas été reproduite. |
| 5 | Partiel | La purge locale et la conservation réessayable après erreur sont couvertes par `test_phase4_storage_security.py` et `test_contact_review_journey.py`. Les archives ArchiveBox partagées/non attribuables restent explicitement retenues; l’effacement local ne garantit pas l’écrasement physique. |
| 6 | Partiel | Permissions privées pour le dossier de données, DB/sidecars, secrets et archives, avec tests dans `test_phase4_storage_security.py`. Les contenus SQLite/JSON/logs/archives restent en clair; Phase 6 demeure bloquée faute d’un chiffrement complet testable. |
| 7 | Corrigé pour `term_index` | La clé est `(inv_id, term_norm)` et lectures/apprentissages sont filtrés par dossier; `test_term_index_uses_explicit_investigation_scopes` vérifie l’isolation. Ce contrôle ne couvre pas tous les chemins de partage possibles. |
| 8 | Partiel | Le sceau v2 couvre contenu et métadonnées (`test_v2_archive_seal_covers_content_and_identity_metadata` et test des sidecars). La compatibilité v1 subsiste; une archive sans sceau peut encore être déclarée valide selon son ancien contrat. |
| 9 | Partiel | `investigation_service.build_osint_queries()` ajoute des requêtes contact/emploi avec ancres DOB; `test_identity_search_reliability.py` valide les plans bornés. Le rappel effectif des moteurs et des coordonnées n’est pas établi par ces tests. |
| 10 | Corrigé comme capacité produit | `extract_entities()` normalise les téléphones en conservant la provenance; tests d’extraction et de revue des contacts, rendu `07a-investigation-outcome.js`. Le renderer dédié teste surtout l’e-mail; aucun numéro réel/public n’a été vérifié dans ce cycle. |
| 11 | Corrigé selon le contrat actuel | `EnrichmentJobRegistry`, routes GET par ID et réattachement UI sont couverts par `test_investigate_single_flight.py`, `test_reliability_fixes.py` et `test_ui_journey_contracts.py`; BrowserOS Phase2an a observé running→terminal cohérent. Le registre est en mémoire et SpiderFoot/AutoPivot gardent des suivis séparés. |
| 12 | Partiel | L’accès ORCID exige les deux credentials facultatifs du Hub et OAuth `/read-public`; l’absence ou la configuration partielle n’envoie aucune requête, retourne `0` et publie seulement un avertissement générique. Le cache v2 utilise `target_kind`, `query` et `name_tokens`, sans date de naissance, et n’est pas repris depuis l’ancien cache. Les e-mails ne sont ni cachés ni ajoutés aux découvertes ordinaires : après correspondance exacte des tokens du nom, ils sont proposés comme contacts `candidate_match`, `pending`, liés au finding exact du profil source. Cette correspondance ne confirme pas l’identité; le profil reste `RELATED_SOURCE` et n’apporte aucune preuve d’affiliation. Les 16 tests synthétiques de `test_identity_provider_attribution.py` passent avec HTTP simulé; `tests/run_ci.py` passe 295 tests avec deux skips Chromium. Un homonyme exact reste possible et une validation humaine peut se tromper; aucun résultat réel n’a été recherché. Les conditions ORCID Public API limitent l’usage à un cadre non commercial. |
| 13 | Partiel | La recherche officielle filtre par nom/prénom, `type_personne=dirigeant` et mois de naissance exact (`YYYY-MM`, min=max); un mandat concordant peut créer `AFFILIATED_WITH`. Un nom d’entreprise seul, sans type d’organisation explicite, forme juridique ou SIREN/SIRET, peut rester ambigu selon le parseur actuel; ces enregistrements restent `RELATED_SOURCE` et ne sont jamais présentés comme une affiliation de la personne. Les 16 tests synthétiques de `test_identity_provider_attribution.py` vérifient ces garde-fous avec HTTP simulé; `tests/run_ci.py` passe 295 tests avec deux skips Chromium. Le jour n’est pas publié par cette recherche : deux homonymes nés le même mois peuvent rester indistinguables. Le lien `AFFILIATED_WITH` atteste au plus un mandat légal et ne démontre pas un emploi salarié; l’API ne constitue pas un annuaire des salariés. |
| 14 | Corrigé dans les chemins d’investigation | Les appels pertinents utilisent `filter_name_collisions(..., keep_ambiguous=True)` et gardent les résultats ambigus/non ancrés, couverts par `test_identity_search_reliability.py`. L’ancien mode destructif reste disponible aux appels qui omettent l’option. |
| 15 | Partiel | Les seuils et détails heuristiques sont testés; l’interface parle de « précision estimée ». Aucun calibrage statistique représentatif ne transforme ces scores en probabilités fiables. |
| 16 | Partiel | Les dates complètes sont validées/préservées comme ancres et couvertes par des fixtures valides/invalides. Le parseur réduit encore certains noms-personnes à `remaining_tokens[:2]`; les noms composés et formats ambigus restent à évaluer. |
| 17 | Partiel | Toutes les routes Hub passent par `http_router`; les POST exigent JSON, Content-Length, plafond 2 Mio et refusent Transfer-Encoding (`test_phase4_storage_security.py`). Les 500 internes HTTP/MCP ont un message générique corrélé; le 502 renderer conserve son `error_kind`; les 4xx attendues gardent statut et `error_kind`. L’UI affiche seulement l’identifiant validé, en texte clair dans son toast accessible. Activity/stderr et access logs ne gardent que le contexte de corrélation sûr. Les nouvelles lignes audit/pivot sont réduites à des champs allowlistés; les anciennes entrées append-only restent sur disque sans être projetées par l’API/UI. Le Hub utilise toujours `ThreadingHTTPServer` et les microservices ont des contrôles séparés. Le contrat DOM/VM ciblé valide le texte du toast et la séparation entre `error` générique et identifiant. La revue BrowserOS Cycle5 a couvert le toast 500/corr-id et le cas 4xx sur une preview statique mockée; elle n’a pas validé la navigation Dossiers (un clic distribué, panneau resté sur Recherche). Le mock health était incomplet (`sentinel.interfaces` absent); la preview a été arrêtée. Aucun backend réel ni échange réseau réel n’a été testé. |
| 18 | Corrigé pour l’annulation coopérative | `cancel_job()` publie l’état non terminal `cancel_requested` sans définir `finished_at`; le worker termine les opérations synchrones déjà engagées, ingère les résultats retournés, puis publie `cancelled`. Les états terminaux sont idempotents; une erreur pendant l’opération active termine en `error`/`job.failed`. `tests/test_control_job_cancellation.py` couvre les barrières connecteur/pivot et l’ordre SSE. Limite restante: une opération synchrone ne peut pas être interrompue, et le registre des jobs est en mémoire, non durable au redémarrage. Le suivi #11 concerne un autre registre. |
| 19 | Partiel | `external_call_cache` purge à l’initialisation, à la lecture et à l’écriture les entrées âgées de 24 h; le cache est plafonné globalement à 512 entrées et 32 MiB de JSON UTF-8, avec éviction des entrées les moins récemment utilisées. Le JSON de réponse demeure en clair; TTL et purge ne garantissent pas l’effacement des pages libérées, du WAL ni des sauvegardes SQLite. Le cache keyless garde son TTL/purge. La migration idempotente `executed_queries_scoped_hmac_v1` remplace la déduplication par un HMAC-SHA256 versionné/domain-separated du dossier, du moteur et de la requête canonique, vide `query_raw` et fusionne les collisions canoniques; l’API conserve `query_norm` comme nom de champ, mais sa valeur est l’empreinte HMAC opaque, et ne projette que `id`, `inv_id`, `engine`, `query_norm`, `result_count` et `executed_at`. Cette empreinte est pseudonyme, pas chiffrée, et les anciennes pages/WAL/sauvegardes ne sont pas physiquement effacées. `fluxLoadInv` ne précharge plus cet historique au rechargement; l’UI garde le `qSig` composé uniquement en mémoire après réussite pour éviter une répétition dans la session, et `filter_unexecuted_queries` côté serveur demeure l’autorité persistante par dossier/moteur. Les nouvelles lignes JSONL d’audit ne gardent que la forme des paramètres/résultats, mais la rétention/rotation n’est pas décidée; les preuves append-only existantes ne sont pas supprimées. La validation QA du Cycle 9 reste à confirmer. |
| 20 | Corrigé, avec limites | GET expose les états `absent`/`valid`/`invalid`; une configuration invalide est annoncée sans chemin ni détail de parsing. POST la refuse sans mutation, et l’UI vide puis verrouille les champs jusqu’à une réponse saine. `tests/test_apikeys_configuration.py` vérifie la conservation des octets du JSON tronqué ainsi que les cas absent/valide et le contrat DOM/VM. La lecture durcit les permissions du répertoire à `0700` et du fichier à `0600`, ce qui peut gêner un volume partagé. `api_keys.json` reste en clair au repos. `sync_keys_to_spiderfoot()` suppose une configuration lisible après save; une corruption concurrente pourrait faire échouer la synchronisation. Ce scénario n’a pas été reproduit et n’est pas couvert par le correctif. |
| 21 | Partiellement corrigé | Après `compose up -d`, `osint-stack.sh up`/`update` attend une réponse locale `GET /` avant d’afficher les URL. Ce chemin suit le `HEALTHCHECK` du `Containerfile` et confirme uniquement que l’interface HTTP du Hub répond; il ne valide pas les routes API, le VPN ni les fournisseurs. Le délai est borné et configurable (`HUB_READY_TIMEOUT_SECONDS`); un timeout laisse les conteneurs disponibles au diagnostic (`status`, `logs osint-hub`). Validation synthétique : 5 tests ciblés passent; `tests/run_ci.py` passe 319 tests avec 2 skips (Chromium/Podman indisponibles); `bash -n` et `git diff --check` passent. Aucun Podman, Compose ou stack réelle n’a été exécuté. |
| 22 | Ouvert | Le chemin de démarrage peut installer des paquets, activer/démarrer le socket Podman et tenter `sudo modprobe tun` (`osint-stack.sh`). Ces effets n’ont pas été supprimés du parcours standard. |
| 23 | Corrigé pour les entrées verrouillées | Références d’images par digest/version, locks Python/APK, commit SpiderFoot et `go.sum`; `test_build_input_pins.py` vérifie ces pins. Une reproduction de build sur toutes architectures/environnements n’est pas garantie par l’inspection statique. |
| 24 | Ouvert | Compose partage le namespace réseau de Sentinel; ArchiveBox conserve paramètres publics (`ALLOWED_HOSTS=*`, index/snapshots) et validation TLS désactivée. Les effets/expositions effectifs ne sont pas établis ici. |
| 25 | Partiel | Navigation mobile avec barre de 4 actions et panneau « Plus » pour les autres vues; BrowserOS Phase3 l’a revue à 390×844. Lors d’une revue préliminaire ultérieure dans le fil QA neuf, le texte « vérifier les informations » était partiellement masqué par la navigation fixe. Les largeurs 320/280 px restent non mesurées (Phase2am bloquée sans émulation/runner navigateur); revue détaillée encore en cours. |
| 26 | Partiel | Libellés, états live, combobox/listbox, dialogues, focus et sélection ARIA sont améliorés avec contrats/tests UI. Des boutons glyphes restent sans `aria-label` explicite; aucune revue exhaustive lecteur d’écran n’est consignée. La revue BrowserOS préliminaire rapporte aussi que « Terminé » et « INACTIF » sont ambigus; le détail et la vérification des annonces restent en cours. |
| 27 | Corrigé dans ce checkpoint documentaire | Le guide `docs/02_GUIDE_FORMATION_HUMAINS.md` décrit maintenant le suivi des enrichissements jusqu’au terminal et le réattachement après reload; la limite réelle d’annulation de la recherche principale reste indiquée. |
| 28 | Corrigé | `prefers-reduced-motion` existe dans `static/css/02-layout.css` et est vérifié par `test_mobile_focus_and_reduced_motion_contracts_are_present`; pas de mesure navigateur spécifique du comportement réduit. |
| 29 | Partiel | BrowserOS a testé des parcours exploratoires ciblés, mais pas de test automatisé E2E complet du parcours humain. Les contrats UI sont synthétiques; le test Chromium optionnel isole les redirections, pas l’expérience de recherche. |
| 30 | Corrigé | `test_single_flight_and_recursive_expansion` vérifie les appels réellement effectués, rejette le niveau 3 et confirme `depth_max == 2`. |
| 31 | Corrigé avec couverture limitée | Workflow `.github/workflows/synthetic-tests.yml`, runner et commande documentée dans README. `tests/run_ci.py` couvre une allowlist de 17 modules; les tests historiques hors liste et les contrôles Node/Podman optionnels peuvent être ignorés/sautés. |
| 32 | Partiel | Tests de routes/handlers et contrats en mémoire existent; aucun test complet Compose ne couvre le démarrage de la stack puis le flux recherche→stockage→UI. |
| 33 | Partiel, flakiness non établie | `tests/run_ci.py` restaure ses variables d’environnement et répertoire temporaire; `test_api_contracts.py` hors allowlist ne restaure pas `HUB_DATA_DIR`, et des suites historiques gardent `sleep`/polling. Aucun échec intermittent n’a été mesuré. |
| 34 | Corrigé pour les divergences relevées | README et docs concordent sur 12 services (9+3) et 17 outils MCP; le guide décrit les suggestions/clavier. Le paragraphe du guide sur l’état des enrichissements, corrigé ci-dessus, était encore obsolète. |
| 35 | Corrigé pour le parcours Compose pris en charge | `osint-stack.sh` génère `.secrets/searxng.env` et Compose exige/injecte `SEARXNG_SECRET`; les tests couvrent création et fichier secret invalide. `searxng-data/settings.yml` conserve une valeur statique: les démarrages hors du chemin Compose supporté doivent rester considérés comme une limite. |

### Addendum — revue BrowserOS préliminaire

Le 14 décembre 2026 à 05:27 (heure de Paris), la racine a rapporté une revue préliminaire dans un nouveau fil QA: BrowserOS y expose 25 outils et réutilise l’onglet local existant. Cette session d’orchestration n’expose pas ces outils. Le texte « vérifier les informations » est partiellement masqué par la navigation fixe et les états « Terminé » / « INACTIF » sont jugés ambigus. La revue détaillée est toujours en cours; ces observations ne valent pas validation complète de l’interface. Les mesures aux largeurs 320 et 280 px restent non confirmées.

Les statuts et preuves ci-dessus proviennent d’une revue du code/tests existants, sans exécution de suites dans ce cycle. Les prochains P1 faisables hors réseau sont: (1) définir et tester l’authentification des routes historiques sans casser l’UI locale (#1), (2) rendre les archives legacy sans sceau explicitement non vérifiées ou les migrer fail-closed (#8), (3) concevoir une protection complète des données au repos au-delà de FUSE/SQLCipher partiel (#6). Le traitement des erreurs HTTP et la rétention des journaux/requêtes sont aussi des travaux locaux possibles, mais classés P2 dans l’audit.
