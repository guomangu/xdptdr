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

18. **État des jobs volatils et annulation imprécise.** Les jobs sont en mémoire et utilisent des threads daemon; ils ne survivent pas aux redémarrages. L’état `cancelled` peut être annoncé alors qu’un connecteur termine et enregistre encore ses résultats. `control_service.py:229,281,317,340,354,394`.

19. **Rétention non bornée de plusieurs données.** Le cache des appels externes n’applique pas le TTL; les journaux d’audit peuvent contenir paramètres et résultats sans masquage ni rotation visible; les requêtes brutes sont conservées. `vault_schema.py:110-120,171-181`; `vault_storage.py:75-100,156-169`; `agent_audit.py:21-27,34-49`.

20. **Configuration de clés API corrompue remplacée sans signalement clair.** Une erreur de lecture peut être traitée comme un fichier vide, puis suivie d’une sauvegarde qui écrase son contenu. Les clés sont en clair et le répertoire parent n’est pas durci ici. `apikeys.py:16-17,32-52,79-97`.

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
