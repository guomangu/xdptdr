# Roadmap Autonome — xdptdr

_Dernière mise à jour : 2026-12-13T08:23:41+01:00_

- [x] **Phase 1 — Audit exhaustif** (`DONE` — 2026-12-13T00:31:26+01:00)
  - Audit statique consolidé dans AUDIT.md : 35 défauts et risques, répartis en sécurité/confidentialité, qualité de recherche, API/stockage, UX/accessibilité, tests et déploiement. Aucun runtime ni test utilisé; revue BrowserOS bloquée par Hub arrêté.
- [-] **Phase 2 — Recherche API de vos coordonnées** (`BLOCKED` — 2026-12-13T00:41:03+01:00)
  - Cause : SearXNG n’a fourni aucune page où le nom complet et la date de naissance exacte sont tous deux vérifiables; plusieurs moteurs sont suspendus. Condition de reprise : recevoir de l’utilisateur un lien public personnel à vérifier ou le nom/domaine public de son employeur.
- [x] **Phase 2 bis — Fiabilisation de la recherche d’identité** (`DONE` — 2026-12-13T02:09:44+01:00)
  - Intégré : DOB contextuelle, requêtes coordonnées/emploi, extraction sourcée et états pending/complete/degraded. 66 tests pertinents passent; compileall et diff-check passent. Limite : perform_investigation renvoie un instantané des enrichissements; aucun suivi persistant de leur fin. Aucune recherche réseau réelle ni donnée runtime.
- [x] **Phase 3 — Workflow UI/UX humain** (`DONE` — 2026-12-13T03:16:17+01:00)
  - Intégré et vérifié dans BrowserOS sur un preview synthétique et un onglet dédié: recherche, sources/provenance, décisions par contact, sauvegarde/reprise, navigation mobile 390×844 et clavier /. Deux erreurs de portée JS corrigées et couvertes par smoke test Node. 76 tests ciblés passent; compileall, node --check et diff-check passent. Worktrees propres au commit 4c44ef9. Limites: fournisseurs OSINT réels non sollicités; état moteur/enrichissement non persistant; Playwright absent.
- [x] **Phase 4 — Sécurité, confidentialité et intégrité** (`DONE` — 2026-12-13T05:48:23+01:00)
  - Intégré via helpers DB/backend/frontend/tests; `main` propre à b3cb34d. Validations ciblées: stockage/sécurité 38/38; UI modulaire 4/4; contrats UI 10/10; focus drawer 1/1; mobile Chromium 1/1; revue contacts 4/4; renderer contacts 1/1. compileall, node --check, bash -n et diff-check passent. BrowserOS synthétique vérifié à 390×844: zéro débordement, actions 44px visibles, focus post-suppression correct, toast ArchiveBox partiel annoncé. Chromium redirections testé en conteneur --network=none avec fixtures loopback/sentinelles. Preview et TemporaryDirectory supprimés; 4 worktrees propres. Limites: snapshots ArchiveBox externes sans ownership/refcount sont conservés et suppression marquée partielle; suites legacy avec fixtures réelles non exécutées; aucune requête OSINT externe.
- [ ] **Phase 5 — Tests, déploiement et documentation** (`IN_PROGRESS` — 2026-12-13T08:23:41+01:00)
  - Les lots backend et tests sont intégrés via helper. Neuf images amd64 et Sentinel arm64 sont reproductibles; runner temporaire intégré 129/129 vert, compileall, 17 node --check, bash -n et YAML Compose verts. Les docs seules restent à fusionner; un rerun `tests/run_ci.py` sur main après cette fusion est requis avant de marquer DONE.
- [ ] **Phase 6 — Chiffrement au repos et effacement vérifiable** (`PENDING` — 2026-12-13T06:43:19+01:00)
  - Évaluer une solution éprouvée pour chiffrer le coffre/cache/archives au repos avec gestion séparée des clés, migration et reprise; ne pas implémenter de crypto maison. Clarifier limites d’effacement physique SQLite/WAL et le tracking d’ownership/refcount ArchiveBox. Construire une migration testée en tempdir avant tout déploiement.
