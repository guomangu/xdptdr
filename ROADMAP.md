# Roadmap Autonome — xdptdr

_Dernière mise à jour : 2026-12-13T02:09:44+01:00_

- [x] **Phase 1 — Audit exhaustif** (`DONE` — 2026-12-13T00:31:26+01:00)
  - Audit statique consolidé dans AUDIT.md : 35 défauts et risques, répartis en sécurité/confidentialité, qualité de recherche, API/stockage, UX/accessibilité, tests et déploiement. Aucun runtime ni test utilisé; revue BrowserOS bloquée par Hub arrêté.
- [-] **Phase 2 — Recherche API de vos coordonnées** (`BLOCKED` — 2026-12-13T00:41:03+01:00)
  - Cause : SearXNG n’a fourni aucune page où le nom complet et la date de naissance exacte sont tous deux vérifiables; plusieurs moteurs sont suspendus. Condition de reprise : recevoir de l’utilisateur un lien public personnel à vérifier ou le nom/domaine public de son employeur.
- [x] **Phase 2 bis — Fiabilisation de la recherche d’identité** (`DONE` — 2026-12-13T02:09:44+01:00)
  - Intégré : DOB contextuelle, requêtes coordonnées/emploi, extraction sourcée et états pending/complete/degraded. 66 tests pertinents passent; compileall et diff-check passent. Limite : perform_investigation renvoie un instantané des enrichissements; aucun suivi persistant de leur fin. Aucune recherche réseau réelle ni donnée runtime.
- [ ] **Phase 3 — Workflow UI/UX humain** (`IN_PROGRESS` — 2026-12-13T02:09:44+01:00)
  - Améliorer le parcours recherche → résultats sourcés → triage → sauvegarde; rendre visibles les états moteur/enrichissement et la provenance, restaurer navigation mobile et accessibilité; revue BrowserOS obligatoire sur l’onglet local déjà ouvert. Données de test uniquement.
- [ ] **Phase 4 — Sécurité, confidentialité et intégrité** (`PENDING` — 2026-12-13T01:31:10+01:00)
  - Traiter les accès API/CSRF, SSRF, injection DOM, suppression complète, permissions/rétention, isolation des dossiers et scellement d’archives.
- [ ] **Phase 5 — Tests, déploiement et documentation** (`PENDING` — 2026-12-13T01:31:10+01:00)
  - Ajouter CI et tests navigateur/intégration, readiness checks, builds reproductibles, et corriger les chiffres/contrats documentaires.
