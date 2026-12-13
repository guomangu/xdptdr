# Roadmap Autonome — xdptdr

_Dernière mise à jour : 2026-12-13T03:16:41+01:00_

- [x] **Phase 1 — Audit exhaustif** (`DONE` — 2026-12-13T00:31:26+01:00)
  - Audit statique consolidé dans AUDIT.md : 35 défauts et risques, répartis en sécurité/confidentialité, qualité de recherche, API/stockage, UX/accessibilité, tests et déploiement. Aucun runtime ni test utilisé; revue BrowserOS bloquée par Hub arrêté.
- [-] **Phase 2 — Recherche API de vos coordonnées** (`BLOCKED` — 2026-12-13T00:41:03+01:00)
  - Cause : SearXNG n’a fourni aucune page où le nom complet et la date de naissance exacte sont tous deux vérifiables; plusieurs moteurs sont suspendus. Condition de reprise : recevoir de l’utilisateur un lien public personnel à vérifier ou le nom/domaine public de son employeur.
- [x] **Phase 2 bis — Fiabilisation de la recherche d’identité** (`DONE` — 2026-12-13T02:09:44+01:00)
  - Intégré : DOB contextuelle, requêtes coordonnées/emploi, extraction sourcée et états pending/complete/degraded. 66 tests pertinents passent; compileall et diff-check passent. Limite : perform_investigation renvoie un instantané des enrichissements; aucun suivi persistant de leur fin. Aucune recherche réseau réelle ni donnée runtime.
- [x] **Phase 3 — Workflow UI/UX humain** (`DONE` — 2026-12-13T03:16:17+01:00)
  - Intégré et vérifié dans BrowserOS sur un preview synthétique et un onglet dédié: recherche, sources/provenance, décisions par contact, sauvegarde/reprise, navigation mobile 390×844 et clavier /. Deux erreurs de portée JS corrigées et couvertes par smoke test Node. 76 tests ciblés passent; compileall, node --check et diff-check passent. Worktrees propres au commit 4c44ef9. Limites: fournisseurs OSINT réels non sollicités; état moteur/enrichissement non persistant; Playwright absent.
- [ ] **Phase 4 — Sécurité, confidentialité et intégrité** (`IN_PROGRESS` — 2026-12-13T03:16:41+01:00)
  - Auditer puis corriger en priorité les frontières API/CSRF, SSRF et redirections, contextes DOM/URL, suppression complète des données et fichiers, permissions/rétention, isolation des dossiers et portée des scellements HMAC. Ajouter des tests de régression synthétiques. Réutiliser uniquement des fixtures locales; ne pas lancer de recherche OSINT réelle.
- [ ] **Phase 5 — Tests, déploiement et documentation** (`PENDING` — 2026-12-13T01:31:10+01:00)
  - Ajouter CI et tests navigateur/intégration, readiness checks, builds reproductibles, et corriger les chiffres/contrats documentaires.
