# Roadmap Autonome — xdptdr

_Dernière mise à jour : 2026-12-13T00:41:03+01:00_

- [x] **Phase 1 — Audit exhaustif** (`DONE` — 2026-12-13T00:31:26+01:00)
  - Audit statique consolidé dans AUDIT.md : 35 défauts et risques, répartis en sécurité/confidentialité, qualité de recherche, API/stockage, UX/accessibilité, tests et déploiement. Aucun runtime ni test utilisé; revue BrowserOS bloquée par Hub arrêté.
- [-] **Phase 2 — Recherche API de vos coordonnées** (`BLOCKED` — 2026-12-13T00:41:03+01:00)
  - Cause : SearXNG n’a fourni aucune page où le nom complet et la date de naissance exacte sont tous deux vérifiables; plusieurs moteurs sont suspendus. Condition de reprise : recevoir de l’utilisateur un lien public personnel à vérifier ou le nom/domaine public de son employeur.
- [ ] **Phase 2 bis — Fiabilisation de la recherche d’identité** (`IN_PROGRESS` — 2026-12-13T00:41:03+01:00)
  - Améliorer génériquement le parsing de date, les requêtes de contact/emploi, l’extraction et le traitement des homonymes ainsi que le diagnostic des moteurs. Utiliser uniquement des fixtures synthétiques; ne pas exploiter ni diffuser d’identité personnelle réelle dans les tâches d’agents.
