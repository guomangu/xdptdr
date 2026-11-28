# Documentation Globale — Stack OSINT Isolée & Portable

Ce dossier centralise la documentation complète du projet sous trois angles complémentaires :

1. **[01_SOMMAIRE_FICHIERS_ET_DOSSIERS.md](01_SOMMAIRE_FICHIERS_ET_DOSSIERS.md)**
   *Inventaire exhaustif de chaque fichier et dossier du projet* : arborescence complète, rôle exact, fichiers sources vs données générées au runtime, correspondance volumes/ports et flux de données.
2. **[02_GUIDE_FORMATION_HUMAINS.md](02_GUIDE_FORMATION_HUMAINS.md)**
   *Guide pédagogique et manuel de formation* : explication claire de l'architecture, prise en main pas-à-pas du Hub Central (`8090`), méthodologie OSINT (Dorks, SpiderFoot, pivots, rapports), bonnes pratiques OpSec, portabilité par copier-coller et dépannage.
3. **[03_CONTEXTE_POUR_IA_DEVELOPPEMENT.md](03_CONTEXTE_POUR_IA_DEVELOPPEMENT.md)**
   *Spécification technique pour les IA de développement (LLM / agents de code)* : invariants critiques, architecture des 9 conteneurs (dont `socmint-worker`, `headless-renderer`, `doc-forensics`), contrats d'API internes (`8090`, `3845`, `5001`, `8080`, `8091–8093`, passerelle MCP `/api/mcp`), schémas SQLite + Graphe + HMAC-SHA256, règles de portabilité et commandes de validation.

> Pour l'architecture initiale de référence, voir également [../documentation_architecture_osint_spiderfoot_sentinel_dvpn.md](../documentation_architecture_osint_spiderfoot_sentinel_dvpn.md) et le guide rapide [../README.md](../README.md).
