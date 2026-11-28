# Documentation Globale — Stack OSINT Isolée & Portable (`osint-hub`)

Ce dossier centralise la documentation complète du projet en **5 documents complémentaires** (1 sommaire maître + 4 documentations spécialisées couvrant toutes les facettes du projet), structurés et optimisés pour les **agents IA de développement** comme pour les **opérateurs humains** :

| # | Document | Facette couverte | Public prioritaire |
| :---: | :--- | :--- | :--- |
| **01** | **[01_SOMMAIRE_FICHIERS_ET_DOSSIERS.md](01_SOMMAIRE_FICHIERS_ET_DOSSIERS.md)** | **Sommaire Maître & Inventaire Exhaustif** : arborescence complète, rôle de chaque fichier/module, cartographie des 9 conteneurs, ports, volumes, budgets RAM et matrice de navigation rapide. | Agents IA & Humains |
| **02** | **[02_GUIDE_FORMATION_HUMAINS.md](02_GUIDE_FORMATION_HUMAINS.md)** | **Facette 1 — Exploitation Opérationnelle, UX/UI & Méthodologie OSINT** : investigation unifiée multi-termes, vue Arbre Récursif, filtrage bi-axial, pivots, rapports scellés, OpSec, portabilité et dépannage. | Opérateurs & Agents UI |
| **03** | **[03_CONTEXTE_POUR_IA_DEVELOPPEMENT.md](03_CONTEXTE_POUR_IA_DEVELOPPEMENT.md)** | **Facette 2 — Architecture Système, Invariants, Contrats d'API REST & MCP** : topologie réseau, invariants critiques, table exhaustive des endpoints `:8090`, passerelle MCP (6 outils), schémas SQLite WAL/FTS5 et recettes de validation. | Agents IA de développement |
| **04** | **[04_MOTEUR_TAXONOMIE_ARBRE_ET_SCORING.md](04_MOTEUR_TAXONOMIE_ARBRE_ET_SCORING.md)** | **Facette 3 — Moteur de Taxonomie Multi-Axes, Parsing Multi-Termes & Arbre Récursif** : spécification & implémentation de `taxonomy.py` et `tree_engine.py`, détection multi-facettes, scoring $S_{\text{anchor}} / S_{\text{graph}} / S_{\text{corr}}$, Union-Find, entropie de Shannon $H_{\text{norm}}$, compression Radix et cache LRU. | Agents IA Backend / Algo |
| **05** | **[05_INFRASTRUCTURE_SECURITE_MICROSERVICES_ET_INTEGRITE.md](05_INFRASTRUCTURE_SECURITE_MICROSERVICES_ET_INTEGRITE.md)** | **Facette 4 — Infrastructure Podman, Sécurité dVPN/OpSec, Micro-services & Intégrité Cryptographique** : namespace `sentinel-dvpn`, Kill Switch `iptables`, OpenVPN 2.7/OpenSSL 3.5, micro-services `:8091–8093`, scellement `SHA-256 + HMAC-SHA256`, `apikeys.py` et portabilité air-gapped. | Agents IA Infra / Sécurité |

> Voir également le guide de démarrage rapide à la racine : [../README.md](../README.md).
