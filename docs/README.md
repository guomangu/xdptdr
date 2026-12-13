# Documentation Globale — Stack OSINT Isolée & Portable (`osint-hub`)

Ce dossier contient un index et **5 documents de référence** (`01` à `05`) destinés aux **opérateurs humains** et aux **agents IA de développement** :

| # | Document | Facette couverte | Public prioritaire |
| :---: | :--- | :--- | :--- |
| **01** | **[01_SOMMAIRE_FICHIERS_ET_DOSSIERS.md](01_SOMMAIRE_FICHIERS_ET_DOSSIERS.md)** | Sommaire maître : arborescence, fichiers, 12 services Compose (9 `light` + 3 `full`), ports, volumes et matrice de navigation. | Agents IA & Humains |
| **02** | **[02_GUIDE_FORMATION_HUMAINS.md](02_GUIDE_FORMATION_HUMAINS.md)** | **Facette 1 — Exploitation Opérationnelle, UX/UI & Méthodologie OSINT** : démarrage guidé en 3 étapes, **flux central « Twitter-like » tag-driven** (barre Token-Chip, micro-tags cliquables, bannière « Nouvelles sources », raccourcis clavier, 3 thèmes), **boucle d'auto-enrichissement des termes** (« Organiser par : » Lieux & zones / CP / Métiers / Années), investigation unifiée multi-termes, vue Arbre Récursif, Chrono-OSINT, arbitrage des conflits, Dark Web passif/actif, rapports scellés, OpSec, portabilité et dépannage. | Opérateurs & Agents UI |
| **03** | **[03_CONTEXTE_POUR_IA_DEVELOPPEMENT.md](03_CONTEXTE_POUR_IA_DEVELOPPEMENT.md)** | Architecture, invariants, contrats REST/MCP, modèle SQLite et commandes de validation reproductibles. | Agents IA de développement |
| **04** | **[04_MOTEUR_TAXONOMIE_ARBRE_ET_SCORING.md](04_MOTEUR_TAXONOMIE_ARBRE_ET_SCORING.md)** | **Facette 3 — Moteur de Taxonomie Multi-Axes, Chrono-OSINT, Arbre Récursif & Boucle de Termes** : spécification & implémentation de `taxonomy.py` (E.164, `domain:darkweb`, `type:ssh_key`, variantes d'ordre du nom, `extract_term_cooccurrences`, `postal_to_department`) et `tree_engine.py` (Chrono-OSINT, profil circadien, DSU `CONFLICTS_WITH`, entropie $H_{\text{norm}}$, Radix, cache LRU, `display_chips`). | Agents IA Backend / Algo |
| **05** | **[05_INFRASTRUCTURE_SECURITE_MICROSERVICES_ET_INTEGRITE.md](05_INFRASTRUCTURE_SECURITE_MICROSERVICES_ET_INTEGRITE.md)** | **Facette 4 — Infrastructure Podman, Sécurité dVPN/Tor-over-VPN, Micro-services & Intégrité Cryptographique** : namespace `sentinel-dvpn`, Kill Switch `iptables`, healthchecks et readiness, micro-services `:8091–8095` & `osint-tor:9050`, empreinte de build, contrôles d’origine/tokens, scellement `SHA-256 + HMAC-SHA256` et déploiement hors-ligne. | Agents IA Infra / Sécurité |

> Voir également le guide de démarrage rapide à la racine : [../README.md](../README.md).
