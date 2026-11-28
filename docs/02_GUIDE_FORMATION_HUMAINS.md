# 02 — Facette 1 : Guide Opérationnel, UX/UI & Méthodologie OSINT

Ce guide décrit l'exploitation complète du **Hub Central (`http://127.0.0.1:8090`)**, la méthodologie d'investigation assistée par **détection automatique multi-termes** et **Arbre Récursif Multi-Paliers**, les règles OpSec, la portabilité et le dépannage.

---

## 1. Démarrage & accès rapide

```bash
./osint-stack.sh up        # Démarre les 9 conteneurs, configure .env, lance l'Auto-VPN (7 essais)
./osint-stack.sh status    # Vérifie l'état des 9 conteneurs et l'IP publique du tunnel VPN
./osint-stack.sh down      # Arrêt propre (SIGTERM sans perte de données)
```

- **Hub Central (point d'entrée unique)** : `http://127.0.0.1:8090`
- **Interfaces secondaires (liées à `127.0.0.1`)** : Sentinel `:3845`, SpiderFoot `:5001`, SearXNG `:8080`, ArchiveBox `:8000`, Portainer `:9000`.

---

## 2. Lancer une investigation unifiée (Saisie multi-termes intelligente)

Dans l'onglet **🎯 Recherche & Investigation**, le champ cible accepte aussi bien un identifiant technique simple qu'une **requête composée libre** combinant plusieurs indices :

- **Exemples pris en charge automatiquement :**
  - `guillaume anguenot 1998 developpeur web colmar`
  - `jean dupont 75011 ingenieur devops paris @jdupont`
  - `exemple.fr` ou `contact@exemple.fr` ou `198.51.100.42`

### Ce que fait le Hub automatiquement dès la saisie :
1. **Aperçu en temps réel (`GET /api/parse-target`)** : sous la barre de saisie, le Hub affiche instantanément les facettes extraites :
   - **👤 Identité noyau** (`guillaume anguenot`) — utilisée comme cible propre pour SpiderFoot (qui rejetterait sinon une phrase de 6 mots).
   - **📅 Année / Code postal** (`1998`, `68000`).
   - **💼 Métier / Rôle** (`developpeur web`, `ingenieur`, `avocat`, `assistant comptable`…).
   - **📍 Lieu** (`colmar`, `paris`, `alsace`, `suisse`…).
   - **📧 E-mails, 🌐 Domaines, 🖥️ IP, 🏷️ `@pseudos`** — déclenchent automatiquement Web-Check (si domaine) et SOCMINT Maigret/Holehe (si `@pseudo` ou e-mail).
2. **Requêtes SearXNG ciblées (gain de temps)** : au lieu d'envoyer une chaîne rigide de 6 mots, le Hub génère automatiquement une requête booléenne précise :
   `"guillaume anguenot" (colmar OR "developpeur web" OR 1998)` suivie d'un filet de sécurité sur le noyau.
3. **Auto-Pivot récursif multi-niveaux configurable (`0` à `5` niveaux)** :
   - Configurable directement depuis **"Lancer une investigation unifiée"** (défaut : `2 niveaux`).
   - Extrait automatiquement les pivots de toutes les sources (pseudonymes extraits des URLs LinkedIn/Instagram/GitHub/Facebook, e-mails, domaines propres, Analytics IDs, auteurs EXIF, IPs), les classe **du plus probable au moins probable**, croise SearXNG + SOCMINT (Maigret/Holehe) + Web-Check, et relance la reclassification + BFS entre chaque niveau jusqu'à épuisement du compteur.
   - **Zéro recherche redondante** : chaque entité pivotée est mémorisée dans `autopivot_history` (SQLite) ; relancer l'Auto-Pivot sur un dossier existant complète uniquement les pistes inédites.
   - Barre de progression en direct avec bouton **⏹️ Stopper Auto-Pivot** et actualisation temps réel de l'arbre.
4. **Classement probabiliste par pertinence** : chaque résultat est scoré de **0 % à 100 %** et trié du plus probablement pertinent au moins pertinent :
   - Un profil corroborant l'identité noyau **+ plusieurs qualificateurs** (ex. `✓ colmar`, `✓ developpeur web`, `✓ 1998`) apparaît **en tête** (~96–99 %, `🎯 Cible directe`).
   - Un profil au même nom **sans aucun qualificateur confirmé** est automatiquement isolé dans `👥 Homonymes` (~70–74 %).
   - Une page mentionnant uniquement `colmar` et `developpeur web` sans l'identité noyau est reléguée en `🌫️ Bruit lexical` (~12–23 %).

---

## 3. Explorer les résultats : Vue Arbre Récursif & Filtrage Bi-Axial

Disponible à la fois dans **🎯 Recherche & Investigation** et dans **📚 Coffre Classé & Archives Hors-Ligne** :

1. **Bascule de vue instantanée** : **🌲 Vue Arbre Récursif** (active par défaut) ↔ **📋 Vue Liste**.
2. **Barre de filtrage bi-axiale temps réel** :
   - **Ligne 1 — Domaines de données (`domain:*`)** : *Présence Web*, *Réseaux Sociaux*, *Code & DevOps*, *Infra & DNS*, *Documents & Métadonnées*, *Sécurité & Fuites*, *Juridique & WHOIS*, *Identité & Biographie*.
   - **Ligne 2 — Types techniques (`type:*`)** : *Profil social*, *Page web*, *Document PDF*, *Certificat TLS*, *E-mail*, *ID Analytics*, *Fuite*, etc.
3. **Indicateur Signal / Bruit** : une jauge visuelle résume la proportion de *Cible directe*, *Écosystème lié*, *Homonymes* et *Bruit lexical*.
4. **Accordéon intelligent multi-paliers (`P0` → `P1` → `P2` → `P3..PN`)** :
   - **Ouverts par défaut** : `🎯 Cible directe` et `🔗 Écosystème lié` (avec la 1re identité principale et sa facette la plus riche).
   - **Repliés en bas de vue** : `👥 Homonymes & Collisions` et `🌫️ Bruit lexical` sous forme de bandeaux compacts (zéro pollution visuelle).
   - **Contrôles rapides** : sélecteur de granularité `Seuil (min_split)` (4, 6, 10, 15), boutons *Tout déplier / Tout replier* et **⚡ Reclassifier** (recalcule immédiatement tous les tags, scores et clusters sur un dossier existant).
5. **Actions contextuelles directement sur les nœuds** :
   - Sur une **Identité (`P1`)** : **🔗 Fusionner avec principale** (fusion SQLite + reclassification immédiate) ou **🔄 Auto-Pivot**.
   - Sur une **Facette / Branche (`P2..PN`)** : **📦 Archiver branche** (capture hors-ligne en lot jusqu'à 10 URLs via VPN).
   - Sur une **Feuille (Détail)** : **📖 Lire hors-ligne**, **📦 Archiver**, **📸 PNG**, **🌐 Web-Check**, **🔬 Forensics**, **Pivot**.

---

## 4. Graphe Relationnel, Corrélations & Rapports Scellés

- **🕸️ Graphe & Timeline** : visualisation interactive HTML5 Canvas des relations (`HAS_PROFILE`, `USES_ANALYTICS`, `SHARES_TLS_SAN`, `AUTHORED_BY`…), filtre **🎯 Signal utile seul** (masque homonymes et bruit lexical), inspecteur de nœud enrichi (famille, `type:*`, `domain:*`, ancrage et accès direct **🌲 Voir dans l'Arbre**), mode fusion de nœuds avec recalcul automatique de l'arbre, et frise chronologique.
- **🔄 Symbiose temps réel inter-outils** : toute nouvelle donnée issue d'Auto-Pivot (qui ne pivote que sur le signal utile `direct`/`ecosystem` en ignorant les domaines tiers génériques), de SpiderFoot, Web-Check, SOCMINT ou Forensics déclenche automatiquement la reclassification multi-axes, la propagation BFS et l'actualisation instantanée de la vue active (Arbre, Coffre ou Graphe).
- **⚡ Corrélations critiques** : bannières automatiques d'alerte lorsqu'un indicateur apparaît simultanément en fuite (`leak`) et dans le périmètre cible, ou lorsqu'un identifiant technique relie deux dossiers distincts.
- **📁 Dossiers & Rapports scellés** : export `.md` (table des matières hiérarchique reflétant l'arbre récursif, signal en tête, homonymes/bruit en annexe) et `.json` (incluant `hierarchical_tree`), tous deux scellés par **SHA-256 + HMAC-SHA256** (`hub-data/vault_secret.key`).
- **🛡️ Vérification d'intégrité** : bouton *Vérifier toutes les archives* (`POST /api/archives/verify-all`) contrôlant sur disque l'absence de toute altération.

---

## 5. Bonnes pratiques OpSec, Chrono-OSINT, Dark Web & Portabilité

- **Zéro fuite IP (`Tor-over-VPN`)** : vérifier que la pastille topbar affiche `VPN ACTIF` + `Kill Switch ON` avant toute investigation sensible. Le 10e conteneur `osint-tor` (`127.0.0.1:9050`) fait transiter ses circuits Tor exclusivement par le tunnel Sentinel dVPN.
- **Chrono-OSINT & Arbitrage humain** : dans l'onglet **🕸️ Graphe & Timeline**, la frise affiche le cycle de vie (`C:` création, `U:` mise à jour, `X:` fermeture) ainsi que le **profil circadien** (fuseau horaire UTC estimé). Lorsqu'une contradiction `CONFLICTS_WITH` est détectée (anachronisme ou lieu incompatible), utilisez les boutons **✅ Confirmer homonyme distinct** ou **🔗 Forcer la fusion** pour trancher explicitement.
- **Lecture hors-ligne privilégiée** : utiliser **📖 Lire hors-ligne** (archives locales dans `hub-data/archives/`) pour relire une preuve sans recontacter le serveur distant.
- **Portabilité par copier-coller** :
  ```bash
  ./osint-stack.sh down
  ./osint-stack.sh export-images   # Optionnel : exporte les images dans ./images/ pour mode hors-ligne
  # Copier l'intégralité du dossier osint/ sur une autre machine Linux/Podman, puis :
  ./osint-stack.sh import-images   # Si mode hors-ligne
  ./osint-stack.sh up
  ```

---

## 6. Dépannage rapide

| Symptôme | Cause probable & résolution |
| :--- | :--- |
| SearXNG retourne 0 résultat ou timeout | Tunnel VPN non connecté ou nœud lent → cliquer **🔄 Changer d'IP** (Auto-VPN 7 essais) dans la barre du Hub. |
| SpiderFoot refuse la cible | Utiliser la saisie standard du Hub (qui extrait automatiquement `sf_target`) ou vérifier l'onglet **🕷️ Scans SpiderFoot**. |
| Anciens dossiers non classés en arbre | Cliquer sur **⚡ Reclassifier** dans l'onglet *Coffre Classé* (`POST /api/vault/reclassify`). |
| Un micro-service affiche `ARRÊTÉ` | Vérifier `podman ps -a` et `podman logs osint-socmint` / `osint-renderer` / `osint-forensics`. |
