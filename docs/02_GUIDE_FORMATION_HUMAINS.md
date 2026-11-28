# 02 — Facette 1 : Guide Opérationnel, UX/UI & Méthodologie OSINT

Ce guide décrit l'exploitation complète du **Hub Central (`http://127.0.0.1:8090`)**, la méthodologie d'investigation assistée par **détection automatique multi-termes** et **Arbre Récursif Multi-Paliers**, les règles OpSec, la portabilité et le dépannage.

---

## 1. Démarrage & accès rapide

```bash
./osint-stack.sh up        # Démarre les 10 conteneurs (dont osint-tor), configure .env, lance l'Auto-VPN (7 essais)
./osint-stack.sh status    # Vérifie l'état des 10 conteneurs et l'IP publique du tunnel VPN
./osint-stack.sh down      # Arrêt propre (SIGTERM sans perte de données)
```

- **Hub Central (point d'entrée unique)** : `http://127.0.0.1:8090` (barre supérieure indiquant VPN, Kill Switch, IP publique, SpiderFoot, SearXNG, ArchiveBox, `Micro-services 4/4` incluant `osint-tor`, et compteurs Coffre/Cache).
- **Interfaces secondaires (liées à `127.0.0.1`)** : Sentinel `:3845`, SpiderFoot `:5001`, SearXNG `:8080`, ArchiveBox `:8000`, Portainer `:9000`.

---

## 1bis. Démarrage express en 3 étapes (néophyte)

1. **Tapez qui/quoi chercher** dans la barre `#` du Flux (haut de page) : `guillaume anguenot colmar 68000` — les pilules se colorent (🔑 unique, 💎 rare, 🏷️ commun) et les **expansions apprises** apparaissent en dessous (ex. `68000 → colmar → haut-rhin`, la boucle de termes a appris que 68000 = Colmar, Haut-Rhin).
2. Cliquez **🔍 Rechercher** : à chaque clic, les tags saisis passent en zone **✅ Tags validés** — la phrase « guillaume anguenot » devient UN tag 👤 Nom (le backend apprend guillaume ↔ anguenot = nom+prénom), et « 68 000 colmar » devient deux tags liés (🏷️ CP 68000 + 📍 Colmar). Les sources arrivent sous forme de cartes ; cliquez sur n'importe quel **micro-tag** (📍 Colmar, 🏷️ CP 68000 — Colmar, @pseudo, 🆔 UID…) pour l'ajouter et affiner **sans perdre les résultats**.
3. Consultez le panneau de droite (Portrait, clés uniques, tendances, état VPN) et **« Organiser par : »** pour explorer les termes du dossier par catégorie (Lieux & zones, Codes postaux, Métiers, Années, 👤 Noms nom+prénom appris) — un clic ajoute **et confirme** le terme (preuve ★+1).

Raccourcis clavier : `/` focus recherche · `J`/`K` naviguer · `Entrée` inspecter · `A` archiver · `Échap` fermer. Thèmes 🌑/🌗/☀️ en haut à droite.

## 2. Lancer une investigation unifiée (Omni-Input & Compilateur d'Entropie)

Dans l'onglet **🎯 Recherche & Investigation**, le champ **Omni-Input** auto-extensible accepte une cible simple, une requête composée, un numéro de téléphone `E.164` ou un **paragraphe biographique brut multi-lignes** (des puces **Exemples rapides** sont cliquables sous le champ) :

- **Exemples pris en charge automatiquement :**
  - `guillaume anguenot 1998 developpeur web colmar -stage`
  - `06 12 34 56 78` (normalisé automatiquement en `+33612345678` + variantes booléennes)
  - `exemple.fr` ou `contact@exemple.fr` ou un texte complet collé sur plusieurs lignes

### Ce que fait le Hub automatiquement dès la saisie :
1. **Diagnostic d'Entropie en direct (`GET /api/parse-target`)** : sous la barre de saisie, le Hub affiche :
   - La **jauge de Résolvabilité $R_Q$** (*🎯 Chirurgical*, *🔎 Ciblé* ou *🧭 Exploration*) et les connecteurs planifiés.
   - Les **pilules d'entropie colorées** : **🔑 Unique** (ambre : e-mail, téléphone, domaine, `@pseudo`, IP), **💎 Rare** (violet : Prénom Nom, année, code postal), **🏷️ Commun** (bleu ardoise : métier, ville — **cliquable pour exclure `-terme`**) et **🧭 Filtre** (pointillé : exclusions, `site:`, `filetype:`).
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

## 2bis. Flux central « Twitter-like » (vue par défaut, boucle Tag-Driven)

La page d'accueil est désormais un **flux à 3 colonnes** (rail de navigation + fil central + panneau Portrait/OpSec), inspiré de Twitter/X :

- **Barre `Token-Chip` en trois zones explicites** : ① champ d'**ajout d'un terme recherché** (autocomplétion `/api/terms`, expansions apprises en dessous) ; ② zone **✅ Tags validés** (pilules colorées par entropie 🔑 unique / 💎 rare / 🏷️ commun / 🧩 caractéristique, **type d'information affiché sur chaque pilule** — 📍 Lieu, 🏷️ CP, 💼 Métier, @ Pseudo, ✉️ E-mail, 🆔 UID… — clic = cycle 🔒 noyau (+) ↔ ~ contexte (OR), 🚫 = refuser, × = retirer) ; ③ zone **🚫 Tags refusés** (clic = réintégrer, × = supprimer ; envoyés en `-terme` dans les requêtes). Boutons : **🔍 Rechercher** (chaque clic valide les tags saisis en « Tags validés » ; mode incrémental : conserve le dossier `inv_id`, n'envoie que les requêtes delta des nouveaux tags, marque `qual:delta_new` et re-score la corroboration), **🆕 Nouveau dossier**. (Plus de bouton Pivoter manuel : les pivots sont **automatiques** ; le bouton **➕ Tag** d'une carte ajoute l'élément aux tags validés et le confirme.) Sous la barre, les connecteurs recommandés par `execution_plan` sont des mini-toggles 1 clic (+ sélecteur Auto-Pivot).
- **Cartes « tweet-like »** : chaque source affiche titre/lien, extrait, jauge de confiance 🎯, et **tous ses tags** (`display_chips` serveur + tags bruts `type:*`/`domain:*`/`qual:*`), chacun avec son **type affiché** (📍 Lieu, 🏷️ CP 68000 — Colmar, @ Pseudo, 🆔 UID…). **Clic sur un tag = l'ajouter aux tags validés** (avec option *auto-complétion au clic*), **clic sur `−` = le refuser à la volée** (zone 🚫 + filtre local immédiat), et **🚫 Refuser** sur la carte exclut toute l'information. Le bouton *Rechercher* pulse pour lancer la vague en une fois.
- **Bannière « ↑ N nouvelles sources »** lors des enrichissements arrière-plan (Auto-Pivot, archives) : le flux ne saute jamais, cliquez pour intégrer avec un liseré temporaire. Badges **✨ Nouveau** et **✓ Corroboré (+N %)** sur les cartes delta.
- **Tiroir d'inspection** (Entrée) : lecture hors-ligne, Web-Check, Forensics, graphe sans quitter le flux. **Raccourcis** : `/` focus barre, `J`/`K` navigation carte, `Entrée` inspecter, `A` archiver, `Échap` fermer.
- **Responsive** : 3 colonnes ≥ 1280 px, rail icônes 72 px en 768–1279 px, bottom bar 56 px + header auto-rétractable en < 768 px. **3 thèmes** : 🌑 Lights Out, 🌗 Dim (défaut), ☀️ Clair (persistés en `localStorage`).
- **Anti-faux-positifs nominatifs** : variantes d'ordre du nom (Nom Prénom ↔ Prénom Nom), un match en *snippet seul* reste sous le seuil `family:direct` (0.85), aucun pivot automatique sur un seul token du nom, et l'auto-archivage ne scelle que les cibles directes (`S_anchor ≥ 0.85`).
- **Boucle d'auto-enrichissement des termes** : « 68 000 » est normalisé en `68000`, enrichi statiquement en **Haut-Rhin**, et appris par co-occurrence en **Colmar** (`term_index` SQLite, +1 preuve par occurrence et par confirmation). La barre de saisie propose l'autocomplétion (`GET /api/terms`), l'aperçu affiche les expansions apprises (➕), les chips affichent « CP 68000 — Colmar (Haut-Rhin) », et les requêtes SearXNG s'auto-élargissent (`68 000 colmar haut-rhin`). Le sélecteur **« Organiser par : »** du flux référence les catégories de termes du dossier (📍 Lieux & zones, 🏷️ Codes postaux, 💼 Métiers, 📅 Années, 👤 Noms) : Colmar, puis Mulhouse, puis les zones — **un clic ajoute le terme à la recherche et le confirme** (preuve ★+1) pour le profil recherché.

## 3. Explorer les résultats : Profils Probabilistes & Pivot 6 Axes (la fiche auto-résumé « Portrait » a été retirée de l'UI)

Disponible à la fois dans **🎯 Recherche & Investigation** et dans **📚 Coffre Classé & Archives Hors-Ligne** :

1. **Fiche Portrait retirée de l'UI** (auto-résumé « Sous-Profil Dominant » jugé trompeur) : l'endpoint `GET /api/investigations/<id>/portrait` et l'outil MCP `osint_get_portrait` restent disponibles pour l'API, avec la **chaîne de fiabilité quantifiée** du dossier (`reliability`). Le panneau de droite du flux affiche les **clés uniques** (clic = ajout aux tags validés), les **tags du dossier** et l'état VPN/OpSec.
2. **Sélecteur de Pivot 6 Axes (en mémoire, $< 5\text{ ms}$)** : barre segmentée **`Organiser par : [ 🧬 Profils | 🎯 Identité | 🎨 Art | 🕒 Temps | 💎 Rareté | ⚖️ Preuve ]`** permettant de réorganiser instantanément tout l'arbre sans relancer de requête réseau.
3. **Profils Probabilistes Emboîtés (`axis=profiles`)** : structure les résultats en **`PROFIL` → `SOUS-PROFIL` → `SOUS-SOUS-PROFIL`** avec jauges visuelles de chance (`%`). Les traces ambiguës apparaissent sous forme de **cartes pointillées interactives** (*🔀 Hypothèse XX%*) avec deux boutons en 1 clic : **`✓ Confirmer ici`** ou **`✕ Écarter`**.
4. **Bascule de vue & Filtrage bi-axial** : **🌲 Vue Arbre** ↔ **📋 Vue Liste**, filtres multi-axes (`domain:*`, `type:*`), indicateur Signal/Bruit et actions contextuelles sur chaque nœud (**📖 Lire hors-ligne**, **📦 Archiver**, **📸 PNG**, **🌐 Web-Check**, **🔬 Forensics**, **Pivot**).

---

## 4. Graphe Relationnel, Boîte à Outils Deep/Dark Web & Rapports Scellés

- **🕸️ Graphe & Timeline** : visualisation interactive HTML5 Canvas, filtre **🎯 Signal utile seul**, inspecteur de nœud enrichi (profil probabiliste, `art:*`, `tier:*`, `external_uid` et cycle de vie Chrono-OSINT `Créé / MAJ / Clos`), badge de **profil circadien** (fuseau UTC estimé) et panneau d'**arbitrage humain `CONFLICTS_WITH`** (**✅ Confirmer homonyme distinct** / **🔗 Forcer la fusion**).
- **🧰 Boîte à Outils Rapides (`tab-tools`)** : exécution directe et injection Coffre pour **Web-Check**, **SOCMINT**, **Forensics**, **Chromium PNG**, **🌊 Deep Web Gratuit** (Git `.keys`/commits, PGP HKP, `crt.sh`, Wayback CDX, Telegram `t.me/s/`, Pastes/Gists) et **🧅 Dark Web** (Ahmia passif + mode actif opt-in `.onion` v3 via `osint-tor:9050` scellé HMAC), plus test en 1 clic de la **passerelle MCP (9 outils)**.
- **📁 Dossiers & Rapports scellés** : export `.md` et `.json` scellés par **SHA-256 + HMAC-SHA256** (`hub-data/vault_secret.key`).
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
