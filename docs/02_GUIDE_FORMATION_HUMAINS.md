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
   - Barre de progression en direct avec boutons **⏸️ Pause** / **▶️ Reprendre** (aucune requête externe pendant la pause, reprise exacte) et **⏹️ Stopper Auto-Pivot**, plus actualisation temps réel de l'arbre.
   - **Sauvegarde à la volée** : bouton **💾 Dossier** (barre de recherche ou bannière « Recherche en cours ») pour créer/mettre à jour un dossier à n'importe quel moment — la recherche reste ainsi reprenable plus tard même en cas d'erreur.
4. **Classement probabiliste par pertinence** : chaque résultat est scoré de **0 % à 100 %** et trié du plus probablement pertinent au moins pertinent :
   - Un profil corroborant l'identité noyau **+ plusieurs qualificateurs** (ex. `✓ colmar`, `✓ developpeur web`, `✓ 1998`) apparaît **en tête** (~96–99 %, `🎯 Cible directe`).
   - Un profil au même nom **sans aucun qualificateur confirmé** est automatiquement isolé dans `👥 Homonymes` (~70–74 %).
   - Une page mentionnant uniquement `colmar` et `developpeur web` sans l'identité noyau est reléguée en `🌫️ Bruit lexical` (~12–23 %).

---

## 2bis. Page Investigation en 3 blocs (Triage anti-faux-positifs) & Coffre plein cadre

La page **Investigation** suit un template strict en **3 blocs verticaux** conçu pour rester fluide et lisible même face à **des milliers de faux positifs** :

1. **Bloc 1 — Recherche & Informations initiales du Profil** :
   - La barre de recherche ajoute les N informations initiales au **Profil (parent ultime)**, avec possibilité d'associer un **lien source externe** et une **citation** (`+ Source / Citation`).
   - Sélecteur **Auto-Pivot (`0` à `5` passes)** : si le niveau est réglé sur `4`, chaque information associée découverte sert automatiquement de pivot sur 4 passes successives.
   - Moteurs & Sources repliables + **Journal en direct** compact en 1 ligne (qui se déplie automatiquement pendant une recherche active).
2. **Bloc 2 — Arbre Personnel (Triage rapide par rareté + Arbre Validé & Arbre Refusé)** :
   - **Triage rapide par rareté** : affiche le **1ᵉʳ résultat non validé de chaque niveau de rareté** (`Unique`, `Rare`, `Caractéristique`, `Commun`) avec son type (modifiable au clic), son lien source externe et sa citation. En 1 clic : **`✓ Valider`** (ajoute à l'Arbre Validé), **`✕ Refuser`** (déplace dans l'Arbre Refusé), **`» Passer`**, ou **`✕ Source`** (rejette en lot tous les faux positifs exclusifs d'un domaine bruyant). L'élément suivant du même niveau apparaît instantanément.
   - **Deux Arbres Personnels** (`✓ Validé` / `✕ Refusé` / `Les deux`) : les informations validées/recherchées s'affichent sous forme de **cartes structurées identiques aux résultats trouvés** (type, rareté, source cliquable, citation, nombre de sources corroborantes, actions Pivoter / Filtrer / Refuser), groupées sous le **Profil (parent ultime)** et persistées localement par dossier. L'Arbre Refusé conserve tous les faux positifs écartés (réversibles en 1 clic via `↺ Valider`). **Les refus sont persistés serveur** (`rejected_items`) : relancer une recherche ne réintègre jamais automatiquement une information refusée (seul un clic explicite « Valider » la réintègre).
3. **Bloc 3 — Arbre d'Information Natif (Ordonné par Rareté & Paginé)** :
   - Réordonné automatiquement du plus rare au plus commun (`Unique` → `Rare` → `Caractéristique` → `Commun`) à chaque nouveau résultat.
   - **Filtrage instantané anti-bruit** (recherche plein texte + filtres `Non triés`, `Tous`, `Validés`, `Refusés`, `Signal utile seul`), **pagination par tranches de 20–25** et bascule de vue (`Arbre par Rareté`, `Par Source`, `Arbre Serveur`, `Termes appris`).

La page **Coffre & Archives** exploite désormais toute la largeur disponible (sans colonne droite vide), avec bannière de corrélations résumée/dépliable, facettes Domaines & Types repliables, pagination fluide de la vue liste et filtre instantané des pages archivées hors-ligne.

- **Raccourcis clavier** : `/` focus barre, `J`/`K` navigation, `Entrée` inspecter, `A` archiver, `Échap` fermer. **3 thèmes** : `OLED`, `Dim` (défaut), `Clair`.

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
| SearXNG retourne 0 résultat ou timeout | Un repli contrôlé **sans guillemets stricts** (filtré ensuite par `filter_name_collisions`) est désormais lancé automatiquement si les phrases entre guillemets reviennent vides (accents, ordre Prénom/Nom). Si cela persiste : tunnel VPN non connecté ou nœud lent → cliquer **🔄 Changer d'IP** (Auto-VPN 7 essais) dans la barre du Hub. |
| La recherche semble s'arrêter sur « darkweb » sans lancer les 5 niveaux d'Auto-Pivot | Corrigé : l'Auto-Pivot démarre désormais dès que `autopivot_depth > 0`, même si SearXNG renvoie 0 résultat initial, en attendant brièvement (jusqu'à 12 s) les enrichissements asynchrones (Deep Web, Dark Web, SOCMINT, Open Data). En cas de 0 candidat pivotable ou de SpiderFoot arrêté (profil `light`), un `[WARN]` explicite est affiché dans le journal. |
| SpiderFoot refuse la cible | Utiliser la saisie standard du Hub (qui extrait automatiquement `sf_target`) ou vérifier l'onglet **🕷️ Scans SpiderFoot**. |
| Anciens dossiers non classés en arbre | Cliquer sur **⚡ Reclassifier** dans l'onglet *Coffre Classé* (`POST /api/vault/reclassify`). |
| Un micro-service affiche `ARRÊTÉ` | Vérifier `podman ps -a` et `podman logs osint-socmint` / `osint-renderer` / `osint-forensics`. |
| Pastille « Stack 1/3 » en warning | Faux positif en profil `light` : SpiderFoot/ArchiveBox ne tournent qu'en profil `full`. La pastille est désormais profil-aware (`Stack 1/1 (light)` = OK). Lancer `./osint-stack.sh up full` pour les activer. |
| Le bouton « Arrêter » est grisé sans recherche | C'est l'état **inactif explicite** : il affiche désormais « ⏹️ Aucune recherche active » tant qu'aucun scan/recherche ne tourne. |
| Une erreur (ex. darkweb) semble « tuer » la recherche | Corrigé : chaque étape est isolée côté serveur (champ `errors` + journal `[WARN]`), et toute erreur de route renvoie un JSON 500 propre au lieu de couper la connexion. Le dossier est sauvegardé dès le départ. |
| Des infos refusées réapparaissent « validées » à la relance | Corrigé : les refus (terme/domaine) sont persistés serveur (`rejected_items`) et réappliqués à l'insertion ; la synchro auto de recherche ne réintègre jamais un refus (seul un clic explicite « Valider » le fait). |
| Je veux sauvegarder en plein milieu d'une recherche | Bouton **💾 Dossier** (barre de recherche ou bannière « Recherche en cours ») : `POST /api/investigations/save-now` crée/met à jour le dossier immédiatement — reprenable plus tard. |
| Mettre en pause / reprendre l'Auto-Pivot | Boutons **⏸️ Pause** / **▶️ Reprendre** dans la bannière auto-pivot (`/api/investigate/autopivot/pause|resume`) : aucune requête externe pendant la pause, les pivots déjà faits ne sont pas refaits. |
