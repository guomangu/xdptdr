# 02 — Guide Pédagogique & Formation des Opérateurs (Humains)

Ce manuel vous forme de bout en bout à l'utilisation de la plateforme OSINT isolée : architecture, sécurité OpSec, recherche unifiée, classement automatique, archivage hors-ligne (pour ne jamais avoir à revisiter les sites distants) et portabilité par copier-coller.

---

## 1. Vue d'ensemble : 9 conteneurs en symbiose dans une bulle sécurisée

Plutôt que d'utiliser des outils séparés et risquer des fuites d'IP ou des blocages CAPTCHA, les 9 conteneurs (6 services cœur + 3 micro-services légers) coopèrent automatiquement autour d'un **poste de pilotage unique sur `http://127.0.0.1:8090`** :

```text
Votre Navigateur (accès local 127.0.0.1 uniquement)
   │
   └──► http://127.0.0.1:8090  (🛰️ OSINT Command Center — Hub Central + Passerelle MCP /api/mcp)
           │
           ├──► 🛡️ Sentinel / Auto-VPN (:3845)  ── Connexion auto au meilleur tunnel gratuit (7 essais) + Kill Switch strict
           ├──► 🔍 SearXNG (:8080)              ── Agrégateur de 70+ moteurs (Google, Brave, Yandex, GitHub, Reddit…)
           ├──► 🕷️ SpiderFoot (:5001)           ── Scanner OSINT automatisé (+200 modules & graphes relationnels)
           ├──► 📚 ArchiveBox (:8000)           ── Archivage web communautaire hors-ligne (Readability + Wget)
           ├──► 🗄️ Coffre SQLite FTS5 + Graphe  ── Classement 6 catégories, Web-Check, Auto-Pivot, HMAC-SHA256
           ├──► 🧑‍💻 socmint-worker (:8091)       ── Maigret (pseudos) + Holehe (e-mails)
           ├──► 📸 headless-renderer (:8092)    ── Chromium headless à la demande (pages SPA/JS + captures PNG)
           ├──► 🔬 doc-forensics (:8093)        ── ExifTool (EXIF/GPS) + Poppler (PDF) + Tesseract OCR (fra/eng)
           └──► 🐳 Portainer CE (:9000)         ── Supervision visuelle des conteneurs et logs
```

### Pourquoi c'est sûr et efficace ?
- **Zéro fuite d'IP** : Hub, SearXNG, SpiderFoot et ArchiveBox partagent le namespace réseau de `sentinel-dvpn`. Le Kill Switch `iptables` bloque 100 % du trafic sortant hors tunnel VPN.
- **Connexion VPN automatique** : dès que la stack démarre, le système teste automatiquement les tunnels gratuits les plus rapides (classés par débit Mbps et latence ms) avec **jusqu'à 7 essais en cascade** jusqu'à obtenir un tunnel fonctionnel et une nouvelle IP publique.
- **Zéro ré-exposition aux sites cibles** : les pages trouvées sont capturées localement (HTML + texte propre + empreinte cryptographique **SHA-256** + copie dans **ArchiveBox**). Vous consultez ensuite vos preuves **100 % hors-ligne**.

---

## 2. Démarrage (1 seule commande)

```bash
./osint-stack.sh
```

Attendez 15 à 20 secondes après le lancement pour que l'Auto-VPN choisisse et monte automatiquement le tunnel gratuit le plus rapide, puis ouvrez :
👉 **`http://127.0.0.1:8090`**

---

## 3. Méthodologie complète d'investigation OSINT

### Étape 1 — Contrôle OpSec en un coup d'œil
Dans la barre supérieure du Hub (`:8090`), vérifiez les voyants :
- **VPN ACTIF** (vert) + **Kill Switch ON** (vert) + **🌐 IP publique** (différente de votre box).
- **SpiderFoot**, **SearXNG**, **ArchiveBox** : voyants verts.
- Besoin de changer de pays ou d'IP en cours de route ? Cliquez sur **🔄 Changer d'IP** (ou allez dans l'onglet **🛡️ Sentinel / Auto-VPN** pour choisir un pays cible et relancer la cascade 7 essais).

### Étape 2 — Lancer une investigation unifiée (onglet 🎯 Recherche & Investigation)
1. Saisissez votre cible dans le champ principal :
   - **Domaine** : `exemple.com`
   - **E-mail** : `prenom.nom@exemple.com`
   - **Adresse IP** : `203.0.113.10`
   - **Personne ou pseudonyme** : `Jean Dupont` ou `jdupont` *(le Hub ajoute automatiquement les guillemets attendus par SpiderFoot si nécessaire)*.
2. Sélectionnez vos options :
   - **SearXNG & OSINT Dorks** :
     - *Recherche générale* : requête directe multi-moteurs.
     - *Pack complet automatique* : combine Web + Documents exposés (PDF/DOCX/XLSX) + Sous-domaines + Fuites/Mentions.
     - *Documents sensibles*, *Sous-domaines*, *Fuites/Pastebin*, *Réseaux sociaux & GitHub*.
   - **SpiderFoot** :
     - *Passive* (**recommandé au début**) : discret, aucune requête directe sur l'infrastructure cible.
     - *Footprint* / *Investigate* / *All (+200 modules)* : plus profond, peut durer plusieurs dizaines de minutes.
   - **📦 Archiver auto le Top 5 hors-ligne** *(coché par défaut)* : capture automatiquement en arrière-plan les 5 premiers résultats web dans votre coffre local + ArchiveBox.
3. Cliquez sur **🚀 Lancer l'investigation**.

### Étape 3 — Suivre un scan long en direct
Juste sous les boutons de lancement, la **📟 Console de commandes en direct** affiche en continu les **10 dernières actions** (`$ [heure] module --info "..."`), le statut (`STARTING`, `RUNNING`, `FINISHED`), la durée écoulée (`MM:SS`) et le nombre d'événements.
- Le pipeline est **résilient aux erreurs** : un timeout sur un moteur ou une coupure réseau passagère est signalé en `[WARN]` sans interrompre le scan.
- Vous pouvez interrompre un scan long à tout moment via **⏹️ Arrêter le scan**.

### Étape 4 — Exploiter le classement automatique & pivoter
Les résultats sont **classés automatiquement** en 6 catégories filtrables en 1 clic :
- **👤 Identités & Social** : profils GitHub, LinkedIn, X/Twitter, Reddit, noms, pseudos.
- **📧 Contacts** : adresses e-mail, téléphones, clés PGP.
- **🌐 Infra & Réseau** : domaines, sous-domaines, IP, ASN, DNS, SSL, ports ouverts.
- **📄 Documents** : PDF, DOCX, XLSX, CSV, TXT, archives, fichiers exposés.
- **⚠️ Fuites & Sécurité** : Pastebin, breaches, vulnérabilités, alertes.
- **🔗 Sources Web** : articles et pages générales.

Actions rapides disponibles sur chaque résultat :
- **📦 Archiver hors-ligne** : capture immédiatement la page via le VPN (HTML + texte propre + SHA-256 + ArchiveBox).
- **Pivoter** : recharge l'entité (domaine, e-mail, IP, pseudo) comme nouvelle cible d'investigation.
- **📥 Classer dans le Coffre** : importe et classe automatiquement tous les événements du scan SpiderFoot dans le Coffre SQLite *(également exécuté automatiquement dès qu'un scan SpiderFoot se termine)*.

### Étape 5 — Consulter vos preuves 100 % hors-ligne (onglet 📚 Coffre Classé & Archives)
Vous n'avez plus besoin de revisiter les sites web distants :
1. Tapez n'importe quel mot-clé, e-mail, domaine ou extrait dans la barre **🔎 Rechercher hors-ligne** (index plein-texte **SQLite FTS5** instantané sur toutes vos découvertes ET tout le texte des pages archivées).
2. Filtrez par catégorie OSINT (`👤`, `📧`, `🌐`, `📄`, `⚠️`, `🔗`).
3. Cliquez sur **📖 Lire hors-ligne** pour afficher le texte propre capturé directement dans le Hub, ou **HTML local ↗** / **ArchiveBox (:8000)** pour la version HTML archivée — avec date UTC, IP VPN et empreinte **SHA-256** d'intégrité.

### Étape 6 — Graphe relationnel, Timeline, Corrélations critiques & Auto-Pivot (onglet 🕸️ Graphe & Timeline)
- **⚡ Corrélations critiques** : un bandeau d'alerte signale automatiquement toute entité présente à la fois dans une fuite (`leak`) et dans un profil/infra, ainsi que tout identifiant analytique (`G-`/`UA-`), certificat `SAN` ou e-mail reliant plusieurs cibles distinctes.
- **🕸️ Graphe interactif (Canvas pur)** : zoomez/déplacez à la souris, cliquez sur un nœud pour inspecter ses preuves ou pivoter, et utilisez **🔗 Fusionner deux nœuds** pour dédupliquer deux entités équivalentes.
- **🔄 Auto-Pivot (+1)** : lance automatiquement une passe ciblée (max 5 entités inédites de confiance ≥ 85 %) via SearXNG, Web-Check et SOCMINT.
- **🌐 Web-Check & 🔬 Forensics** : auditez passivement n'importe quel domaine (TLS/SAN, en-têtes HTTP, technologies, `robots.txt`) ou extrayez les métadonnées EXIF/GPS et le texte OCR d'un document PDF/image en 1 clic.

### Étape 7 — Scellement cryptographique, Clés API, Boîte à Outils Rapides, Passerelle MCP & Rapports
- **🔒 Scellement HMAC-SHA256 & Audit en lot** : chaque archive hors-ligne (`<id>.txt`) et chaque export **Markdown (`.md`)** ou **JSON (`.json`)** (incluant désormais toutes les découvertes classées du Coffre, les corrélations critiques et les archives scellées) est signé via `hub-data/vault_secret.key`. Vérifiez l'intégrité d'une archive via **🛡️ Vérifier intégrité** ou de tout le coffre en 1 clic via **🛡️ Vérifier toutes les archives**.
- **🧪 Boîte à Outils Rapides & Journal unifié (onglet 🧰 Outils Connectés)** : exécutez directement depuis le Hub un audit **Web-Check**, une recherche **SOCMINT (Maigret/Holehe)**, une analyse **Forensics (EXIF/PDF/OCR)**, une **Capture Visuelle SPA (PNG)** ou un test de la passerelle **MCP**, et suivez tous les enrichissements en arrière-plan dans le **Journal d'activité unifié**.
- **🔑 Clés API** : cliquez sur **🔑 Clés API** dans la barre supérieure pour configurer GitHub, VirusTotal, Shodan, Hunter.io ou HIBP (stockés localement en `0600` et propagés automatiquement vers SpiderFoot).
- **🤖 Passerelle MCP** : les agents IA locaux peuvent piloter la plateforme en JSON-RPC 2.0 sur `POST http://127.0.0.1:8090/api/mcp` (`osint_search_vault`, `osint_investigate`, `osint_archive_url`, `osint_get_correlations`, `osint_vpn_rotate`).
- **🔗 Navigation croisée (onglet 📁 Dossiers & Rapports)** : depuis chaque dossier sauvegardé, basculez en 1 clic vers son **🕸️ Graphe**, son **📚 Coffre filtré** ou lancez un **🔄 Auto-Pivot**.

---

## 4. Bonnes pratiques OpSec

1. **Profil navigateur dédié** : utilisez un profil Firefox/LibreWolf séparé sans comptes personnels connectés.
2. **Rotation d'IP en 1 clic** : en cas de rate-limiting sur un moteur, cliquez sur **🔄 Changer d'IP** (exclut automatiquement l'IP précédente).
3. **Intégrité des preuves** : chaque archive stocke son hash `SHA-256`, la date UTC et l'IP VPN utilisée dans `hub-data/archives/<cible>/<id>.txt`.
4. **Kill Switch toujours actif** : vérifiable à tout moment via `./osint-stack.sh check-ip`.
5. **Cadre légal** : n'investiguez que des cibles et périmètres autorisés.

---

## 5. Transporter tout le projet (Export / Import par copier-coller)

Toutes vos bases SQLite (`osint_vault.db`, `spiderfoot.db`), vos pages archivées (`hub-data/archives/`, `archivebox-data/`), vos clés Sentinel et votre configuration SearXNG sont dans ce seul dossier :
- **Standard** : `./osint-stack.sh stop` → copiez-collez le dossier → `./osint-stack.sh` sur la nouvelle machine.
- **100 % hors-ligne (avec les 6 images conteneurs)** : `./osint-stack.sh export-images && ./osint-stack.sh stop` → copiez-collez → `./osint-stack.sh`.

---

## 6. Dépannage rapide

| Symptôme | Cause probable | Solution |
| :--- | :--- | :--- |
| SearXNG ne renvoie aucun résultat | Tunnel VPN en cours de connexion ou déconnecté | Cliquez sur **⚡ Connexion Auto (Gratuit)** dans `:8090` et vérifiez le voyant **VPN ACTIF**. |
| Un tunnel VPN échoue à la connexion | Serveur gratuit saturé ou hors ligne | Le système enchaîne automatiquement jusqu'à **7 essais** du plus rapide au moins rapide. |
| ArchiveBox met quelques secondes au 1er démarrage | Initialisation de sa base SQLite au 1er boot | Patientez 10–15 s ; l'archivage intégré du Hub (`hub-data/archives/`) reste immédiatement opérationnel. |
| Portainer (`:9000`) ne liste pas les conteneurs | Socket Podman utilisateur inactif | `systemctl --user enable --now podman.socket` puis `./osint-stack.sh restart`. |
| Un port (`8090`, `8000`, `8080`, `5001`, `9000`) est déjà pris | Conflit sur l'hôte | Modifiez le port dans `.env` puis lancez `./osint-stack.sh restart`. |
