# Architecture OSINT Isolée : SpiderFoot + Sentinel dVPN (Gratuit) & Interfaces Graphiques

Ce document détaille la conception, le déploiement et l'exploitation d'une stack OSINT complète sous **Fedora Linux** utilisant **Podman** (en mode *rootless*). L'objectif est de coupler le moteur d'investigation **SpiderFoot** à un tunnel **Sentinel dVPN** (nœuds communautaires gratuits) via un partage de pile réseau (*Sidecar*), le tout piloté par des **interfaces graphiques (Web UI)** sans aucune ligne de commande requise au quotidien.

---

## 1. Vue d'ensemble de l'architecture

Pour garantir qu'aucune requête OSINT ne fuite par l'adresse IP réelle de la machine hôte, les conteneurs partagent un **namespace réseau unique** (un *Pod*).

```
+-----------------------------------------------------------------------+
|  Hôte Fedora Linux (Accès local uniquement : 127.0.0.1)               |
|                                                                       |
|   [Navigateur Web]                                                    |
|         │                                                             |
|         ├──► http://127.0.0.1:9000  (Portainer - Gestion Conteneurs)  |
|         ├──► http://127.0.0.1:3845  (Sentinel dVPN Web UI)            |
|         └──► http://127.0.0.1:5001  (SpiderFoot OSINT Web UI)         |
|                                                                       |
|  +-----------------------------------------------------------------+  |
|  |  Pod OSINT (Namespace Réseau Partagé + Kill Switch nftables)    |  |
|  |                                                                 |  |
|  |  +---------------------------+   +---------------------------+  |  |
|  |  |   Conteneur 1 : Sentinel  |   |  Conteneur 2 : SpiderFoot |  |  |
|  |  |   (Client dVPN + Web UI)  |◄──┤  (Moteur OSINT + Web UI)  |  |  |
|  |  |   Interface : wg0 / tun0  |   |  (Aucune carte réseau)    |  |  |
|  |  +-------------+-------------+   +---------------------------+  |  |
|  +----------------|------------------------------------------------+  |
+-------------------|---------------------------------------------------+
                    │ Trafic chiffré (WireGuard / V2Ray)
                    ▼
          [Nœud Communautaire Sentinel dVPN] ──► Internet (Cibles OSINT)
```

### Composants retenus
1. **Sentinel dVPN (`sentinel-official/dvpn-node` / client CLI-Web)** : Réseau VPN décentralisé basé sur Cosmos SDK. Il propose une liste de nœuds communautaires **gratuits** (tarifés à `0 udvpn`) accessibles sans achat de cryptomonnaie.
2. **SpiderFoot (`smicallef/spiderfoot`)** : Orchestrateur OSINT automatisé (+200 modules) doté d'une interface web complète pour lancer les scans et visualiser les graphes relationnels.
3. **Portainer CE (`portainer/portainer-ce`)** : Interface graphique web permettant de démarrer, arrêter, redémarrer les conteneurs, surveiller les logs et vérifier la consommation réseau en un clic.

---

## 2. Prérequis système (Fedora)

Avant le déploiement, assurez-vous que Podman, l'outil Compose et le support des interfaces TUN (indispensable pour WireGuard/Sentinel en mode *rootless*) sont actifs sur Fedora :

```bash
# Installation de Podman et podman-compose
sudo dnf install -y podman podman-compose

# Activation du socket Podman utilisateur (requis pour l'interface graphique Portainer)
systemctl --user enable --now podman.socket
```

---

## 3. Arborescence du projet

Créez un répertoire centralisé dans votre espace utilisateur pour stocker les configurations, les clés de portefeuille Sentinel (générées automatiquement pour les nœuds gratuits) et la base de données SQLite de SpiderFoot :

```bash
mkdir -p ~/osint-stack/{sentinel-data,spiderfoot-data,portainer-data}
cd ~/osint-stack
```

Structure finale :
```text
~/osint-stack/
├── compose.yml               # Orchestration complète des services
├── sentinel-entrypoint.sh    # Script d'initialisation du tunnel gratuit et du Kill Switch
├── sentinel-data/            # Clés locales et profils Sentinel dVPN
├── spiderfoot-data/          # Base SQLite des scans et rapports OSINT
└── portainer-data/           # Configuration de l'interface graphique Docker/Podman
```

---

## 4. Configuration de l'orchestration (`compose.yml`)

Créez le fichier `~/osint-stack/compose.yml` avec le contenu suivant. Notez que seul le conteneur `sentinel-dvpn` expose les ports vers `127.0.0.1` (localhost) ; `spiderfoot` est totalement isolé à l'intérieur de la bulle réseau de Sentinel.

```yaml
services:
  # 1. Conteneur Réseau : Client Sentinel dVPN + Interface Web de sélection de nœuds
  sentinel-dvpn:
    image: docker.io/sentinel-official/sentinel-dvpn-client:latest
    container_name: sentinel-dvpn
    cap_add:
      - NET_ADMIN
      - SYS_MODULE
    devices:
      - /dev/net/tun:/dev/net/tun
    sysctls:
      - net.ipv4.conf.all.src_valid_mark=1
      - net.ipv6.conf.all.disable_ipv6=1
    ports:
      - "127.0.0.1:3845:3845"   # Interface graphique Web Sentinel dVPN
      - "127.0.0.1:5001:5001"   # Interface graphique Web SpiderFoot (relayée)
    volumes:
      - ./sentinel-data:/root/.sentinelcli:Z
      - ./sentinel-entrypoint.sh:/entrypoint.sh:Z
    entrypoint: ["/bin/sh", "/entrypoint.sh"]
    restart: unless-stopped

  # 2. Conteneur OSINT : SpiderFoot (partage strictement le réseau de Sentinel)
  spiderfoot:
    image: docker.io/smicallef/spiderfoot:latest
    container_name: spiderfoot-osint
    network_mode: "service:sentinel-dvpn"
    depends_on:
      - sentinel-dvpn
    volumes:
      - ./spiderfoot-data:/var/lib/spiderfoot:Z
    command: ["-l", "0.0.0.0:5001"]
    restart: unless-stopped

  # 3. Interface Graphique d'Administration : Portainer CE
  portainer:
    image: docker.io/portainer/portainer-ce:latest
    container_name: osint-portainer
    ports:
      - "127.0.0.1:9000:9000"   # Interface graphique Web Portainer
    volumes:
      - /run/user/1000/podman/podman.sock:/var/run/docker.sock:Z
      - ./portainer-data:/data:Z
    restart: unless-stopped
```

*(Note : Remplacez `1000` dans `/run/user/1000/podman/podman.sock` par l'UID retourné par la commande `id -u` si votre utilisateur n'est pas le premier créé sur le système).*

---

## 5. Script d'automatisation et Kill Switch (`sentinel-entrypoint.sh`)

Ce script initialise automatiquement un portefeuille local vide (nécessaire au protocole Sentinel pour signer les sessions gratuites), applique un **Kill Switch `nftables` / `iptables`** bloquant toute sortie hors du tunnel VPN (`wg0`/`tun0`), et démarre l'interface graphique web de Sentinel sur le port `3845`.

Créez `~/osint-stack/sentinel-entrypoint.sh` :

```bash
#!/bin/sh
set -e

echo "[*] Initialisation de l'environnement Sentinel dVPN..."

# 1. Création automatique d'un portefeuille local (sans fonds requis pour les nœuds gratuits)
if [ ! -f /root/.sentinelcli/config.toml ]; then
    sentinelcli config init
    printf "12345678\n12345678\n" | sentinelcli keys add osint-free-user --keyring-backend file
fi

# 2. Mise en place du Kill Switch strict (aucun trafic ne sort sans tunnel actif)
iptables -F
iptables -P OUTPUT DROP
iptables -A OUTPUT -o lo -j ACCEPT
iptables -A OUTPUT -o wg+ -j ACCEPT
iptables -A OUTPUT -o tun+ -j ACCEPT
# Autoriser uniquement la connexion initiale au réseau blockchain Sentinel (RPC) et le réseau local Docker/Podman
iptables -A OUTPUT -d 10.0.0.0/8,172.16.0.0/12,192.168.0.0/16 -j ACCEPT
iptables -A OUTPUT -p tcp --dport 26657 -j ACCEPT
iptables -A OUTPUT -p tcp --dport 9090 -j ACCEPT

echo "[*] Démarrage de l'interface graphique Sentinel dVPN sur http://127.0.0.1:3845..."
exec sentinelcli web --listen 0.0.0.0:3845 --keyring-backend file
```

Rendez le script exécutable :
```bash
chmod +x ~/osint-stack/sentinel-entrypoint.sh
```

---

## 6. Déploiement et utilisation des interfaces graphiques

Lancez l'ensemble de la stack en une seule commande :

```bash
cd ~/osint-stack
podman compose up -d
```

Vous disposez désormais de **trois interfaces web locales** accessibles depuis votre navigateur (Firefox ou LibreWolf sur Fedora) :

### Étape A : Choisir un nœud gratuit dans Sentinel dVPN (`http://127.0.0.1:3845`)
1. Ouvrez `http://127.0.0.1:3845`.
2. Allez dans l'onglet **Nodes** (Nœuds).
3. Activez le filtre **Free Nodes / Price = 0** (Nœuds gratuits communautaires).
4. Sélectionnez un pays de sortie (ex. Suisse, Pays-Bas, Allemagne) et cliquez sur **Connect**.
5. *Vérification :* Le statut passe à **Connected** avec une nouvelle adresse IP publique. Tant que vous n'êtes pas connecté, le Kill Switch bloque tout trafic sortant de SpiderFoot.

### Étape B : Lancer une investigation dans SpiderFoot (`http://127.0.0.1:5001`)
1. Ouvrez `http://127.0.0.1:5001`.
2. Cliquez sur **New Scan** dans la barre supérieure.
3. Saisissez le nom de votre investigation et votre **Seed Target** (un domaine `cible.com`, un e-mail `nom@cible.com`, une adresse IP ou un pseudonyme).
4. Choisissez le mode de scan :
   * **All** : Lance les +200 modules (idéal pour un chaînage complet Domaine → E-mail → Pseudo → Réseaux sociaux).
   * **Passive** : Uniquement les sources publiques sans interaction directe avec la cible (recommandé pour une discrétion maximale).
5. Cliquez sur **Run Scan Now** et explorez l'onglet **Graph** pour visualiser les corrélations en temps réel.

### Étape C : Superviser les conteneurs dans Portainer (`http://127.0.0.1:9000`)
1. Ouvrez `http://127.0.0.1:9000` (créez votre mot de passe administrateur lors de la première visite).
2. Sélectionnez l'environnement **local**.
3. Depuis le tableau de bord, vous pouvez visuellement :
   * Démarrer, mettre en pause ou redémarrer `sentinel-dvpn` et `spiderfoot-osint`.
   * Consulter les graphiques d'utilisation bande passante / CPU / RAM.
   * Lire les journaux d'exécution (*Logs*) sans ouvrir de terminal.

---

## 7. Bonnes pratiques OpSec & Maintenance

* **Gestion des clés API dans SpiderFoot** : Bien que Sentinel chiffre votre trafic jusqu'au nœud de sortie, le propriétaire d'un nœud dVPN communautaire voit le trafic sortant non chiffré. Configurez vos clés API gratuites (Shodan, HaveIBeenPwned, VirusTotal, Hunter.io) uniquement en HTTPS dans `Settings` de SpiderFoot, et n'utilisez jamais vos comptes personnels sur le navigateur pendant vos investigations.
* **Rotation d'IP** : Si une cible bloque temporairement vos requêtes (rate-limiting sur les moteurs de recherche ou réseaux sociaux), retournez simplement sur `http://127.0.0.1:3845`, déconnectez le nœud actuel et cliquez sur un autre nœud gratuit dans un autre pays.
* **Sauvegarde des investigations** : Toutes vos bases de données SQLite sont stockées dans `~/osint-stack/spiderfoot-data/spiderfoot.db`. Vous pouvez copier ce fichier ou exporter vos graphes en CSV/JSON/GEXF directement depuis l'interface web de SpiderFoot.
* **Mise à jour des outils** : Depuis Portainer (`Containers` → sélectionner le conteneur → bouton **Recreate** avec l'option *Pull latest image*), vous pouvez mettre à jour SpiderFoot et Sentinel dVPN graphiquement en un clic.