# Plateforme SOC IDS/IPS — Guide du Développeur

**Tableau de bord SOC haute gamme pour la détection et la prévention d’intrusions réseau**

---

## 1. Vue d’ensemble du projet

Ce dépôt contient une **plateforme SOC (Security Operations Center)** complète, associant un **système de détection d’intrusions (IDS)** et des capacités **de prévention (IPS)**. Elle est conçue pour un usage en laboratoire académique et en démonstration.

L’interface de supervision est un **tableau de bord web** à l’esthétique « SOC / analyste » : fond sombre, palette néon (vert émeraude, bleu électrique, rouge pour les alertes critiques), polices monospace pour les données, effets de type glassmorphism et bandeau d’alertes en direct façon terminal. Les analystes peuvent y consulter les statistiques en temps réel, les graphiques (répartition des types d’attaques, intensité du trafic), la file d’alertes prioritaires, la chronologie des attaques et la liste des IP bloquées. Chaque alerte est **cliquable** pour ouvrir une fenêtre d’**inspection approfondie des paquets (DPI)** ; un bouton **« Bloquer l’IP »** permet d’envoyer une requête au module IPS pour bloquer l’adresse source.

Côté backend, un **sniffer** basé sur Scapy capture le trafic sur une interface configurable ; un **moteur de détection** (signatures + comportement) produit les alertes ; un **module pare-feu** gère la liste noire des IP ; un **journal forensique** et un **moteur de corrélation** alimentent les campagnes d’attaques et les rapports. Le tableau de bord est servi par **Flask** et communique avec le noyau via des API REST ; les graphiques sont rendus par **Chart.js** avec rafraîchissement automatique.

---

## 2. Prérequis

### 2.1 Logiciels

- **Python 3** (3.8 ou supérieur recommandé)
- **pip** pour l’installation des dépendances
- Droits suffisants pour la **capture de paquets** sur l’interface réseau (exécution en `root` ou capacités appropriées)

### 2.2 Dépendances Python

Les bibliothèques suivantes sont requises (déclarées dans `requirements.txt`) :

| Bibliothèque | Rôle |
|--------------|------|
| **scapy** | Capture et analyse des paquets (sniffing, dissection Ethernet/IP/TCP/UDP/ICMP) |
| **Flask** | Serveur web et API REST du tableau de bord SOC |
| **psutil** | Métriques système (CPU, RAM) pour les indicateurs de santé du tableau de bord |

Installation :

```bash
pip3 install -r requirements.txt
```

Sous Debian/Ubuntu, en cas d’échec d’installation de Scapy, les paquets système peuvent être utiles :

```bash
sudo apt update
sudo apt install -y python3 python3-pip
```

---

## 3. Installation et configuration

### 3.1 Récupération du projet

Cloner ou copier le projet dans un répertoire de travail sur la machine qui jouera le rôle d’**IDS** (par ex. une VM Debian).

### 3.2 Installation des dépendances

À la racine du projet (`ids_project`) :

```bash
pip3 install -r requirements.txt
```

### 3.3 Configuration de l’interface de surveillance

L’IDS doit écouter sur l’**interface connectée au réseau de laboratoire** (réseau interne VirtualBox), et non sur l’interface NAT.

1. Identifier le nom de l’interface sur la machine IDS (Debian/Ubuntu) :
   - Souvent `enp0s8`, `eth1` ou `ens33` pour la deuxième carte (réseau interne).
   - Commande : `ip link show` ou `ip addr`.

2. Ouvrir le fichier de configuration :
   ```text
   core/config.py
   ```

3. Ajuster la constante **`MONITOR_INTERFACE`** :
   ```python
   MONITOR_INTERFACE: str = "enp0s8"   # ex. "eth1", "ens33" selon votre VM
   ```

Les autres paramètres (seuils de détection, chemins des logs et rapports, hôte/port du tableau de bord) sont également définis dans ce fichier.

### 3.4 Accès au tableau de bord depuis la machine hôte (optionnel)

Par défaut, Flask écoute sur `127.0.0.1:5000`. Pour consulter le tableau de bord depuis le navigateur de la **machine hôte** :

- **Option A — Écoute sur toutes les interfaces**  
  Dans `core/config.py`, définir par exemple :
  ```python
  DASHBOARD_HOST: str = "0.0.0.0"
  DASHBOARD_PORT: int = 5000
  ```
  Puis autoriser le port 5000 dans le pare-feu de la VM si nécessaire, et accéder à `http://<IP_de_la_VM_IDS>:5000/`.

- **Option B — Redirection de port VirtualBox**  
  Garder `DASHBOARD_HOST = "127.0.0.1"` sur l’IDS et configurer une règle de redirection dans VirtualBox : **Paramètres de la VM → Réseau → Avancé → Réseau privé hôte** ou **NAT → Réglages des options avancées → Redirection de ports** : par ex. hôte `127.0.0.1`, port `5000` → invité port `5000`. Accéder alors à `http://127.0.0.1:5000/` depuis l’hôte.

---

## 4. Utilisation

### 4.1 Démarrer l’IDS

À la racine du projet, avec les privilèges nécessaires à la capture réseau :

```bash
sudo python3 main.py
```

Ou en utilisant le script fourni :

```bash
chmod +x scripts/start_ids.sh
./scripts/start_ids.sh
```

Au démarrage, le programme affiche notamment :
- l’interface de surveillance utilisée ;
- l’URL du tableau de bord (ex. `http://127.0.0.1:5000`) ;
- le nombre de signatures de menaces chargées ;
- les seuils de détection actifs.

Le **sniffer** tourne en boucle ; le **tableau de bord Flask** est lancé dans un thread séparé.

### 4.2 Accéder au tableau de bord

Dans un navigateur (sur l’IDS ou sur la machine hôte si configuré) :

```text
http://127.0.0.1:5000/
```

(ou `http://<IP_IDS>:5000/` si écoute sur `0.0.0.0`.)

L’interface affiche la barre d’état système, le bandeau d’alertes en direct, le résumé de session, les graphiques et les listes d’alertes. Les données sont rafraîchies automatiquement (sans rechargement complet de la page).

### 4.3 Arrêter l’IDS et générer les rapports

Interrompre le programme avec **Ctrl+C**. À l’arrêt, des **rapports d’incident** sont générés dans le répertoire `reports/` :
- **TXT** : résumé lisible (statistiques, campagnes, alertes prioritaires, IP bloquées, chronologie) ;
- **CSV** : métriques pour analyse ou tableur ;
- **JSON** : structure complète (chronologie, campagnes, file de priorité, métadonnées).

Les chemins exacts sont affichés dans la console.

---

## 5. Présentation des fonctionnalités SOC du tableau de bord

### 5.1 Barre d’état système

En haut de la page : indicateurs **« En ligne »** pour les modules **Sniffer**, **Détection** et **Pare-feu**, avec pastilles colorées (vert = actif, rouge = erreur). Reflète l’état des composants côté serveur.

### 5.2 Bandeau d’alertes en direct (ticker)

Bandeau défilant en haut du tableau de bord, style **sortie terminal** : les dernières alertes défilent avec horodatage, type d’attaque, IP source et destination, et niveau de sévérité (info / avertissement / critique). Données fournies par l’API `/api/ticker` et rafraîchies périodiquement en JavaScript.

### 5.3 Graphiques (Chart.js)

- **Répartition des types d’attaques** : graphique en secteurs (pie chart) des catégories d’alertes (ex. SYN scan, force brute SSH, flood ICMP). Données : `/api/charts/attack-types`.
- **Intensité du trafic** : courbe temporelle (line chart) du volume d’attaques par intervalle de temps. Données : `/api/charts/attacks-over-time`.
- **Top attaquants** : graphique en barres des adresses IP sources les plus actives. Données : `/api/charts/top-attackers`.

Les graphiques utilisent une palette cohérente avec le thème SOC (dégradés vert/bleu néon) et sont mis à jour automatiquement sans rechargement de page.

### 5.4 Bouton « Bloquer l’IP » (IPS)

Sur chaque alerte (flux d’alertes en direct, file d’alertes prioritaires) et sur la liste des **IP sources principales**, un bouton **« Bloquer l’IP »** (ou **« Bloquer »**) est affiché. Au clic :

1. Une demande de confirmation est proposée (IP et raison).
2. Une requête **POST** est envoyée à l’endpoint **`/api/block-ip`** avec un corps JSON `{ "ip": "<adresse>", "reason": "<raison>" }`.
3. Le serveur enregistre l’IP dans la liste noire du module pare-feu (simulation ou exécution de règles type iptables, selon l’implémentation).
4. La liste des **IP bloquées** est mise à jour dans le résumé et dans la section dédiée du tableau de bord.

Ce mécanisme illustre la **fonction IPS** : réaction manuelle de l’analyste depuis l’interface SOC.

### 5.5 Inspection approfondie des paquets (DPI)

Chaque ligne d’alerte (flux en direct, chronologie, file prioritaire) est **cliquable**. Un clic ouvre une **fenêtre modale** d’inspection détaillée du paquet (DPI), contenant notamment :

- Horodatage, type d’alerte ;
- IP source et destination ;
- Ports source et destination ;
- Protocole, drapeaux TCP, type ICMP ;
- Taille du paquet, catégorie de menace ;
- Aperçu de la charge utile et détails complémentaires.

Les données sont fournies par l’API **`/api/packet-details/<type>/<src_ip>/<dst_ip>`**, alimentée par le journal forensique et le moteur de détection.

### 5.6 Indicateurs de santé et surveillance système

Une section **Surveillance système** affiche des **jauges** (ou barres) pour :
- **CPU** : pourcentage d’utilisation processeur ;
- **RAM** : pourcentage d’utilisation mémoire ;
- **Paquets/s** : débit d’alertes (ou de paquets) par seconde.

Les valeurs proviennent de l’API **`/api/system/health`** (psutil côté serveur). Couleurs adaptées au niveau (vert / orange / rouge) selon des seuils configurables dans le front-end.

---

## 6. Structure du projet (référence)

```text
ids_project/
├── main.py                 # Point d’entrée : initialisation SOC, sniffer, dashboard
├── requirements.txt        # scapy, Flask, psutil
├── CAHIER_DES_CHARGES.md   # Cahier des charges (spécifications)
├── README.md               # Ce guide
├── core/
│   ├── config.py           # Configuration (interface, seuils, chemins, dashboard)
│   ├── logger.py           # Logs console et fichier
│   ├── stats.py            # Statistiques et chronologie des alertes
│   ├── sniffer.py          # Capture de paquets (Scapy)
│   ├── detection.py        # Moteur de détection (signatures + comportement)
│   ├── firewall.py         # Liste noire IP (simulation IPS)
│   ├── threat_intel.py     # Base de menaces et sévérités
│   ├── correlation.py      # Corrélation d’événements et campagnes
│   ├── prioritizer.py      # Priorisation des alertes
│   ├── forensic.py         # Journal forensique (métadonnées paquets)
│   └── reporter.py         # Enregistrement PCAP et rapports TXT/CSV/JSON
├── dashboard/
│   ├── app.py              # Application Flask et API REST
│   ├── templates/
│   │   └── index.html      # Page principale du tableau de bord SOC
│   └── static/
│       ├── style.css       # Styles (thème SOC / néon)
│       └── main.js         # Logique client (graphiques, ticker, DPI, blocage IP)
├── scripts/
│   ├── start_ids.sh        # Lancement de l’IDS (sudo python3 main.py)
│   ├── demo_attack.sh      # Scénario d’attaque de base (Kali)
│   ├── coordinated_attack.sh
│   └── multi_stage_intrusion.sh
├── logs/                   # Créé à l’exécution : alerts.log, captures/, forensic/
└── reports/                # Rapports de session (TXT, CSV, JSON)
```

---

## 7. Scripts de démonstration (côté attaquant)

Depuis une machine **Kali** (ou autre attaquant) sur le même réseau interne que l’IDS et la cible, des scripts permettent de simuler des attaques pour alimenter le tableau de bord :

- **`scripts/demo_attack.sh`** : démonstration de base (scans, floods, etc.).
- **`scripts/coordinated_attack.sh`** : campagne coordonnée pour mettre en évidence la corrélation et les campagnes.
- **`scripts/multi_stage_intrusion.sh`** : scénario multi-étapes (reconnaissance, exploitation, DoS).

À n’utiliser que dans un **réseau isolé** (laboratoire VirtualBox) à des fins pédagogiques.

---

## 8. Licence et cadre d’utilisation

Projet à vocation **académique**. Les outils et scripts d’attaque ne doivent être utilisés que dans un environnement contrôlé et autorisé. Pour toute question sur l’installation, la configuration ou les fonctionnalités, se référer au **Cahier des Charges** (`CAHIER_DES_CHARGES.md`) et au code source (docstrings et commentaires).
## 🛡️ Documentation & Results

### 📄 Final Project Report
You can download the full project report here: [ZAHI_EL_HOUSSINE.pdf](./ZAHI_EL_HOUSSINE.pdf)

### 📸 Dashboard Showcase

**1. Normal Monitoring State**
![Safe State](dashboard_nominal.png)

**2. Critical Alert Detected**
![Alert State](dashboard_alert.png)