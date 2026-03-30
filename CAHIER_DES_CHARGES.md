# Cahier des Charges — Plateforme SOC IDS/IPS

**Projet académique : Système de Détection et de Prévention d'Intrusions (IDS/IPS) avec tableau de bord SOC**

---

## 1. Contexte et problématique

### 1.1 Contexte

Les réseaux informatiques sont aujourd'hui exposés à une multitude de menaces : balayages de ports, tentatives de force brute, attaques par déni de service (DoS), campagnes multi-étapes et activités de reconnaissance. La surveillance passive du trafic ne suffit plus ; il devient nécessaire de **détecter** les comportements malveillants en temps réel et, le cas échéant, de **réagir** pour bloquer les sources d’agression.

Un **Système de Détection d’Intrusions (IDS)** analyse le trafic réseau et signale les événements suspects. Un **Système de Prévention d’Intrusions (IPS)** va plus loin en permettant de bloquer activement les flux identifiés comme hostiles (par exemple via des règles pare-feu). Une **plateforme SOC (Security Operations Center)** intègre ces capacités dans une interface unique destinée aux analystes : visualisation en temps réel, corrélation d’événements, inspection approfondie des paquets et prise de décision (blocage d’IP, etc.).

### 1.2 Problématique

Comment concevoir et réaliser une **plateforme SOC interactive** qui :

- capture et analyse le trafic en temps réel sur un segment réseau ;
- détecte les attaques connues (signatures) et les comportements anormaux (analyse comportementale) ;
- permet de **bloquer** les adresses IP identifiées comme hostiles (fonction IPS) ;
- offre une **inspection approfondie des paquets (DPI)** pour chaque alerte ;
- présente les résultats dans un **tableau de bord visuel** adapté à un contexte opérationnel (graphiques, indicateurs de santé, file d’alertes prioritaires) ?

Ce cahier des charges formalise les objectifs, les exigences fonctionnelles et techniques, ainsi que l’architecture réseau retenue pour ce projet.

---

## 2. Objectif général

**Concevoir et implémenter une plateforme SOC de type IDS/IPS** permettant :

1. **La surveillance en temps réel** du trafic sur une interface réseau dédiée (machine IDS).
2. **La détection** des attaques par signatures (scans SYN, force brute SSH, floods ICMP/SYN, balayages multi-cibles, etc.) et par analyse comportementale (taux de paquets anormal).
3. **La prévention** via un module IPS : blocage des adresses IP malveillantes (simulation ou exécution de règles type iptables).
4. **L’inspection approfondie des paquets (DPI)** : consultation détaillée (IP source/destination, ports, protocole, drapeaux TCP, aperçu de la charge utile) pour chaque alerte.
5. **La visualisation et l’analyse** au travers d’un tableau de bord web interactif (graphiques, indicateurs système, bandeau d’alertes en direct, bouton « Bloquer l’IP »).

Le tout doit s’intégrer dans une **architecture de laboratoire à trois nœuds** (attaquant, IDS, cible) pour des démonstrations académiques reproductibles.

---

## 3. Exigences fonctionnelles

| Référence | Exigence | Description |
|-----------|----------|-------------|
| **F1** | **Capture de paquets (sniffing)** | Capture en temps réel du trafic sur une interface configurable (ex. `enp0s8`). Utilisation de la bibliothèque Scapy ; mode sans stockage massif (`store=0`) pour les performances. Extraction des champs pertinents (IP, ports, protocole, drapeaux) avant transmission au moteur de détection. |
| **F2** | **Détection en temps réel** | Moteur de détection combinant : (a) **détection par signatures** (seuils configurables pour scans SYN, floods ICMP/SYN, force brute SSH, balayages de ports, scans multi-cibles) ; (b) **détection comportementale** (taux de paquets anormal par source). Chaque alerte est typée, horodatée et associée à un niveau de sévérité (INFO, WARNING, CRITICAL). |
| **F3** | **Blocage IPS** | Possibilité de bloquer une adresse IP depuis le tableau de bord (bouton « Bloquer l’IP »). Appel à un endpoint Flask qui enregistre l’IP en liste noire (simulation ou exécution de commandes type iptables). La liste des IP bloquées est affichée et prise en compte par le module pare-feu. |
| **F4** | **Inspection approfondie des paquets (DPI)** | Pour chaque alerte, accès à une fiche détaillée (modal) contenant : IP source/destination, ports source/destination, protocole, drapeaux TCP, type ICMP si applicable, TTL, taille du paquet, aperçu de la charge utile, catégorie de menace et détails associés. Les données sont dérivées du moteur de détection et du journal forensique. |
| **F5** | **Analytique visuelle** | Tableau de bord web comprenant : résumé de session (nombre d’alertes, alertes critiques, campagnes, IP bloquées) ; graphique en secteurs pour la répartition des types d’attaques ; courbe d’intensité du trafic dans le temps ; graphique des principaux attaquants ; indicateurs de santé système (CPU, RAM, débit paquets/s) ; bandeau défilant d’alertes en direct ; file d’alertes prioritaires et chronologie des attaques. Rafraîchissement automatique des données sans rechargement de page. |

Exigences complémentaires implicites : journalisation des alertes (fichier + forensique), corrélation d’événements pour la détection de campagnes, priorisation des alertes, génération de rapports d’incident (TXT, CSV, JSON) en fin de session.

---

## 4. Stack technique

| Composant | Technologie |
|-----------|-------------|
| **Système d’exploitation (machine IDS)** | Debian 13 (ou Debian 12 / Ubuntu 22.04 LTS) |
| **Langage principal** | Python 3 |
| **Capture et analyse de paquets** | Scapy |
| **Serveur web / API** | Flask |
| **Tableau de bord (front-end)** | HTML5, CSS3, JavaScript ; Chart.js pour les graphiques ; Font Awesome pour les icônes |
| **Métriques système** | psutil (CPU, RAM) |
| **Virtualisation / laboratoire** | VirtualBox (réseau interne pour isoler attaquant, IDS et cible) |

**Dépendances Python (extrait du projet)** : `scapy`, `Flask`, `psutil`. Installation recommandée via `pip install -r requirements.txt`.

---

## 5. Architecture réseau (laboratoire à trois nœuds)

L’environnement de démonstration repose sur une **architecture à trois machines virtuelles** au sein d’un même réseau VirtualBox de type **réseau interne** (pas d’accès direct à Internet par ce segment), afin de garantir la reproductibilité et la sécurité des expériences.

### 5.1 Rôles des nœuds

| Nœud | Rôle | Système type | Interface labo |
|------|------|----------------|-----------------|
| **Kali Linux** | Attaquant | Kali Linux (outils de test d’intrusion : nmap, hping3, etc.) | Réseau interne VirtualBox (ex. 192.168.56.0/24) |
| **Debian IDS** | Capteur / SOC | Debian 13, Python 3, Scapy, Flask | Une interface NAT (accès hôte/Internet) ; une interface sur le réseau interne pour écouter le trafic |
| **Metasploitable** | Cible | Metasploitable2 ou serveur vulnérable | Réseau interne VirtualBox |

### 5.2 Schéma logique

```
                    [ Réseau interne VirtualBox ]
                              |
    +----------------+        |        +------------------+
    |  Kali (Attaquant) |-------+--------| Debian IDS (SOC) |
    |  ex. 192.168.56.10 |      |        | ex. 192.168.56.5  |
    +----------------+        |        | Interface: enp0s8  |
                              |        +---------+--------+
                              |                  |
                              |                  | Dashboard Flask
                              |                  | (ex. 127.0.0.1:5000)
                              |                  | + redirection port hôte
                              |        +---------+--------+
                              +--------| Metasploitable   |
                                       | (Cible)          |
                                       | ex. 192.168.56.20|
                                       +------------------+
```

### 5.3 Flux de trafic et position de l’IDS

- Le trafic **Kali → Metasploitable** (et inversement) transite sur le réseau interne.
- La machine **Debian IDS** écoute sur l’interface connectée à ce réseau (par ex. `enp0s8`). Elle ne modifie pas les paquets ; elle les **capture** et les **analyse**.
- Le **tableau de bord** est servi par Flask sur l’IDS (par défaut `127.0.0.1:5000`). L’accès depuis la machine hôte est possible via **redirection de port** VirtualBox (ex. 5000 hôte → 5000 IDS).

### 5.4 Configuration minimale

- **IDS** : dans `core/config.py`, définir `MONITOR_INTERFACE` avec le nom de l’interface du réseau de labo (souvent `enp0s8` sous Debian/Ubuntu avec VirtualBox).
- **Réseau interne** : même sous-réseau pour Kali, IDS et Metasploitable ; pas de conflit d’adresses.
- **Droits** : exécution du programme IDS avec les privilèges nécessaires à la capture (ex. `sudo python3 main.py`).

---

## 6. Synthèse

Ce cahier des charges définit la plateforme SOC IDS/IPS comme un système de **détection et de prévention** intégré, avec **sniffing en temps réel**, **blocage IPS**, **inspection détaillée des paquets (DPI)** et **tableau de bord visuel**. La stack (Debian, Python, Scapy, Flask, Chart.js) et l’architecture à trois nœuds (Kali, Debian IDS, Metasploitable) sous VirtualBox permettent de répondre aux objectifs académiques et de fournir une base documentée pour le rapport de projet et les démonstrations.
