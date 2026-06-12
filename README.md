# 🔎 ARP Spoofing & Redirection de Trafic avec iptables

## 📌 Description
Ce projet illustre une attaque de type **ARP Spoofing** combinée à une **redirection de trafic** via **iptables**.  
Il s’agit d’un **TP de cybersécurité** permettant de comprendre comment un attaquant peut intercepter et manipuler le trafic réseau en se plaçant entre une victime et une passerelle.

---

## ⚔️ Objectifs pédagogiques
- Comprendre le fonctionnement du protocole **ARP** et ses faiblesses.  
- Mettre en œuvre une attaque de type **Man-in-the-Middle**.  
- Utiliser **iptables** pour rediriger le trafic intercepté.  
- Observer les impacts sur la communication réseau.  

---

## 🏗️ Architecture du TP
Le scénario repose sur trois machines :
- **Victime** : utilisateur légitime du réseau.  
- **Attaquant** : machine exécutant l’ARP spoofing et iptables.  
- **Passerelle** : routeur ou point d’accès vers Internet.  

Flux : Victime → Attaquant → Passerelle.

---

## 📂 Structure du projet
| Fichier/Dossier | Rôle |
|-----------------|------|
| **arp_spoof.py** | Script Python pour empoisonner les tables ARP |
| **iptables_rules.sh** | Script Bash pour configurer iptables et rediriger le trafic |
| **README.md** | Documentation du projet |

---

## 🚀 Installation & Utilisation
### Prérequis
- Linux (Ubuntu/Kali recommandé)  
- Droits administrateur (root)  
- Python 3 + modules réseau (Scapy)  
- iptables installé  

### Étapes
```bash
# Cloner le dépôt
git clone https://github.com/Beryith/ARP-spoofing-and-traffic-redirection-with-iptables-.git
cd ARP-spoofing-and-traffic-redirection-with-iptables-

# Lancer l’ARP spoofing
python3 arp_spoof.py

# Appliquer les règles iptables
sudo bash iptables_rules.sh
```

---

## ⚠️ Avertissement
Ce projet est destiné **uniquement à des fins pédagogiques et de laboratoire**.  
L’utilisation d’ARP spoofing et de redirection de trafic sur un réseau réel sans autorisation est **illégale** et constitue une violation de la sécurité informatique.

---

## 📌 Améliorations possibles
- Ajout d’un module de **capture de paquets** pour analyser le trafic intercepté.  
- Intégration d’un **système de détection** pour montrer les contre-mesures.  
- Automatisation complète du scénario via un script unique.  

