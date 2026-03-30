#!/bin/bash

# الألوان للتزيين
GREEN='\033[0;32m'
BLUE='\033[0;34m'
NC='\033[0m'

echo -e "${BLUE}>>> [HOSSIN-SOC] Démarrage de la plateforme...${NC}"

# 1. تفعيل الكارط ريزو (الرادار)
echo -e "${GREEN}[+] Activation de l'interface enp0s8...${NC}"
sudo ip link set enp0s8 up
sudo ip link set enp0s8 promisc on

# 2. تنظيف لـ Logs القديمة (اختياري باش تبدا صفحة نقية)
echo -e "${GREEN}[+] Nettoyage des anciens rapports...${NC}"
sudo rm -f logs/alerts.log

# 3. تشغيل الموطور IDS
echo -e "${GREEN}[+] Lancement du SOC Dashboard sur http://localhost:5000...${NC}"
sudo python3 main.py