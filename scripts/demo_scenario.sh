#!/usr/bin/env bash

# demo_scenario.sh
# ----------------
# Coordinated multi-stage attack scenario for SOC IDS demonstration.
#
# This script prints ready-to-use commands for simulating:
# 1. Reconnaissance phase (port scanning)
# 2. Exploitation phase (SSH brute-force)
# 3. Denial of Service phase (ICMP flood)
#
# Run these commands sequentially on your Kali attacker VM.
# Replace VICTIM_IP with your victim server IP.

VICTIM_IP="${1:-192.168.56.101}"  # Default victim IP, override with $1

cat <<EOF
========================================
SOC IDS Demo Scenario - Multi-Stage Attack
========================================

This scenario simulates a coordinated attack campaign that should trigger:
- Multiple detection signatures
- Event correlation (attack campaign detection)
- Severity escalation
- Automatic IP blocking

Victim IP: ${VICTIM_IP}
Run these commands sequentially on Kali:

----------------------------------------
PHASE 1: RECONNAISSANCE
----------------------------------------
# TCP SYN port scan (should trigger TCP_SYN_SCAN + PORT_SWEEP)
nmap -sS -p 1-1000 ${VICTIM_IP}

# Wait 5 seconds, then scan more ports
sleep 5
nmap -sS -p 1001-2000 ${VICTIM_IP}

# Multi-target scan (if you have multiple victims)
# nmap -sS -sn 192.168.56.0/24

Expected IDS alerts:
  - TCP_SYN_SCAN
  - PORT_SWEEP
  - MULTITARGET_SCAN (if scanning multiple hosts)

----------------------------------------
PHASE 2: EXPLOITATION ATTEMPT
----------------------------------------
# SSH brute-force simulation (should trigger SSH_BRUTEFORCE)
# Using hydra with a small wordlist
hydra -l root -P /usr/share/wordlists/rockyou.txt -t 4 ssh://${VICTIM_IP} 2>&1 | head -20

# Or simulate with repeated SSH connection attempts
for i in {1..15}; do
    timeout 1 ssh -o StrictHostKeyChecking=no -o ConnectTimeout=1 root@${VICTIM_IP} exit 2>/dev/null
    sleep 2
done

Expected IDS alerts:
  - SSH_BRUTEFORCE
  - Event correlation should detect campaign

----------------------------------------
PHASE 3: DENIAL OF SERVICE
----------------------------------------
# ICMP flood (should trigger ICMP_FLOOD)
ping -f -s 100 ${VICTIM_IP} &
PING_PID=\$!
sleep 10
kill \$PING_PID 2>/dev/null

# Or using hping3
# hping3 -1 --flood -V ${VICTIM_IP}

Expected IDS alerts:
  - ICMP_FLOOD
  - Campaign correlation should escalate severity to CRITICAL
  - IP should be automatically blocked

----------------------------------------
VERIFICATION
----------------------------------------
After running all phases, check the SOC dashboard:
  http://127.0.0.1:5000

You should see:
  ✓ Multiple attack types detected
  ✓ Attack campaign detected (correlation)
  ✓ IP blocked automatically
  ✓ Timeline showing attack progression
  ✓ Priority alerts queue

========================================
EOF
