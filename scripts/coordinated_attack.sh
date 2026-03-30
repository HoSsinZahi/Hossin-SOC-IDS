#!/usr/bin/env bash

# coordinated_attack.sh
# ----------------------
# Simulates a coordinated multi-stage attack campaign.
# This script prints commands that can be run on the Kali attacker VM
# to demonstrate campaign detection and correlation.

cat <<'EOF'
=== Coordinated Attack Campaign Demo ===

This script demonstrates a multi-stage attack that will trigger:
- Reconnaissance (port scanning)
- Exploitation attempts (SSH brute force)
- Denial of Service (ICMP flood)

The SOC IDS should detect this as an ATTACK_CAMPAIGN and escalate severity.

Replace VICTIM_IP with your victim machine's IP address.

=== Stage 1: Reconnaissance (Port Scanning) ===

# TCP SYN scan to discover open ports
nmap -sS -T4 -p 1-1000 VICTIM_IP

# Wait 10 seconds, then continue...

=== Stage 2: Port Sweep ===

# Scan many ports on the same target
for port in $(seq 22 100); do
    timeout 0.1 bash -c "echo > /dev/tcp/VICTIM_IP/$port" 2>/dev/null && echo "Port $port open"
done

# Wait 5 seconds...

=== Stage 3: SSH Brute Force Attempts ===

# Simulate SSH brute force (many connection attempts)
for i in $(seq 1 20); do
    ssh -o StrictHostKeyChecking=no -o ConnectTimeout=1 -o BatchMode=yes user@VICTIM_IP exit 2>/dev/null
    sleep 0.5
done

# Wait 5 seconds...

=== Stage 4: ICMP Flood (DoS) ===

# Launch ICMP flood attack
ping -f -s 100 VICTIM_IP &
PING_PID=$!

# Let it run for 10 seconds
sleep 10

# Stop the flood
kill $PING_PID 2>/dev/null

=== Expected SOC Detection ===

The IDS should detect:
1. TCP_SYN_SCAN (reconnaissance)
2. PORT_SWEEP (reconnaissance)
3. SSH_BRUTEFORCE (exploitation attempt)
4. ICMP_FLOOD (DoS)

These should be correlated into an ATTACK_CAMPAIGN with escalated CRITICAL severity.

Check the dashboard at http://127.0.0.1:5000 to see:
- Campaign detection
- Timeline visualization
- Priority alert queue
- Severity escalation

EOF
