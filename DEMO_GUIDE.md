# SOC IDS Platform – Live Demonstration Guide

This guide helps you prepare and execute a professional live demonstration of the SOC-style IDS platform during your cybersecurity defense presentation.

---

## Pre-Demo Setup

### 1. Lab Environment Preparation

**On IDS Machine (Debian):**
```bash
# Install dependencies
sudo apt update
sudo apt install -y python3 python3-pip tcpdump
pip3 install -r requirements.txt

# Configure interface (edit core/config.py)
# Set MONITOR_INTERFACE to your internal network interface (e.g., "eth1", "enp0s8")

# Test interface
ip addr show
```

**On Kali Attacker Machine:**
```bash
# Ensure tools are installed
sudo apt update
sudo apt install -y nmap hping3 hydra
```

**On Victim Machine:**
```bash
# Ensure SSH is running (for brute-force demo)
sudo systemctl start ssh
```

### 2. Pre-Demo Checklist

- [ ] All VMs are running and connected to internal network
- [ ] IDS interface is correctly configured
- [ ] Dashboard is accessible (test: `curl http://127.0.0.1:5000`)
- [ ] Attack scripts are executable
- [ ] Browser ready to display dashboard
- [ ] Screen recording software ready (optional)

---

## Demonstration Scenarios

### Scenario 1: Basic Detection (5 minutes)

**Goal:** Show signature-based detection and real-time alerts.

**Steps:**

1. **Start IDS:**
   ```bash
   cd ids_project
   sudo python3 main.py
   ```

2. **Open Dashboard:**
   - Browser: `http://127.0.0.1:5000`
   - Show empty dashboard initially

3. **On Kali, run basic scan:**
   ```bash
   nmap -sS -T4 -p 1-1000 VICTIM_IP
   ```

4. **Observe:**
   - Console shows colored alerts
   - Dashboard updates with TCP_SYN_SCAN alert
   - Top attacker IP appears
   - Timeline shows event

**Talking Points:**
- "The IDS detected a TCP SYN port scan"
- "Notice the severity level: WARNING"
- "The dashboard updates in real-time"

---

### Scenario 2: Campaign Detection (10 minutes)

**Goal:** Demonstrate event correlation and campaign detection.

**Steps:**

1. **Start IDS** (if not already running)

2. **Run coordinated attack script:**
   ```bash
   # On Kali
   cd ids_project
   chmod +x scripts/coordinated_attack.sh
   ./scripts/coordinated_attack.sh
   ```
   Follow the printed commands sequentially.

3. **Observe Dashboard:**
   - Multiple alerts appear
   - Campaign detection triggers
   - Severity escalates to CRITICAL
   - Timeline shows progression

**Talking Points:**
- "The correlation engine detected multiple attack types from the same source"
- "This is identified as an ATTACK_CAMPAIGN"
- "Notice the severity escalation"
- "The timeline shows the attack progression"

---

### Scenario 3: Priority Queue & Threat Intelligence (5 minutes)

**Goal:** Show alert prioritization and threat intelligence.

**Steps:**

1. **Generate multiple attack types** (use coordinated attack script)

2. **Show Priority Queue:**
   - Dashboard → Priority Alert Queue section
   - Explain scoring system
   - Show how CRITICAL alerts rank higher

3. **Explain Threat Intelligence:**
   - "Each attack type has a base score from threat intelligence"
   - "Frequency increases the score"
   - "Campaign correlation adds bonus points"

**Talking Points:**
- "The prioritizer scores alerts based on threat intelligence"
- "CRITICAL severity attacks score higher"
- "Repeated attacks increase priority"

---

### Scenario 4: Forensic Analysis (5 minutes)

**Goal:** Demonstrate forensic logging and timeline reconstruction.

**Steps:**

1. **Stop IDS** (Ctrl+C)

2. **Show Generated Reports:**
   ```bash
   ls -lh reports/
   ls -lh logs/
   ```

3. **View JSON Report:**
   ```bash
   cat reports/session_*.json | python3 -m json.tool | less
   ```

4. **Show Forensic Log:**
   ```bash
   tail -20 logs/forensic_*.jsonl
   ```

**Talking Points:**
- "All events are logged with structured metadata"
- "The JSON report includes complete timeline"
- "Forensic logs enable post-incident analysis"

---

### Scenario 5: Multi-Stage Intrusion (10 minutes)

**Goal:** Demonstrate advanced APT-style attack detection.

**Steps:**

1. **Start IDS**

2. **Run multi-stage intrusion script:**
   ```bash
   # On Kali
   chmod +x scripts/multi_stage_intrusion.sh
   ./scripts/multi_stage_intrusion.sh
   ```

3. **Follow phases:**
   - Phase 1: Reconnaissance
   - Phase 2: Service Enumeration
   - Phase 3: Exploitation Attempts
   - Phase 4: Denial of Service
   - Phase 5: Multi-Target Scan

4. **Observe Dashboard:**
   - Campaign detection
   - Timeline visualization
   - Severity escalation
   - Blocked IPs

**Talking Points:**
- "This simulates an advanced persistent threat"
- "The system correlates activities across phases"
- "Notice how severity escalates with repeated attacks"

---

## Presentation Tips

### Opening (2 minutes)
- Introduce the lab environment
- Explain SOC concept
- Show architecture diagram (if available)

### Live Demo (15-20 minutes)
- Run Scenario 2 (Campaign Detection) as main demo
- Use Scenario 1 for quick detection demo
- Show dashboard features

### Technical Deep Dive (5 minutes)
- Explain detection algorithms
- Show correlation logic
- Discuss threat intelligence

### Results & Analysis (5 minutes)
- Show generated reports
- Explain forensic logs
- Discuss incident response actions

### Q&A Preparation
- Be ready to explain thresholds
- Know how to adjust detection sensitivity
- Understand correlation window settings

---

## Troubleshooting

**Dashboard not loading:**
- Check Flask is running: `ps aux | grep flask`
- Verify port 5000 is not blocked
- Check firewall rules

**No alerts detected:**
- Verify interface name in config.py
- Check packets are being captured: `sudo tcpdump -i eth1`
- Lower thresholds temporarily for demo

**Attacks not triggering:**
- Ensure VMs are on same network
- Check victim IP is correct
- Verify attack tools are installed on Kali

---

## Post-Demo

After your presentation:

1. **Save Reports:**
   - Copy `reports/` directory
   - Include in your written report

2. **Document Findings:**
   - Note detected campaigns
   - Record response actions
   - Analyze timeline

3. **Prepare Summary:**
   - Total alerts detected
   - Campaigns identified
   - Response effectiveness

---

## Additional Resources

- **Architecture Diagram:** Draw the component flow
- **Detection Logic:** Explain sliding window algorithms
- **Correlation Rules:** Show how campaigns are detected
- **Threat Intelligence:** List all threat signatures

Good luck with your defense! 🎓🔒
