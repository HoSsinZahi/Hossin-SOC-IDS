# SOC-Style IDS Platform – Feature Summary

This document provides a comprehensive overview of all SOC features implemented in the platform.

---

## 🎯 Core SOC Components

### 1. Threat Intelligence System (`core/threat_intel.py`)

**Purpose:** Maintains a local threat database with severity levels and threat categories.

**Features:**
- **Severity Levels:** INFO, WARNING, CRITICAL
- **Threat Categories:** Reconnaissance, Scanning, Brute Force, DoS/DDoS, Exploitation, Anomalous Behavior
- **Base Scoring:** Each attack type has a base priority score (0-100)
- **Threat Signatures:** 7+ predefined attack signatures

**Usage:**
- Automatically assigns severity to detected alerts
- Provides threat category for classification
- Used by prioritizer for scoring

---

### 2. Event Correlation Engine (`core/correlation.py`)

**Purpose:** Correlates multiple alerts from the same source to detect attack campaigns.

**Features:**
- **Campaign Detection:** Groups related alerts from same IP
- **Severity Escalation:** Escalates severity for repeated patterns
- **Correlation Window:** 5-minute sliding window
- **Campaign Types:**
  - Multi-stage campaigns (different attack types)
  - Repeated patterns (same attack type multiple times)

**Detection Logic:**
- Requires ≥3 alerts or ≥2 repeated alerts
- Escalates to CRITICAL if multiple WARNING alerts
- Generates campaign summaries

---

### 3. Alert Prioritization System (`core/prioritizer.py`)

**Purpose:** Scores and prioritizes alerts based on multiple factors.

**Scoring Formula:**
```
Priority Score = (Base Score × Frequency Multiplier × Severity Multiplier) + Campaign Bonus
```

**Factors:**
- **Base Score:** From threat intelligence (0-100)
- **Frequency Multiplier:** Increases with repeated alerts (up to 2x)
- **Severity Multiplier:** INFO=1.0, WARNING=1.5, CRITICAL=2.0
- **Campaign Bonus:** +20 points if part of detected campaign

**Features:**
- Priority queue (max 1000 alerts)
- Top alerts retrieval
- Critical alerts filtering
- Per-IP alert tracking

---

### 4. Forensic Logging System (`core/forensic.py`)

**Purpose:** Captures structured metadata for incident investigation.

**Captured Data:**
- Timestamp (precise)
- Alert type and severity
- Source/destination IPs and ports
- Protocol information
- Packet size
- TCP flags / ICMP type
- Threat category

**Output:**
- JSONL format (`logs/forensic_*.jsonl`)
- One event per line
- Machine-readable for analysis

**Features:**
- Ring buffer (last 5000 events)
- Timeline queries
- Per-IP event retrieval
- Per-type event filtering

---

### 5. Attack Timeline (`core/stats.py`)

**Purpose:** Maintains chronological sequence of all detected events.

**Features:**
- Chronological ordering
- Severity tracking
- Ring buffer (last 1000 events)
- Time-range queries

**Usage:**
- Dashboard visualization
- Report generation
- Attack progression analysis

---

## 📊 Detection Capabilities

### Signature-Based Detection

1. **TCP SYN Port Scan**
   - Threshold: 20 SYN packets in 5 seconds
   - Severity: WARNING
   - Category: Scanning

2. **ICMP Flood**
   - Threshold: 30 echo-requests in 5 seconds
   - Severity: CRITICAL
   - Category: DoS/DDoS

3. **SSH Brute Force**
   - Threshold: 10 connection attempts in 60 seconds
   - Severity: CRITICAL
   - Category: Brute Force

4. **TCP SYN Flood**
   - Threshold: 100 SYN packets to single victim in 5 seconds
   - Severity: CRITICAL
   - Category: DoS/DDoS

5. **Port Sweep**
   - Threshold: 15 unique ports in 10 seconds
   - Severity: WARNING
   - Category: Reconnaissance

6. **Multi-Target Scan**
   - Threshold: 20 unique destination IPs in 20 seconds
   - Severity: WARNING
   - Category: Reconnaissance

### Behavioral Detection

7. **Anomalous Behavior**
   - Threshold: 200 packets from single IP in 10 seconds
   - Severity: WARNING
   - Category: Anomalous Behavior
   - AI-style simulation

---

## 🖥️ SOC Dashboard Features

### Real-Time Visualization

- **Live Alert Stream:** Real-time alert feed with severity color coding
- **Attack Timeline:** Chronological visualization of events
- **Priority Queue:** Top-priority alerts ranked by score
- **Campaign Display:** Detected attack campaigns with details

### Summary Widgets

- **Session Summary:** Total alerts, critical count, campaigns, blocked IPs
- **Top Attack Types:** Most frequent attack types
- **Top Attacker IPs:** Most active source IPs
- **Blocked IPs:** Firewall blacklist status

### Visual Features

- **Severity Color Coding:**
  - INFO: Blue
  - WARNING: Orange
  - CRITICAL: Red

- **Dark Theme:** Professional SOC-style interface
- **Auto-Refresh:** Updates every 2 seconds
- **Responsive Design:** Works on different screen sizes

---

## 📝 Reporting System

### Report Formats

1. **TXT Report** (`reports/session_*.txt`)
   - Human-readable summary
   - Attack statistics
   - Campaign details
   - Timeline (first 20 events)
   - Blocked IPs

2. **CSV Report** (`reports/session_*.csv`)
   - Metrics for Excel
   - Attack type counts
   - Source IP counts
   - Campaign count
   - Blocked IPs

3. **JSON Report** (`reports/session_*.json`)
   - Structured data
   - Complete timeline
   - Campaign details
   - Priority alert queue
   - All metadata

### Report Contents

- Session information
- Attack summary
- Campaign analysis
- Priority alerts
- Timeline reconstruction
- Response actions (blocked IPs)
- Forensic log references

---

## 🔧 Configuration

### Detection Thresholds (`core/config.py`)

All thresholds are configurable:
- SYN scan: 20 packets / 5 seconds
- ICMP flood: 30 packets / 5 seconds
- SSH brute force: 10 attempts / 60 seconds
- SYN flood: 100 packets / 5 seconds
- Port sweep: 15 ports / 10 seconds
- Multi-target: 20 IPs / 20 seconds
- Behavioral: 200 packets / 10 seconds

### SOC Settings

- Correlation window: 300 seconds (5 minutes)
- Priority queue size: 1000 alerts
- Auto-block enabled: Yes (configurable)
- Forensic buffer: 5000 events
- Timeline buffer: 1000 events

---

## 🎬 Demo Scripts

### 1. Basic Attack Demo (`scripts/demo_attack.sh`)
- Individual attack examples
- Safe lab commands
- Quick demonstrations

### 2. Coordinated Attack (`scripts/coordinated_attack.sh`)
- Multi-stage campaign simulation
- Demonstrates correlation
- Shows severity escalation

### 3. Multi-Stage Intrusion (`scripts/multi_stage_intrusion.sh`)
- APT-style attack simulation
- 5 phases:
  1. Reconnaissance
  2. Service Enumeration
  3. Exploitation Attempts
  4. Denial of Service
  5. Multi-Target Scan

---

## 🔒 Security Features

### Automatic IP Blocking

- Blocks IPs that trigger serious alerts
- Configurable via `AUTO_BLOCK_ENABLED`
- Logs blocking events
- Simulates firewall behavior

### Forensic Capture

- PCAP files for suspicious traffic
- Structured forensic logs
- Complete packet metadata
- Timeline reconstruction

---

## 📈 Performance Considerations

### Optimizations

- **Packet Capture:** `store=0` (no memory storage)
- **Sliding Windows:** Bounded memory usage
- **Ring Buffers:** Fixed-size buffers
- **Efficient Data Structures:** Counters, deques

### Scalability

- Handles high packet rates
- Memory-bounded algorithms
- Efficient correlation windows
- Queue size limits

---

## 🎓 Academic Use Cases

### Learning Objectives

1. **Network Security:** Understanding attack patterns
2. **SOC Operations:** Real-time monitoring
3. **Threat Intelligence:** Severity classification
4. **Event Correlation:** Campaign detection
5. **Incident Response:** Automated blocking
6. **Forensic Analysis:** Structured logging

### Demonstration Scenarios

- Basic detection demonstration
- Campaign correlation
- Priority queue explanation
- Forensic analysis
- Multi-stage intrusion detection

---

## 🚀 Quick Start

```bash
# 1. Install dependencies
pip3 install -r requirements.txt

# 2. Configure interface
# Edit core/config.py → MONITOR_INTERFACE

# 3. Start IDS
sudo python3 main.py

# 4. Open dashboard
# Browser: http://127.0.0.1:5000

# 5. Run attacks (on Kali)
./scripts/coordinated_attack.sh
```

---

## 📚 Documentation

- **README.md:** Setup and usage guide
- **DEMO_GUIDE.md:** Live demonstration instructions
- **SOC_FEATURES.md:** This document (feature overview)
- **Inline Comments:** Extensive code documentation

---

## ✅ Feature Checklist

- [x] Threat Intelligence System
- [x] Event Correlation Engine
- [x] Alert Prioritization
- [x] Forensic Logging
- [x] Attack Timeline
- [x] SOC Dashboard
- [x] Multi-format Reporting
- [x] Campaign Detection
- [x] Automatic IP Blocking
- [x] Demo Scripts
- [x] Documentation

---

**Platform Status:** ✅ Complete and Ready for Demonstration

**Version:** SOC-Style IDS v2.0
**Last Updated:** 2026
