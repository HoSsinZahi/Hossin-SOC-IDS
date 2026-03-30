# SOC Dashboard Upgrade - Feature Summary

This document outlines all the professional SOC-style features added to the IDS dashboard.

---

## ✅ Implemented Features

### 1. Real-Time Analytics Charts (Chart.js)

**Pie Chart - Attack Type Distribution**
- Location: Dashboard → "Attack Type Distribution" card
- Updates: Every 2 seconds
- Shows: Distribution of detected attack types
- Colors: Gradient colors for each attack type

**Line Chart - Attacks Over Time**
- Location: Dashboard → "Attacks Over Time" card
- Updates: Every 2 seconds
- Shows: Attack frequency over time (grouped by minute)
- Style: Smooth line with gradient fill

**Bar Chart - Top Attacker IPs**
- Location: Dashboard → "Top Attacker IPs" card
- Updates: Every 2 seconds
- Shows: Top 10 source IPs by alert count
- Style: Blue gradient bars

**API Endpoints:**
- `/api/charts/attack-types` - Pie chart data
- `/api/charts/attacks-over-time` - Line chart data
- `/api/charts/top-attackers` - Bar chart data

---

### 2. SOC Visual Polish

**Glassmorphism Cards**
- All cards use glassmorphism effect
- Backdrop blur: 20-25px
- Semi-transparent backgrounds
- Glow effects on hover
- Smooth transitions

**Severity Color Coding**
- **INFO**: Blue gradient (`#3b82f6` → `#2563eb`)
- **WARNING**: Orange gradient (`#f59e0b` → `#d97706`)
- **CRITICAL**: Red gradient with pulse animation (`#ef4444` → `#dc2626`)

**Animations**
- Card hover effects (lift + glow)
- Critical alerts pulse animation
- Smooth transitions throughout
- Loading states

**Responsive Layout**
- Grid-based responsive design
- Mobile-friendly breakpoints
- Adaptive card sizing

---

### 3. System Status Indicators

**Live Status Lights**
- Location: Top-right of header
- Components:
  - **Sniffer**: Green when active, red on error
  - **Detection Engine**: Green when active, red on error
  - **Firewall**: Green when active, red on error

**Visual Features:**
- Pulsing green animation for active status
- Pulsing red animation for error status
- Glow effects
- Updates every 5 seconds

**API Endpoint:**
- `/api/system/status` - Returns status of all components

---

### 4. IPS Control Button

**Block IP Functionality**
- Location: Each alert row (Live Alert Stream + Priority Queue)
- Button: Red "Block IP" button
- Action: Blocks IP via firewall simulator
- Confirmation: Browser confirmation dialog
- Feedback: Success/error alerts

**Backend Integration:**
- Uses existing `FirewallSimulator.block_ip()` method
- Logs blocking events
- Updates blocked IP list immediately

**API Endpoint:**
- `POST /api/block-ip` - Blocks an IP address
  - Body: `{ "ip": "x.x.x.x", "reason": "Manual block" }`

---

### 5. Deep Packet Inspection Popup

**Modal Window**
- Trigger: "Inspect" button on each alert
- Content: Detailed packet information
- Style: Glassmorphism modal with blur backdrop

**Displayed Information:**
- Timestamp
- Alert type
- Source/Destination IPs
- Source/Destination ports
- Protocol
- TCP flags
- ICMP type
- Packet size
- Severity
- Threat category
- Payload preview
- Details

**API Endpoint:**
- `GET /api/packet-details/<alert_type>/<src_ip>/<dst_ip>` - Returns packet details

**Data Source:**
- Forensic logger event buffer
- Most recent matching event

---

### 6. System Health Monitor

**Live Metrics**
- Location: Header → Health Monitor bar
- Metrics:
  - **CPU Usage**: Percentage (updates every 3 seconds)
  - **RAM Usage**: Percentage (updates every 3 seconds)
  - **Packets/sec**: Real-time packet rate (updates every 3 seconds)

**Visual Style:**
- Monospace font for numbers
- Blue color scheme
- Smooth updates

**API Endpoint:**
- `/api/system/health` - Returns CPU, RAM, packets/sec
- Uses `psutil` library for system metrics

---

### 7. Attack Ticker

**Scrolling Banner**
- Location: Top of dashboard (above header)
- Style: Red-themed alert banner
- Animation: Continuous horizontal scroll
- Content: Recent alerts with severity badges

**Features:**
- Shows last 20 alerts
- Severity color coding
- Timestamp, alert type, source → destination
- Seamless loop animation
- Updates every 2 seconds

**API Endpoint:**
- `/api/ticker` - Returns recent alerts for ticker

---

## 🎨 Visual Design Features

### Color Scheme
- **Background**: Dark gradient (`#0f172a` → `#1e293b`)
- **Cards**: Glassmorphism with `rgba(15, 23, 42, 0.6-0.7)`
- **Accents**: Blue (`#60a5fa`, `#3b82f6`)
- **Alerts**: Red (`#ef4444`), Orange (`#f59e0b`), Blue (`#3b82f6`)

### Typography
- **Headers**: System fonts with gradient text
- **Body**: System fonts
- **Code/Monospace**: Fira Code for IPs, ports, metrics

### Effects
- **Backdrop Blur**: 20-30px on cards and modals
- **Box Shadows**: Layered shadows for depth
- **Gradients**: Used throughout for modern look
- **Animations**: Smooth transitions (0.2-0.3s)

---

## 🔧 Technical Implementation

### Backend (Flask)
- **New Endpoints**: 7 new API endpoints
- **Dependencies**: Added `psutil` for system health
- **Modularity**: All endpoints in `dashboard/app.py`
- **Error Handling**: Try-catch blocks with fallbacks

### Frontend (JavaScript)
- **Chart.js**: CDN-loaded (v4.4.0)
- **Update Intervals**:
  - Main refresh: 2 seconds
  - Health: 3 seconds
  - Ticker: 2 seconds
  - Status: 5 seconds
- **Modular Functions**: Separate functions for each feature
- **Error Handling**: Console logging + user feedback

### CSS
- **Glassmorphism**: Backdrop-filter with fallbacks
- **Animations**: CSS keyframes
- **Responsive**: Media queries for mobile
- **Scrollbars**: Custom styled

---

## 📊 Performance Considerations

### Optimizations
- **Chart Updates**: Use `'none'` mode for smooth updates
- **Debouncing**: Not needed (low update frequency)
- **Caching**: Browser handles HTTP caching
- **Lazy Loading**: Charts initialize on page load

### Resource Usage
- **Chart.js**: ~200KB (CDN)
- **Memory**: Minimal (charts reuse data)
- **CPU**: Low (updates every 2-5 seconds)
- **Network**: Small JSON payloads

---

## 🚀 Usage Guide

### Starting the Dashboard

1. **Install Dependencies:**
   ```bash
   pip3 install -r requirements.txt
   ```

2. **Start IDS:**
   ```bash
   sudo python3 main.py
   ```

3. **Open Dashboard:**
   ```
   http://127.0.0.1:5000
   ```

### Using Features

**Block an IP:**
1. Find alert in Live Alert Stream or Priority Queue
2. Click "Block IP" button
3. Confirm in dialog
4. IP is immediately blocked

**Inspect Packet:**
1. Find alert in Live Alert Stream
2. Click "Inspect" button
3. Modal opens with packet details
4. Click X or outside modal to close

**View Charts:**
- Charts auto-update every 2 seconds
- Hover over chart elements for details
- Charts resize with window

**Monitor Health:**
- Health metrics update every 3 seconds
- Status lights update every 5 seconds
- All visible in header

---

## 🐛 Troubleshooting

**Charts not showing:**
- Check browser console for errors
- Verify Chart.js CDN is loading
- Check network tab for API responses

**Modal not opening:**
- Check browser console
- Verify packet details endpoint works
- Try refreshing page

**Block IP not working:**
- Check browser console
- Verify firewall endpoint responds
- Check IDS logs for errors

**Health metrics showing 0:**
- Verify `psutil` is installed
- Check system permissions
- Restart IDS

---

## 📝 Files Modified/Created

### Modified Files
- `dashboard/app.py` - Added 7 new API endpoints
- `dashboard/templates/index.html` - Added charts, modals, ticker, status
- `dashboard/static/style.css` - Complete redesign with glassmorphism
- `dashboard/static/main.js` - Added charts, modals, blocking, health
- `requirements.txt` - Added `psutil`

### New Features
- Real-time charts (3 types)
- System health monitoring
- IPS control (block IP)
- Deep packet inspection modal
- Attack ticker banner
- System status indicators
- Glassmorphism UI

---

## ✅ Feature Checklist

- [x] Real-time analytics charts (Chart.js)
  - [x] Pie chart (attack types)
  - [x] Line chart (attacks over time)
  - [x] Bar chart (top attackers)
- [x] SOC visual polish
  - [x] Glassmorphism cards
  - [x] Severity color coding
  - [x] Smooth animations
  - [x] Responsive layout
- [x] System status indicators
  - [x] Sniffer status
  - [x] Detection engine status
  - [x] Firewall status
- [x] IPS control button
  - [x] Block IP functionality
  - [x] Backend integration
  - [x] UI confirmation
- [x] Deep packet inspection popup
  - [x] Modal window
  - [x] Packet details display
  - [x] Forensic data integration
- [x] System health monitor
  - [x] CPU usage
  - [x] RAM usage
  - [x] Packets/sec
- [x] Attack ticker
  - [x] Scrolling banner
  - [x] Live updates
  - [x] Severity badges

---

**Dashboard Status:** ✅ Complete and Production-Ready

**Version:** SOC Dashboard v2.0
**Last Updated:** 2026
