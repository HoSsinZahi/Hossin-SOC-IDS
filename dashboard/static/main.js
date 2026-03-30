// SOC Dashboard - Advanced JavaScript with Charts, Modals, and Real-time Updates

// Chart instances
let chartAttackTypes = null;
let chartAttacksTime = null;
let chartTopAttackers = null;

// Track alerts to detect new ones
let lastAlertKeys = new Set();
// Track terminal events shown
let terminalShownKeys = new Set();
// Alarm audio (royalty-free CDN)
const alarmAudio = new Audio('https://actions.google.com/sounds/v1/alarms/alarm_clock.ogg');
alarmAudio.crossOrigin = 'anonymous';
alarmAudio.preload = 'auto';
alarmAudio.loop = false;
let isMuted = localStorage.getItem('soc_mute') === 'true';

function setMuteState(muted) {
    isMuted = muted;
    localStorage.setItem('soc_mute', muted ? 'true' : 'false');
    const btn = document.getElementById('mute-toggle');
    if (btn) btn.innerHTML = muted ? '<i class="fas fa-volume-mute"></i>' : '<i class="fas fa-volume-up"></i>';
    if (muted) try { alarmAudio.pause(); alarmAudio.currentTime = 0; } catch (e) {}
}

// Initialize charts on page load
document.addEventListener('DOMContentLoaded', function() {
    initializeCharts();
    initializeModal();
    refresh();
    setMuteState(isMuted);
    setInterval(refresh, 2000); // Refresh every 2 seconds
    setInterval(refreshHealth, 3000); // Health every 3 seconds
    setInterval(refreshTicker, 2000); // Ticker every 2 seconds
    setInterval(refreshStatus, 5000); // Status every 5 seconds
    setInterval(refreshTerminal, 2000); // Terminal every 2 seconds
});

// Chart Initialization
function initializeCharts() {
    const ctxAttackTypes = document.getElementById('chart-attack-types');
    const ctxAttacksTime = document.getElementById('chart-attacks-time');
    const ctxTopAttackers = document.getElementById('chart-top-attackers');

    // Attack Type Distribution Pie Chart
    if (ctxAttackTypes) {
        chartAttackTypes = new Chart(ctxAttackTypes, {
            type: 'pie',
            data: {
                labels: [],
                datasets: [{
                    data: [],
                    backgroundColor: [
                        'rgba(0, 255, 157, 0.95)',
                        'rgba(0, 212, 255, 0.95)',
                        'rgba(0, 255, 157, 0.70)',
                        'rgba(0, 212, 255, 0.70)',
                        'rgba(0, 255, 157, 0.55)',
                        'rgba(0, 212, 255, 0.55)',
                        'rgba(0, 255, 157, 0.40)',
                        'rgba(0, 212, 255, 0.40)'
                    ],
                    borderWidth: 2,
                    borderColor: '#05070a'
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: true,
                plugins: {
                    legend: {
                        position: 'bottom',
                        labels: {
                            color: '#e5e7eb',
                            font: { size: 11, family: "'Inter', sans-serif" },
                            padding: 15,
                            usePointStyle: true
                        }
                    },
                    tooltip: {
                        backgroundColor: 'rgba(13, 17, 23, 0.95)',
                        titleColor: '#e5e7eb',
                        bodyColor: '#94a3b8',
                        borderColor: 'rgba(59, 130, 246, 0.3)',
                        borderWidth: 1,
                        padding: 12,
                        boxPadding: 6
                    }
                }
            }
        });
    }

    // Attacks Over Time Line Chart
    if (ctxAttacksTime) {
        chartAttacksTime = new Chart(ctxAttacksTime, {
            type: 'line',
            data: {
                labels: [],
                datasets: [{
                    label: "Intensité des attaques",
                    data: [],
                    borderColor: '#00ff9d',
                    backgroundColor: 'rgba(0, 255, 157, 0.18)',
                    borderWidth: 2,
                    fill: true,
                    tension: 0.4
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: true,
                plugins: {
                    legend: {
                        display: false
                    },
                    tooltip: {
                        backgroundColor: 'rgba(13, 17, 23, 0.95)',
                        titleColor: '#e5e7eb',
                        bodyColor: '#94a3b8',
                        borderColor: 'rgba(59, 130, 246, 0.3)',
                        borderWidth: 1,
                        padding: 12,
                        boxPadding: 6
                    }
                },
                scales: {
                    y: {
                        beginAtZero: true,
                        ticks: { 
                            color: '#94a3b8',
                            font: { family: "'Roboto Mono', monospace", size: 10 }
                        },
                        grid: { 
                            color: 'rgba(59, 130, 246, 0.1)',
                            lineWidth: 1
                        }
                    },
                    x: {
                        ticks: { 
                            color: '#94a3b8',
                            font: { family: "'Roboto Mono', monospace", size: 10 }
                        },
                        grid: { 
                            color: 'rgba(59, 130, 246, 0.1)',
                            lineWidth: 1
                        }
                    }
                }
            }
        });
    }

    // Top Attacker IPs Bar Chart
    if (ctxTopAttackers) {
        chartTopAttackers = new Chart(ctxTopAttackers, {
            type: 'bar',
            data: {
                labels: [],
                datasets: [{
                    label: 'Alertes',
                    data: [],
                    backgroundColor: 'rgba(0, 212, 255, 0.65)',
                    borderColor: '#00d4ff',
                    borderWidth: 2
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: true,
                plugins: {
                    legend: {
                        display: false
                    },
                    tooltip: {
                        backgroundColor: 'rgba(13, 17, 23, 0.95)',
                        titleColor: '#e5e7eb',
                        bodyColor: '#94a3b8',
                        borderColor: 'rgba(59, 130, 246, 0.3)',
                        borderWidth: 1,
                        padding: 12,
                        boxPadding: 6
                    }
                },
                scales: {
                    y: {
                        beginAtZero: true,
                        ticks: { 
                            color: '#94a3b8',
                            font: { family: "'Roboto Mono', monospace", size: 10 }
                        },
                        grid: { 
                            color: 'rgba(59, 130, 246, 0.1)',
                            lineWidth: 1
                        }
                    },
                    x: {
                        ticks: { 
                            color: '#94a3b8',
                            font: { family: "'Roboto Mono', monospace", size: 10 }
                        },
                        grid: { 
                            color: 'rgba(59, 130, 246, 0.1)',
                            lineWidth: 1
                        }
                    }
                }
            }
        });
    }
}

// Utility Functions
function getSeverityClass(severity) {
    const map = {
        'INFO': 'severity-info',
        'WARNING': 'severity-warning',
        'CRITICAL': 'severity-critical'
    };
    return map[severity] || 'severity-info';
}

async function fetchJson(url) {
    const resp = await fetch(url);
    if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
    return await resp.json();
}

// Update Charts
async function updateCharts() {
    try {
        // Attack Types Chart
        const attackTypesData = await fetchJson('/api/charts/attack-types');
        if (chartAttackTypes) {
            chartAttackTypes.data.labels = attackTypesData.labels;
            chartAttackTypes.data.datasets[0].data = attackTypesData.data;
            chartAttackTypes.update('none'); // 'none' mode for smooth updates
        }

        // Attacks Over Time Chart
        const attacksTimeData = await fetchJson('/api/charts/attacks-over-time');
        if (chartAttacksTime) {
            chartAttacksTime.data.labels = attacksTimeData.labels;
            chartAttacksTime.data.datasets[0].data = attacksTimeData.data;
            chartAttacksTime.update('none');
        }

        // Top Attackers Chart
        const topAttackersData = await fetchJson('/api/charts/top-attackers');
        if (chartTopAttackers) {
            chartTopAttackers.data.labels = topAttackersData.labels;
            chartTopAttackers.data.datasets[0].data = topAttackersData.data;
            chartTopAttackers.update('none');
        }
    } catch (e) {
        console.error('Échec de la mise à jour des graphiques', e);
    }
}

// Render Functions
function renderSummary(data) {
    document.getElementById('total_alerts').textContent = data.total_alerts || 0;
    document.getElementById('critical_count').textContent = data.critical_alerts_count || 0;
    document.getElementById('campaigns_count').textContent = data.campaigns?.length || 0;
    document.getElementById('blocked_count').textContent = Object.keys(data.blocked_ips || {}).length;

    const atkList = document.getElementById('top_attack_types');
    if (atkList) {
        atkList.innerHTML = '';
        (data.top_attack_types || []).forEach(item => {
            const li = document.createElement('li');
            li.textContent = `${item.type}: ${item.count}`;
            atkList.appendChild(li);
        });
    }

    const srcList = document.getElementById('top_sources');
    if (srcList) {
        srcList.innerHTML = '';
        (data.top_sources || []).forEach(item => {
            const li = document.createElement('li');
            li.innerHTML = `
                <span>${item.src}: ${item.count}</span>
                <button class="block-btn" style="margin-left: auto; padding: 0.3rem 0.6rem; font-size: 0.75rem;" 
                        onclick="blockIP('${item.src}', 'Blocage depuis liste des attaquants')">
                    <i class="fas fa-ban"></i> Bloquer
                </button>
            `;
            li.style.display = 'flex';
            li.style.alignItems = 'center';
            li.style.justifyContent = 'space-between';
            srcList.appendChild(li);
        });
    }

    const blockedList = document.getElementById('blocked_ips');
    if (blockedList) {
        blockedList.innerHTML = '';
        const blocked = data.blocked_ips || {};
        const ips = Object.keys(blocked);
        if (ips.length === 0) {
            const li = document.createElement('li');
            li.textContent = 'Aucune IP bloquée';
            blockedList.appendChild(li);
        } else {
            ips.forEach(ip => {
                const meta = blocked[ip];
                const li = document.createElement('li');
                li.innerHTML = `<strong>${ip}</strong> – ${meta.reason} <span style="color: #94a3b8;">(${meta.time})</span>`;
                blockedList.appendChild(li);
            });
        }
    }
}

// Report & CSV buttons binding
document.addEventListener('click', function(e) {
    if (e.target && e.target.id === 'generate-report') {
        e.preventDefault();
        generateReportPdf();
    }
    if (e.target && e.target.id === 'export-csv') {
        e.preventDefault();
        exportCsv();
    }
    if (e.target && e.target.id === 'mute-toggle') {
        setMuteState(!isMuted);
    }
});

async function generateReportPdf() {
    try {
        const summary = await fetchJson('/api/summary');
        const alerts = await fetchJson('/api/alerts');
        const { jsPDF } = window.jspdf;
        const doc = new jsPDF();
        doc.setFontSize(18);
        doc.text('Rapport d\'Audit - SOC HOSSIN', 14, 20);
        doc.setFontSize(11);
        doc.text(`Date: ${new Date().toLocaleString()}`, 14, 28);
        doc.text(`Alertes Totales: ${summary.total_alerts || 0}`, 14, 40);
        doc.text(`Alertes Critiques: ${summary.critical_alerts_count || 0}`, 14, 46);
        doc.text(`IPs Bloquées: ${Object.keys(summary.blocked_ips || {}).length}`, 14, 52);

        // Most frequent attacks
        doc.setFontSize(13);
        doc.text('Types d\'attaque les plus fréquents:', 14, 66);
        let y = 72;
        (summary.top_attack_types || []).slice(0, 10).forEach(t => {
            doc.text(`${t.type}: ${t.count}`, 16, y);
            y += 6;
            if (y > 270) { doc.addPage(); y = 20; }
        });

        // Top attackers
        y += 4;
        doc.setFontSize(13);
        doc.text('Top IPs attaquantes:', 14, y);
        y += 6;
        (summary.top_sources || []).slice(0, 20).forEach(s => {
            doc.text(`${s.src}: ${s.count}`, 16, y);
            y += 6;
            if (y > 270) { doc.addPage(); y = 20; }
        });

        // Blocked IPs
        y += 4;
        doc.setFontSize(13);
        doc.text('IPs Bloquées:', 14, y);
        y += 6;
        const blocked = summary.blocked_ips || {};
        Object.keys(blocked).forEach(ip => {
            doc.text(`${ip} - ${blocked[ip].reason || ''} (${blocked[ip].time || ''})`, 16, y);
            y += 6;
            if (y > 270) { doc.addPage(); y = 20; }
        });

        doc.save('rapport_audit.pdf');
    } catch (e) {
        console.error('Échec de génération du PDF', e);
        alert('Échec de génération du rapport PDF.');
    }
}

async function exportCsv() {
    try {
        const alerts = await fetchJson('/api/alerts');
        const headers = ['time','type','src','dst','severity','details'];
        const rows = [headers.join(',')];
        (alerts || []).forEach(a => {
            const row = [a.time, a.type, a.src, a.dst, a.severity || '', '"' + (a.details || '').replace(/"/g,'""') + '"'];
            rows.push(row.join(','));
        });
        const blob = new Blob([rows.join('\n')], { type: 'text/csv;charset=utf-8;' });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = 'alerts_export.csv';
        document.body.appendChild(a);
        a.click();
        a.remove();
        URL.revokeObjectURL(url);
    } catch (e) {
        console.error('Échec export CSV', e);
        alert('Échec de l\'export CSV.');
    }
}

function renderCampaigns(campaigns) {
    const container = document.getElementById('campaigns');
    if (!container) return;
    
    container.innerHTML = '';
    if (!campaigns || campaigns.length === 0) {
        container.innerHTML = '<p style="color: #94a3b8;">Aucune campagne détectée.</p>';
        return;
    }
    campaigns.forEach(c => {
        const div = document.createElement('div');
        div.className = `campaign-item ${c.severity === 'CRITICAL' ? 'critical' : ''}`;
        div.style.cursor = 'pointer';
        div.onclick = () => {
            // Show DPI for the first alert type in the campaign
            const alertType = c.alert_types && c.alert_types.length > 0 ? c.alert_types[0] : 'UNKNOWN';
            showPacketDetails(alertType, c.src_ip, 'N/A');
        };
        div.innerHTML = `
            <div class="campaign-header">
                <span class="campaign-ip">${c.src_ip}</span>
                <span class="campaign-severity ${getSeverityClass(c.severity)}">${c.severity}</span>
            </div>
            <div style="margin-top: 0.75rem;">
                <strong>Types:</strong> ${c.alert_types.join(', ')}<br>
                <strong>Événements:</strong> ${c.alert_count}<br>
                <strong>Description:</strong> ${c.description}<br>
                <small style="color: #94a3b8; margin-top: 0.5rem; display: block;"><i class="fas fa-mouse-pointer"></i> Cliquez pour inspecter</small>
            </div>
        `;
        container.appendChild(div);
    });
}

function renderPriorityAlerts(alerts) {
    const container = document.getElementById('priority_alerts');
    if (!container) return;
    
    container.innerHTML = '';
    if (!alerts || alerts.length === 0) {
        container.innerHTML = '<p style="color: #94a3b8;">Aucune alerte prioritaire.</p>';
        return;
    }
    alerts.forEach(a => {
        const row = document.createElement('div');
        row.className = 'priority-row';
        row.innerHTML = `
            <span class="priority-type ${getSeverityClass(a.severity)}">${a.alert_type}</span>
            <span class="priority-ip">${a.src_ip}</span> →
            <span class="priority-ip">${a.dst_ip}</span>
            <span class="priority-score">Score: ${a.priority_score}</span>
            <button class="block-btn" onclick="blockIP('${a.src_ip}', '${a.alert_type}')"><i class="fas fa-ban"></i> Bloquer l'IP</button>
            <button class="block-btn" style="background: linear-gradient(135deg, #3b82f6 0%, #2563eb 100%);" 
                    onclick="showPacketDetails('${a.alert_type}', '${a.src_ip}', '${a.dst_ip}')"><i class="fas fa-search"></i> Inspecter</button>
            <span style="color: #94a3b8; margin-left: auto;">${a.details || ''}</span>
        `;
        container.appendChild(row);
    });
}

function renderAlerts(alerts) {
    const container = document.getElementById('alerts');
    if (!container) return;
    
    container.innerHTML = '';

    const newKeys = new Set();
    const prevKeys = new Set(lastAlertKeys);

    (alerts || []).forEach(a => {
        const row = document.createElement('div');
        row.className = 'alert-row';
        const severity = a.severity || 'INFO';

        const key = `${a.time}-${a.type}-${a.src}-${a.dst}`;
        newKeys.add(key);

        // Mark as new if not seen before and trigger alarm for new CRITICAL
        if (!lastAlertKeys.has(key)) {
            row.classList.add('alert-new');
            setTimeout(() => row.classList.remove('alert-new'), 1400);
            if (severity === 'CRITICAL') {
                triggerAlarm();
            }
        }

        // Make entire row clickable for DPI
        row.onclick = () => showPacketDetails(a.type, a.src, a.dst);
        row.innerHTML = `
            <span class="alert-time">${a.time}</span>
            <span class="alert-type ${getSeverityClass(severity)}">${a.type}</span>
            <span class="alert-ip">${a.src}</span> →
            <span class="alert-ip">${a.dst}</span>
            <button class="block-btn" onclick="event.stopPropagation(); blockIP('${a.src}', '${a.type}')"><i class="fas fa-ban"></i> Bloquer l'IP</button>
            <button class="block-btn" style="background: linear-gradient(135deg, #00d4ff 0%, #007ea3 100%);" 
                    onclick="event.stopPropagation(); showPacketDetails('${a.type}', '${a.src}', '${a.dst}')"><i class="fas fa-search"></i> Inspecter</button>
            <span style="color: #94a3b8;">${a.details || ''}</span>
            <small style="color: #94a3b8; margin-left: auto;"><i class="fas fa-mouse-pointer"></i> Cliquez pour inspecter</small>
        `;
        container.appendChild(row);
    });

    lastAlertKeys = newKeys;
}

function triggerAlarm() {
    if (isMuted) return;
    try {
        alarmAudio.currentTime = 0;
        alarmAudio.play().catch(() => {});
        // Stop after 7 seconds to avoid prolonged loop
        setTimeout(() => {
            try { alarmAudio.pause(); alarmAudio.currentTime = 0; } catch (e) {}
        }, 7000);
    } catch (e) {
        console.error('Impossible de jouer l\'alarme', e);
    }
}

// Terminal functions: append and periodic refresh
function appendTerminal(msg) {
    const t = document.getElementById('live-terminal');
    if (!t) return;
    const line = document.createElement('div');
    const ts = new Date().toLocaleTimeString();
    line.innerHTML = `<span style="color:#94a3b8;">[${ts}]</span> <span style="color:#00ff9d;">${msg}</span>`;
    t.appendChild(line);
    // Keep max lines
    while (t.children.length > 500) t.removeChild(t.firstChild);
    t.scrollTop = t.scrollHeight;
}

async function refreshTerminal() {
    try {
        const timeline = await fetchJson('/api/timeline');
        if (!timeline) return;
        // Show only important system-like messages and new events
        timeline.slice(-50).reverse().forEach(e => {
            const key = `${e.timestamp}-${e.alert_type}-${e.src_ip}-${e.dst_ip}`;
            if (terminalShownKeys.has(key)) return;
            terminalShownKeys.add(key);
            // Map some alert types to friendly messages
            if (e.alert_type && (e.alert_type.includes('SSH') || e.alert_type.includes('BRUTE')) ) {
                appendTerminal(`SSH Brute Force détecté depuis ${e.src_ip} → ${e.dst_ip}`);
            } else if (e.alert_type && e.alert_type.toUpperCase().includes('FIREWALL')) {
                appendTerminal(`Firewall Rule Updated: ${e.details || ''}`);
            } else {
                appendTerminal(`${e.alert_type} ${e.src_ip} → ${e.dst_ip} ${e.details || ''}`);
            }
        });
    } catch (e) {
        console.error('Échec de rafraîchissement du terminal', e);
    }
}

function renderTimeline(timeline) {
    const container = document.getElementById('timeline');
    if (!container) return;
    
    container.innerHTML = '';
    if (!timeline || timeline.length === 0) {
        container.innerHTML = '<p style="color: #94a3b8;">Aucun événement dans la chronologie.</p>';
        return;
    }
    timeline.slice(-50).reverse().forEach(e => {
        const row = document.createElement('div');
        row.className = 'timeline-row';
        row.onclick = () => showPacketDetails(e.alert_type, e.src_ip, e.dst_ip);
        row.innerHTML = `
            <span class="timeline-time">${e.timestamp}</span>
            <span class="alert-type ${getSeverityClass(e.severity)}">${e.alert_type}</span>
            <span class="alert-ip">${e.src_ip}</span> →
            <span class="alert-ip">${e.dst_ip}</span>
            <span style="color: #94a3b8;">${e.details || ''}</span>
            <small style="color: #94a3b8; margin-left: auto;"><i class="fas fa-mouse-pointer"></i> Cliquez pour inspecter</small>
        `;
        container.appendChild(row);
    });
}

// Block IP Functionality
async function blockIP(ip, reason) {
    if (!confirm(`Bloquer l'IP ${ip} ?\nRaison: ${reason || 'Blocage manuel'}`)) {
        return;
    }

    try {
        const response = await fetch('/api/block-ip', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json'
            },
            body: JSON.stringify({
                ip: ip,
                reason: reason || 'Blocage manuel depuis le tableau de bord'
            })
        });

        const result = await response.json();
        if (result.success) {
            alert(`L'IP ${ip} a été bloquée avec succès.`);
            refresh(); // Refresh dashboard
        } else {
            alert(`Erreur: ${result.error || 'Échec du blocage de l\'IP'}`);
        }
    } catch (e) {
        console.error('Échec du blocage de l\'IP', e);
        alert('Échec du blocage de l\'IP. Veuillez réessayer.');
    }
}

// Deep Packet Inspection Modal
function initializeModal() {
    const modal = document.getElementById('packet-modal');
    const closeBtn = document.querySelector('.modal-close');

    if (closeBtn) {
        closeBtn.onclick = function() {
            modal.style.display = 'none';
        };
    }

    window.onclick = function(event) {
        if (event.target === modal) {
            modal.style.display = 'none';
        }
    };
}

async function showPacketDetails(alertType, srcIP, dstIP) {
    const modal = document.getElementById('packet-modal');
    const detailsContainer = document.getElementById('packet-details');

    modal.style.display = 'block';
    detailsContainer.innerHTML = '<p style="color: #94a3b8;"><i class="fas fa-spinner fa-spin"></i> Chargement des détails du paquet...</p>';

    try {
        const response = await fetch(`/api/packet-details/${encodeURIComponent(alertType)}/${encodeURIComponent(srcIP)}/${encodeURIComponent(dstIP)}`);
        if (!response.ok) {
            throw new Error('Détails du paquet non trouvés');
        }

        const data = await response.json();
        detailsContainer.innerHTML = `
            <div class="packet-detail-row">
                <div class="packet-detail-label"><i class="fas fa-clock"></i> Horodatage:</div>
                <div class="packet-detail-value">${data.timestamp}</div>
            </div>
            <div class="packet-detail-row">
                <div class="packet-detail-label"><i class="fas fa-exclamation-triangle"></i> Type d'Alerte:</div>
                <div class="packet-detail-value">${data.alert_type}</div>
            </div>
            <div class="packet-detail-row">
                <div class="packet-detail-label"><i class="fas fa-network-wired"></i> IP Source:</div>
                <div class="packet-detail-value">${data.src_ip}</div>
            </div>
            <div class="packet-detail-row">
                <div class="packet-detail-label"><i class="fas fa-network-wired"></i> IP Destination:</div>
                <div class="packet-detail-value">${data.dst_ip}</div>
            </div>
            <div class="packet-detail-row">
                <div class="packet-detail-label"><i class="fas fa-plug"></i> Port Source:</div>
                <div class="packet-detail-value">${data.src_port || 'N/A'}</div>
            </div>
            <div class="packet-detail-row">
                <div class="packet-detail-label"><i class="fas fa-plug"></i> Port Destination:</div>
                <div class="packet-detail-value">${data.dst_port || 'N/A'}</div>
            </div>
            <div class="packet-detail-row">
                <div class="packet-detail-label"><i class="fas fa-exchange-alt"></i> Protocole:</div>
                <div class="packet-detail-value">${data.protocol}</div>
            </div>
            <div class="packet-detail-row">
                <div class="packet-detail-label"><i class="fas fa-flag"></i> Drapeaux TCP:</div>
                <div class="packet-detail-value">${data.tcp_flags || 'N/A'}</div>
            </div>
            <div class="packet-detail-row">
                <div class="packet-detail-label"><i class="fas fa-info-circle"></i> Type ICMP:</div>
                <div class="packet-detail-value">${data.icmp_type || 'N/A'}</div>
            </div>
            <div class="packet-detail-row">
                <div class="packet-detail-label"><i class="fas fa-weight"></i> Taille du Paquet:</div>
                <div class="packet-detail-value">${data.packet_size || 'Inconnu'} octets</div>
            </div>
            <div class="packet-detail-row">
                <div class="packet-detail-label"><i class="fas fa-exclamation-circle"></i> Sévérité:</div>
                <div class="packet-detail-value"><span class="${getSeverityClass(data.severity)}" style="padding: 0.2rem 0.5rem; border-radius: 0.25rem;">${data.severity}</span></div>
            </div>
            <div class="packet-detail-row">
                <div class="packet-detail-label"><i class="fas fa-shield-alt"></i> Catégorie de Menace:</div>
                <div class="packet-detail-value">${data.threat_category}</div>
            </div>
            <div class="packet-detail-row">
                <div class="packet-detail-label"><i class="fas fa-file-code"></i> Aperçu de la Charge Utile:</div>
                <div class="packet-detail-value">${data.payload_preview}</div>
            </div>
            <div class="packet-detail-row">
                <div class="packet-detail-label"><i class="fas fa-info"></i> Détails:</div>
                <div class="packet-detail-value">${data.details || 'N/A'}</div>
            </div>
        `;
    } catch (e) {
        console.error('Échec de la récupération des détails du paquet', e);
        detailsContainer.innerHTML = '<p style="color: #ef4444;"><i class="fas fa-exclamation-circle"></i> Échec du chargement des détails du paquet.</p>';
    }
}

// System Health Monitor with Progress Bars and Gauges
async function refreshHealth() {
    try {
        const data = await fetchJson('/api/system/health');
        const cpuPercent = data.cpu_percent || 0;
        const ramPercent = data.ram_percent || 0;
        const packetsPerSec = data.packets_per_sec || 0;
        
        // Normalize packet rate to percentage (assuming max 1000 packets/sec)
        const packetsPercent = Math.min((packetsPerSec / 1000) * 100, 100);

        // Update header health indicators
        const cpuEl = document.getElementById('health-cpu');
        const ramEl = document.getElementById('health-ram');
        const packetsEl = document.getElementById('health-packets');

        if (cpuEl) cpuEl.textContent = `${cpuPercent.toFixed(1)}%`;
        if (ramEl) ramEl.textContent = `${ramPercent.toFixed(1)}%`;
        if (packetsEl) packetsEl.textContent = `${packetsPerSec.toFixed(1)}`;

        // Update progress bars in header
        updateProgressBar('cpu', cpuPercent);
        updateProgressBar('ram', ramPercent);
        updateProgressBar('packets', packetsPercent);

        // Update monitoring panel gauges
        updateMonitorGauge('cpu', cpuPercent);
        updateMonitorGauge('ram', ramPercent);
        updateMonitorGauge('packets', packetsPercent, packetsPerSec.toFixed(0));
    } catch (e) {
        console.error('Échec de la mise à jour de la santé du système', e);
    }
}

function updateProgressBar(type, percent) {
    const progressBar = document.getElementById(`progress-${type}`);
    const progressFill = document.getElementById(`progress-${type}-fill`);
    
    if (progressFill) {
        progressFill.style.width = `${percent}%`;
        
        // Update color based on percentage
        progressBar.className = 'progress-bar' + 
            (percent > 80 ? ' critical' : percent > 60 ? ' warning' : '');
        
        // Update fill color
        if (percent > 80) {
            progressFill.style.background = 'linear-gradient(90deg, #ef4444 0%, #f87171 100%)';
            progressFill.style.boxShadow = '0 0 15px rgba(239, 68, 68, 0.7)';
        } else if (percent > 60) {
            progressFill.style.background = 'linear-gradient(90deg, #f59e0b 0%, #fbbf24 100%)';
            progressFill.style.boxShadow = '0 0 10px rgba(245, 158, 11, 0.5)';
        } else {
            progressFill.style.background = 'linear-gradient(90deg, #10b981 0%, #34d399 100%)';
            progressFill.style.boxShadow = '0 0 10px rgba(16, 185, 129, 0.5)';
        }
    }
}

function updateMonitorGauge(type, percent, displayValue = null) {
    const gauge = document.getElementById(`monitor-${type}`);
    const gaugeFill = document.getElementById(`monitor-${type}-fill`);
    const gaugeValue = document.getElementById(`monitor-${type}-value`);
    
    if (gaugeFill) {
        gaugeFill.style.setProperty('--gauge-percent', `${percent}%`);
        
        // Update gauge class for styling
        gauge.className = 'monitor-gauge' + 
            (percent > 80 ? ' critical' : percent > 60 ? ' warning' : '');
        
        // Update fill color
        if (percent > 80) {
            gaugeFill.style.background = `conic-gradient(
                from 0deg,
                #ef4444 0%,
                #ef4444 ${percent}%,
                transparent ${percent}%,
                transparent 100%
            )`;
            gaugeFill.style.filter = 'drop-shadow(0 0 15px rgba(239, 68, 68, 0.7))';
        } else if (percent > 60) {
            gaugeFill.style.background = `conic-gradient(
                from 0deg,
                #f59e0b 0%,
                #f59e0b ${percent}%,
                transparent ${percent}%,
                transparent 100%
            )`;
            gaugeFill.style.filter = 'drop-shadow(0 0 10px rgba(245, 158, 11, 0.5))';
        } else {
            gaugeFill.style.background = `conic-gradient(
                from 0deg,
                #10b981 0%,
                #10b981 ${percent}%,
                transparent ${percent}%,
                transparent 100%
            )`;
            gaugeFill.style.filter = 'drop-shadow(0 0 10px rgba(16, 185, 129, 0.5))';
        }
    }
    
    if (gaugeValue) {
        if (displayValue !== null) {
            gaugeValue.textContent = displayValue;
        } else {
            gaugeValue.textContent = `${percent.toFixed(1)}%`;
        }
        
        // Update value color
        if (percent > 80) {
            gaugeValue.style.color = '#ef4444';
            gaugeValue.style.textShadow = '0 0 20px rgba(239, 68, 68, 0.9)';
        } else if (percent > 60) {
            gaugeValue.style.color = '#f59e0b';
            gaugeValue.style.textShadow = '0 0 15px rgba(245, 158, 11, 0.7)';
        } else {
            gaugeValue.style.color = '#10b981';
            gaugeValue.style.textShadow = '0 0 15px rgba(16, 185, 129, 0.7)';
        }
    }
}

// System Status Indicators
async function refreshStatus() {
    try {
        const data = await fetchJson('/api/system/status');
        const snifferEl = document.getElementById('status-sniffer');
        const detectionEl = document.getElementById('status-detection');
        const firewallEl = document.getElementById('status-firewall');

        if (snifferEl) snifferEl.setAttribute('data-status', data.sniffer);
        if (detectionEl) detectionEl.setAttribute('data-status', data.detection);
        if (firewallEl) firewallEl.setAttribute('data-status', data.firewall);
    } catch (e) {
        console.error('Échec de la mise à jour du statut', e);
    }
}

// Attack Ticker
async function refreshTicker() {
    try {
        const alerts = await fetchJson('/api/ticker');
        const tickerContainer = document.querySelector('.ticker-content');
        if (!tickerContainer) return;

        // Clear and rebuild ticker
        tickerContainer.innerHTML = '';
        if (alerts.length === 0) {
            tickerContainer.innerHTML = '<div class="ticker-item">Aucune alerte</div>';
            return;
        }

        // Create wrapper for scrolling animation
        const wrapper = document.createElement('div');
        wrapper.className = 'ticker-content-wrapper';

        alerts.forEach(alert => {
            const item = document.createElement('div');
            item.className = 'ticker-item';
            const severityClass = getSeverityClass(alert.severity);
            item.innerHTML = `
                <span style="color: #94a3b8;">[${alert.time}]</span>
                <span class="${severityClass}" style="padding: 0.1rem 0.4rem; border-radius: 0.2rem; margin: 0 0.5rem; display: inline-block;">${alert.type}</span>
                <span style="color: #38bdf8;">${alert.src}</span> →
                <span style="color: #38bdf8;">${alert.dst}</span>
            `;
            wrapper.appendChild(item);
        });

        // Duplicate for seamless loop
        const wrapperClone = wrapper.cloneNode(true);
        wrapperClone.className = 'ticker-content-wrapper';
        tickerContainer.appendChild(wrapper);
        tickerContainer.appendChild(wrapperClone);
    } catch (e) {
        console.error('Échec de la mise à jour du ticker', e);
    }
}

// Main Refresh Function
async function refresh() {
    try {
        const [summary, alerts, timeline, priority, campaigns] = await Promise.all([
            fetchJson('/api/summary'),
            fetchJson('/api/alerts'),
            fetchJson('/api/timeline'),
            fetchJson('/api/priority'),
            fetchJson('/api/campaigns'),
        ]);
        renderSummary(summary);
        renderAlerts(alerts);
        renderTimeline(timeline);
        renderPriorityAlerts(priority);
        renderCampaigns(campaigns);
        updateCharts();
    } catch (e) {
        console.error('Échec de la mise à jour du tableau de bord', e);
    }
}
