"""
dashboard.app
-------------
SOC-style Flask dashboard for real-time IDS monitoring and visualization.

The dashboard provides:
- Live alert stream with severity color coding
- Attack timeline visualization
- Threat summary widgets
- Top attacker ranking
- Campaign detection display
- Priority alert queue
"""

from __future__ import annotations

import psutil
import time
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime

from flask import Flask, jsonify, render_template, request

from core.config import IDSConfig
from core.correlation import CorrelationEngine
from core.firewall import FirewallSimulator
from core.forensic import ForensicLogger
from core.prioritizer import AlertPrioritizer
from core.stats import IDSStats
from core.threat_intel import ThreatIntelligence


@dataclass
class DashboardContext:
    stats: IDSStats
    firewall: FirewallSimulator
    config: IDSConfig
    threat_intel: ThreatIntelligence
    correlation_engine: CorrelationEngine
    prioritizer: AlertPrioritizer
    forensic_logger: ForensicLogger
    # System status tracking
    sniffer_active: bool = True
    detection_active: bool = True
    firewall_active: bool = True
    # Packet rate tracking
    _packet_count_history: list = None
    _last_packet_count_time: float = None
    _last_packet_count: int = 0

    def __post_init__(self):
        import time
        if self._packet_count_history is None:
            self._packet_count_history = []
        if self._last_packet_count_time is None:
            self._last_packet_count_time = time.time()
            self._last_packet_count = self.stats.total_alerts


def create_app(context: DashboardContext) -> Flask:
    app = Flask(__name__, template_folder="templates", static_folder="static")

    @app.route("/")
    def index():
        return render_template("index.html")

    @app.route("/api/summary")
    def api_summary():
        """
        Return comprehensive SOC summary data.
        """
        stats = context.stats
        campaigns = context.correlation_engine.get_campaigns()
        critical_alerts = context.prioritizer.get_critical_alerts()

        return jsonify(
            {
                "total_alerts": stats.total_alerts,
                "top_attack_types": stats.top_attack_types(),
                "top_sources": stats.top_sources(),
                "blocked_ips": context.firewall.blocked_ips,
                "campaigns": [
                    {
                        "campaign_id": c.campaign_id,
                        "src_ip": c.src_ip,
                        "alert_types": c.alert_types,
                        "alert_count": c.alert_count,
                        "severity": c.escalated_severity.value,
                        "description": c.description,
                    }
                    for c in campaigns
                ],
                "critical_alerts_count": len(critical_alerts),
                "threat_signatures": len(context.threat_intel.get_all_threats()),
            }
        )

    @app.route("/api/alerts")
    def api_alerts():
        """
        Return recent alerts with severity information.
        """
        return jsonify(list(context.stats.recent_alerts))

    @app.route("/api/timeline")
    def api_timeline():
        """
        Return attack timeline for visualization.
        """
        timeline = context.stats.get_timeline()
        return jsonify(
            [
                {
                    "timestamp": e.timestamp_str,
                    "alert_type": e.alert_type,
                    "src_ip": e.src_ip,
                    "dst_ip": e.dst_ip,
                    "severity": e.severity,
                    "details": e.details,
                }
                for e in timeline[-100:]  # Last 100 events
            ]
        )

    @app.route("/api/priority")
    def api_priority():
        """
        Return top priority alerts.
        """
        top_alerts = context.prioritizer.get_top_alerts(20)
        return jsonify(
            [
                {
                    "alert_type": a.alert_type,
                    "src_ip": a.src_ip,
                    "dst_ip": a.dst_ip,
                    "severity": a.severity.value,
                    "priority_score": a.priority_score,
                    "details": a.details,
                }
                for a in top_alerts
            ]
        )

    @app.route("/api/campaigns")
    def api_campaigns():
        """
        Return detected attack campaigns.
        """
        campaigns = context.correlation_engine.get_campaigns()
        return jsonify(
            [
                {
                    "campaign_id": c.campaign_id,
                    "src_ip": c.src_ip,
                    "alert_types": c.alert_types,
                    "alert_count": c.alert_count,
                    "severity": c.escalated_severity.value,
                    "first_seen": c.first_seen,
                    "last_seen": c.last_seen,
                    "description": c.description,
                }
                for c in campaigns
            ]
        )

    @app.route("/api/charts/attack-types")
    def api_charts_attack_types():
        """
        Return data for attack type pie chart.
        """
        stats = context.stats
        attack_types = stats.top_attack_types(10)
        return jsonify(
            {
                "labels": [item["type"] for item in attack_types],
                "data": [item["count"] for item in attack_types],
            }
        )

    @app.route("/api/charts/attacks-over-time")
    def api_charts_attacks_over_time():
        """
        Return data for attacks over time line chart.
        """
        timeline = context.stats.get_timeline()
        # Group by minute
        time_buckets = defaultdict(int)
        for event in timeline[-60:]:  # Last 60 events
            # Extract minute from timestamp
            dt = datetime.fromtimestamp(event.timestamp)
            minute_key = dt.strftime("%H:%M")
            time_buckets[minute_key] += 1

        # Sort by time
        sorted_buckets = sorted(time_buckets.items())
        return jsonify(
            {
                "labels": [k for k, v in sorted_buckets],
                "data": [v for k, v in sorted_buckets],
            }
        )

    @app.route("/api/charts/top-attackers")
    def api_charts_top_attackers():
        """
        Return data for top attacker IPs bar chart.
        """
        stats = context.stats
        top_sources = stats.top_sources(10)
        return jsonify(
            {
                "labels": [item["src"] for item in top_sources],
                "data": [item["count"] for item in top_sources],
            }
        )

    @app.route("/api/system/health")
    def api_system_health():
        """
        Return system health metrics (CPU, RAM, packets/sec).
        """
        cpu_percent = psutil.cpu_percent(interval=0.1)
        memory = psutil.virtual_memory()
        ram_percent = memory.percent

        # Calculate packets/sec from stats
        current_time = time.time()
        current_count = context.stats.total_alerts

        if context._last_packet_count_time:
            time_diff = current_time - context._last_packet_count_time
            if time_diff > 0:
                packets_per_sec = (current_count - context._last_packet_count) / time_diff
            else:
                packets_per_sec = 0
        else:
            packets_per_sec = 0

        context._last_packet_count_time = current_time
        context._last_packet_count = current_count

        return jsonify(
            {
                "cpu_percent": round(cpu_percent, 1),
                "ram_percent": round(ram_percent, 1),
                "packets_per_sec": round(packets_per_sec, 1),
            }
        )

    @app.route("/api/system/status")
    def api_system_status():
        """
        Return system component status (sniffer, detection, firewall).
        """
        return jsonify(
            {
                "sniffer": "active" if context.sniffer_active else "error",
                "detection": "active" if context.detection_active else "error",
                "firewall": "active" if context.firewall_active else "error",
            }
        )

    @app.route("/api/block-ip", methods=["POST"])
    def api_block_ip():
        """
        Block an IP address (IPS control).
        """
        data = request.get_json()
        ip = data.get("ip")
        reason = data.get("reason", "Blocage manuel depuis le tableau de bord")

        if not ip:
            return jsonify({"error": "Adresse IP requise"}), 400

        # Block the IP using firewall simulator
        context.firewall.block_ip(ip, reason)

        return jsonify(
            {
                "success": True,
                "message": f"L'IP {ip} a été bloquée",
                "blocked_ips": context.firewall.blocked_ips,
            }
        )

    @app.route("/api/packet-details/<alert_type>/<src_ip>/<dst_ip>")
    def api_packet_details(alert_type: str, src_ip: str, dst_ip: str):
        """
        Return detailed packet information for deep packet inspection.
        """
        # Find matching forensic event
        events = context.forensic_logger.get_events_by_ip(src_ip)
        matching_events = [
            e
            for e in events
            if e.alert_type == alert_type and e.dst_ip == dst_ip
        ]

        if not matching_events:
            return jsonify({"error": "Détails du paquet non trouvés"}), 404

        # Get most recent matching event
        event = matching_events[-1]

        return jsonify(
            {
                "timestamp": event.timestamp_str,
                "alert_type": event.alert_type,
                "src_ip": event.src_ip,
                "dst_ip": event.dst_ip,
                "src_port": event.src_port,
                "dst_port": event.dst_port,
                "protocol": event.protocol,
                "tcp_flags": event.tcp_flags,
                "icmp_type": event.icmp_type,
                "packet_size": event.packet_size,
                "severity": event.severity,
                "threat_category": event.threat_category,
                "details": event.details,
                "payload_preview": f"{event.protocol} packet ({event.packet_size or 'unknown'} bytes)",
            }
        )

    @app.route("/api/ticker")
    def api_ticker():
        """
        Return recent alerts for ticker banner.
        """
        alerts = list(context.stats.recent_alerts)[:20]
        return jsonify(
            [
                {
                    "time": a["time"],
                    "type": a["type"],
                    "src": a["src"],
                    "dst": a["dst"],
                    "severity": a.get("severity", "INFO"),
                }
                for a in alerts
            ]
        )

    return app

