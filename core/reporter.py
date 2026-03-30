"""
core.reporter
-------------
Session reporting and PCAP capture utilities.

* PcapRecorder: writes suspicious packets to a session PCAP file
* SessionReporter: exports TXT, CSV, and JSON summaries with timeline analysis
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from datetime import datetime
from pathlib import Path
from typing import Iterable, List

from scapy.utils import PcapWriter  # type: ignore

from .config import IDSConfig
from .correlation import CorrelationEngine
from .firewall import FirewallSimulator
from .prioritizer import AlertPrioritizer
from .stats import IDSStats
from .threat_intel import ThreatIntelligence


@dataclass
class PcapRecorder:
    """
    Records suspicious packets to a single PCAP per IDS run.
    """

    config: IDSConfig

    def __post_init__(self) -> None:
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        self._path: Path = self.config.CAPTURE_DIR / f"suspicious_{ts}.pcap"
        # sync=True flushes on every write which is simpler for a demo.
        self._writer = PcapWriter(str(self._path), append=True, sync=True)

    @property
    def path(self) -> Path:
        return self._path

    def record(self, packet) -> None:
        """
        Append a packet to the PCAP file.
        """
        self._writer.write(packet)


@dataclass
class SessionReporter:
    """
    Generates comprehensive incident reports at the end of a session.

    Supports multiple formats:
    - TXT: Human-readable summary
    - CSV: Metrics for Excel/analysis
    - JSON: Structured data with timeline and correlation data
    """

    config: IDSConfig
    stats: IDSStats
    firewall: FirewallSimulator
    pcap_recorder: PcapRecorder
    threat_intel: ThreatIntelligence
    correlation_engine: CorrelationEngine
    prioritizer: AlertPrioritizer

    def _txt_report_lines(self) -> Iterable[str]:
        yield "=== SOC IDS Session Report ==="
        yield f"Generated at: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}"
        yield ""
        yield "=== Files ==="
        yield f"Alert log file    : {self.config.ALERT_LOG_FILE}"
        yield f"PCAP capture      : {self.pcap_recorder.path}"
        yield ""
        yield "=== Summary ==="
        for line in self.stats.summary_lines():
            yield line
        yield ""
        yield "=== Attack Campaigns ==="
        campaigns = self.correlation_engine.get_campaigns()
        if not campaigns:
            yield "  (none detected)"
        else:
            for campaign in campaigns:
                yield f"  Campaign {campaign.campaign_id}:"
                yield f"    Source IP: {campaign.src_ip}"
                yield f"    Alert types: {', '.join(campaign.alert_types)}"
                yield f"    Events: {campaign.alert_count}"
                yield f"    Severity: {campaign.escalated_severity.value}"
                yield f"    Duration: {campaign.last_seen - campaign.first_seen:.1f}s"
                yield ""
        yield "=== Top Priority Alerts ==="
        top_alerts = self.prioritizer.get_top_alerts(10)
        if not top_alerts:
            yield "  (none)"
        else:
            for alert in top_alerts:
                yield (
                    f"  [{alert.severity.value}] {alert.alert_type} "
                    f"from {alert.src_ip} (score: {alert.priority_score})"
                )
        yield ""
        yield "=== Blocked IPs ==="
        if not self.firewall.blocked_ips:
            yield "  (none)"
        else:
            for ip, meta in self.firewall.blocked_ips.items():
                yield f"  - {ip} ({meta['reason']}) at {meta['time']}"
        yield ""
        yield "=== Attack Timeline (First 20 Events) ==="
        timeline = self.stats.get_timeline()
        for event in timeline[:20]:
            yield (
                f"  {event.timestamp_str} [{event.severity}] "
                f"{event.alert_type}: {event.src_ip} -> {event.dst_ip}"
            )

    def write_txt_report(self) -> Path:
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        path = self.config.REPORT_DIR / f"session_{ts}.txt"
        with path.open("w", encoding="utf-8") as f:
            for line in self._txt_report_lines():
                f.write(line + "\n")
        return path

    def write_csv_summary(self) -> Path:
        """
        Export a CSV summary that can be used in Excel.
        """
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        path = self.config.REPORT_DIR / f"session_{ts}.csv"

        with path.open("w", encoding="utf-8") as f:
            f.write("metric,value\n")
            f.write(f"total_alerts,{self.stats.total_alerts}\n")
            # Top attack types
            for item in self.stats.top_attack_types():
                f.write(f"attack_type_{item['type']},{item['count']}\n")
            # Top source IPs
            for item in self.stats.top_sources():
                f.write(f"source_ip_{item['src']},{item['count']}\n")
            # Campaigns
            campaigns = self.correlation_engine.get_campaigns()
            f.write(f"total_campaigns,{len(campaigns)}\n")
            # Blocked IPs
            for ip, meta in self.firewall.blocked_ips.items():
                f.write(f"blocked_ip_{ip},{meta['reason']}\n")

        return path

    def write_json_report(self) -> Path:
        """
        Export a comprehensive JSON report with timeline and correlation data.
        """
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        path = self.config.REPORT_DIR / f"session_{ts}.json"

        # Build report structure
        report = {
            "session_info": {
                "generated_at": datetime.now().isoformat(),
                "alert_log_file": str(self.config.ALERT_LOG_FILE),
                "pcap_file": str(self.pcap_recorder.path),
            },
            "summary": {
                "total_alerts": self.stats.total_alerts,
                "alerts_by_type": dict(self.stats.alerts_by_type),
                "top_sources": [
                    {"src": item["src"], "count": item["count"]}
                    for item in self.stats.top_sources(10)
                ],
            },
            "campaigns": [
                {
                    "campaign_id": c.campaign_id,
                    "src_ip": c.src_ip,
                    "alert_types": c.alert_types,
                    "alert_count": c.alert_count,
                    "severity": c.escalated_severity.value,
                    "first_seen": datetime.fromtimestamp(c.first_seen).isoformat(),
                    "last_seen": datetime.fromtimestamp(c.last_seen).isoformat(),
                    "description": c.description,
                }
                for c in self.correlation_engine.get_campaigns()
            ],
            "top_priority_alerts": [
                {
                    "alert_type": a.alert_type,
                    "src_ip": a.src_ip,
                    "dst_ip": a.dst_ip,
                    "severity": a.severity.value,
                    "priority_score": a.priority_score,
                    "details": a.details,
                    "timestamp": datetime.fromtimestamp(a.timestamp).isoformat(),
                }
                for a in self.prioritizer.get_top_alerts(20)
            ],
            "blocked_ips": {
                ip: {
                    "reason": meta["reason"],
                    "time": meta["time"],
                }
                for ip, meta in self.firewall.blocked_ips.items()
            },
            "timeline": [
                {
                    "timestamp": e.timestamp_str,
                    "alert_type": e.alert_type,
                    "src_ip": e.src_ip,
                    "dst_ip": e.dst_ip,
                    "severity": e.severity,
                    "details": e.details,
                }
                for e in self.stats.get_timeline()
            ],
        }

        with path.open("w", encoding="utf-8") as f:
            json.dump(report, f, indent=2, ensure_ascii=False)

        return path

