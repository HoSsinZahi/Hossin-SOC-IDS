#!/usr/bin/env python3

"""
main.py
--------
Entry point for the simple network intrusion detection system (NIDS).

Usage (on Debian/Kali/Ubuntu):
    sudo python3 main.py
"""

import threading

from core.config import IDSConfig
from core.correlation import CorrelationEngine
from core.detection import DetectionEngine
from core.firewall import FirewallSimulator
from core.forensic import ForensicLogger
from core.logger import IDSLogger
from core.prioritizer import AlertPrioritizer
from core.reporter import PcapRecorder, SessionReporter
from core.sniffer import PacketSniffer
from core.stats import IDSStats
from core.threat_intel import ThreatIntelligence
from dashboard.app import create_app, DashboardContext


def main() -> None:
    """
    Bootstrap the SOC-style IDS components and start live packet sniffing.

    Architecture:
    1. Core infrastructure (config, logger, stats)
    2. SOC components (threat intel, correlation, prioritization, forensic)
    3. Detection engine (integrates all SOC components)
    4. Reporting and dashboard
    """
    config = IDSConfig()
    logger = IDSLogger(config)

    # Core infrastructure
    stats = IDSStats()
    firewall = FirewallSimulator(config=config, logger=logger)
    pcap_recorder = PcapRecorder(config=config)

    # SOC components
    threat_intel = ThreatIntelligence(config=config)
    correlation_engine = CorrelationEngine(
        config=config, logger=logger, threat_intel=threat_intel
    )
    prioritizer = AlertPrioritizer(
        config=config,
        threat_intel=threat_intel,
        correlation_engine=correlation_engine,
    )
    forensic_logger = ForensicLogger(config=config, threat_intel=threat_intel)

    # Detection engine (integrates all SOC components)
    engine = DetectionEngine(
        config=config,
        logger=logger,
        stats=stats,
        firewall=firewall,
        pcap_recorder=pcap_recorder,
        threat_intel=threat_intel,
        correlation_engine=correlation_engine,
        prioritizer=prioritizer,
        forensic_logger=forensic_logger,
    )

    # Reporter (generates comprehensive incident reports)
    reporter = SessionReporter(
        config=config,
        stats=stats,
        firewall=firewall,
        pcap_recorder=pcap_recorder,
        threat_intel=threat_intel,
        correlation_engine=correlation_engine,
        prioritizer=prioritizer,
    )

    sniffer = PacketSniffer(
        interface=config.MONITOR_INTERFACE,
        detection_engine=engine,
        config=config,
    )

    # Start Flask dashboard in a background thread
    dashboard_ctx = DashboardContext(
        stats=stats,
        firewall=firewall,
        config=config,
        threat_intel=threat_intel,
        correlation_engine=correlation_engine,
        prioritizer=prioritizer,
        forensic_logger=forensic_logger,
    )
    app = create_app(dashboard_ctx)
    threading.Thread(
        target=lambda: app.run(
            host=config.DASHBOARD_HOST,
            port=config.DASHBOARD_PORT,
            debug=False,
            use_reloader=False,
        ),
        daemon=True,
    ).start()

    logger.console_info("=== SOC-Style Network IDS Starting ===")
    logger.console_info(f"Monitoring interface: {config.MONITOR_INTERFACE}")
    logger.console_info(f"Dashboard: http://{config.DASHBOARD_HOST}:{config.DASHBOARD_PORT}")
    logger.console_info(f"Threat database: {len(threat_intel.get_all_threats())} signatures loaded")
    logger.console_info(
        f"Detection thresholds: "
        f"SYN={config.SYN_SCAN_THRESHOLD}, "
        f"ICMP={config.ICMP_FLOOD_THRESHOLD}, "
        f"SSH={config.SSH_BRUTEFORCE_THRESHOLD}"
    )
    logger.console_info("SOC components: Threat Intel ✓ | Correlation ✓ | Prioritization ✓ | Forensic ✓")

    try:
        sniffer.start()
    except KeyboardInterrupt:
        logger.console_info("Stopping IDS (KeyboardInterrupt).")
    finally:
        # Generate comprehensive incident reports
        logger.console_info("=== Generating Incident Reports ===")
        txt_path = reporter.write_txt_report()
        csv_path = reporter.write_csv_summary()
        json_path = reporter.write_json_report()
        logger.console_info(f"TXT report: {txt_path}")
        logger.console_info(f"CSV report: {csv_path}")
        logger.console_info(f"JSON report: {json_path}")
        logger.console_info("")
        logger.console_info("=== Session Summary ===")
        for line in stats.summary_lines():
            logger.console_info(line)
        campaigns = correlation_engine.get_campaigns()
        if campaigns:
            logger.console_info(f"Attack campaigns detected: {len(campaigns)}")
        logger.console_info(f"Forensic log: {forensic_logger.forensic_log_path}")


if __name__ == "__main__":
    main()

