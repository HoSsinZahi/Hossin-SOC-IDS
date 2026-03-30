"""
core.forensic
-------------
Forensic Logging System for SOC-style incident investigation.

This module captures structured metadata about suspicious packets and events,
enabling forensic analysis and timeline reconstruction.
"""

from __future__ import annotations

import json
from collections import deque
from dataclasses import asdict, dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Deque, Dict, List, Optional

from .config import IDSConfig
from .threat_intel import SeverityLevel, ThreatIntelligence


@dataclass
class ForensicEvent:
    """
    Structured forensic event metadata.
    """

    timestamp: float
    timestamp_str: str
    alert_type: str
    src_ip: str
    dst_ip: str
    src_port: Optional[int]
    dst_port: Optional[int]
    protocol: str
    severity: str
    threat_category: str
    details: str
    packet_size: Optional[int]
    tcp_flags: Optional[str]
    icmp_type: Optional[int]


@dataclass
class ForensicLogger:
    """
    Captures and stores structured forensic data for incident investigation.

    Maintains an in-memory ring buffer of recent events and writes structured
    JSON logs to disk for analysis.
    """

    config: IDSConfig
    threat_intel: ThreatIntelligence

    # In-memory ring buffer of recent events
    _event_buffer: Deque[ForensicEvent] = field(default_factory=lambda: deque(maxlen=5000))

    # Forensic log file path
    _forensic_log_path: Optional[Path] = None

    def __post_init__(self) -> None:
        """
        Initialize forensic logging.
        """
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        self._forensic_log_path = self.config.LOG_DIR / f"forensic_{ts}.jsonl"

    def log_event(
        self,
        alert_type: str,
        src_ip: str,
        dst_ip: str,
        protocol: str = "unknown",
        src_port: Optional[int] = None,
        dst_port: Optional[int] = None,
        packet_size: Optional[int] = None,
        tcp_flags: Optional[str] = None,
        icmp_type: Optional[int] = None,
        details: str = "",
        timestamp: Optional[float] = None,
    ) -> None:
        """
        Log a forensic event with structured metadata.
        """
        import time

        if timestamp is None:
            timestamp = time.time()

        severity = self.threat_intel.get_severity(alert_type).value
        threat_category = self.threat_intel.get_category(alert_type).value

        event = ForensicEvent(
            timestamp=timestamp,
            timestamp_str=datetime.fromtimestamp(timestamp).strftime("%Y-%m-%d %H:%M:%S.%f"),
            alert_type=alert_type,
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=src_port,
            dst_port=dst_port,
            protocol=protocol,
            severity=severity,
            threat_category=threat_category,
            details=details,
            packet_size=packet_size,
            tcp_flags=tcp_flags,
            icmp_type=icmp_type,
        )

        # Add to ring buffer
        self._event_buffer.append(event)

        # Write to JSONL file (one JSON object per line)
        if self._forensic_log_path:
            with self._forensic_log_path.open("a", encoding="utf-8") as f:
                # Convert to dict, handling None values
                event_dict = asdict(event)
                json.dump(event_dict, f, ensure_ascii=False)
                f.write("\n")

    def get_recent_events(self, n: int = 100) -> List[ForensicEvent]:
        """
        Get the N most recent forensic events.
        """
        return list(self._event_buffer)[-n:]

    def get_events_by_ip(self, src_ip: str) -> List[ForensicEvent]:
        """
        Get all forensic events from a specific source IP.
        """
        return [event for event in self._event_buffer if event.src_ip == src_ip]

    def get_events_by_type(self, alert_type: str) -> List[ForensicEvent]:
        """
        Get all forensic events of a specific alert type.
        """
        return [event for event in self._event_buffer if event.alert_type == alert_type]

    def get_timeline(self, start_time: Optional[float] = None, end_time: Optional[float] = None) -> List[ForensicEvent]:
        """
        Get events within a time range for timeline reconstruction.

        If start_time/end_time are None, returns all events.
        """
        if start_time is None and end_time is None:
            return list(self._event_buffer)

        filtered = []
        for event in self._event_buffer:
            if start_time and event.timestamp < start_time:
                continue
            if end_time and event.timestamp > end_time:
                continue
            filtered.append(event)

        return sorted(filtered, key=lambda x: x.timestamp)

    @property
    def forensic_log_path(self) -> Optional[Path]:
        """
        Get the path to the forensic log file.
        """
        return self._forensic_log_path
