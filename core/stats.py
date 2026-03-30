"""
core.stats
----------
Light‑weight statistics tracking for the IDS.

This module keeps in‑memory counters and a small ring‑buffer of recent
alerts for the dashboard. Extended with timeline tracking for SOC views.
"""

from __future__ import annotations

import time
from collections import Counter, deque
from dataclasses import dataclass, field
from datetime import datetime
from typing import Deque, Dict, Iterable, List, Optional


@dataclass
class TimelineEvent:
    """
    Represents a single event in the attack timeline.
    """

    timestamp: float
    timestamp_str: str
    alert_type: str
    src_ip: str
    dst_ip: str
    severity: str
    details: str


@dataclass
class IDSStats:
    """
    Tracks counters for detected attacks and involved IP addresses.

    Extended with timeline tracking for SOC-style visualization.
    """

    total_alerts: int = 0
    alerts_by_type: Counter = field(default_factory=Counter)
    alerts_by_src: Counter = field(default_factory=Counter)
    recent_alerts: Deque[Dict] = field(default_factory=lambda: deque(maxlen=200))
    timeline: Deque[TimelineEvent] = field(default_factory=lambda: deque(maxlen=1000))

    def register_alert(
        self,
        alert_type: str,
        src_ip: str,
        dst_ip: str,
        details: str = "",
        severity: str = "INFO",
        timestamp: Optional[float] = None,
    ) -> None:
        """
        Called by the detection engine whenever an attack is detected.
        """
        if timestamp is None:
            timestamp = time.time()

        self.total_alerts += 1
        self.alerts_by_type[alert_type] += 1
        self.alerts_by_src[src_ip] += 1

        time_str = datetime.now().strftime("%H:%M:%S")
        alert_dict = {
            "time": time_str,
            "type": alert_type,
            "src": src_ip,
            "dst": dst_ip,
            "details": details,
            "severity": severity,
        }

        self.recent_alerts.appendleft(alert_dict)

        # Add to timeline
        timeline_event = TimelineEvent(
            timestamp=timestamp,
            timestamp_str=datetime.fromtimestamp(timestamp).strftime("%Y-%m-%d %H:%M:%S"),
            alert_type=alert_type,
            src_ip=src_ip,
            dst_ip=dst_ip,
            severity=severity,
            details=details,
        )
        self.timeline.append(timeline_event)

    # --- Helpers for dashboard / reporting --------------------------------

    def top_attack_types(self, n: int = 5) -> List[Dict[str, int]]:
        return [
            {"type": t, "count": c} for t, c in self.alerts_by_type.most_common(n)
        ]

    def top_sources(self, n: int = 5) -> List[Dict[str, int]]:
        return [
            {"src": ip, "count": c} for ip, c in self.alerts_by_src.most_common(n)
        ]

    def get_timeline(self, start_time: Optional[float] = None, end_time: Optional[float] = None) -> List[TimelineEvent]:
        """
        Get timeline events within a time range.

        Returns all events if start_time/end_time are None.
        """
        if start_time is None and end_time is None:
            return list(self.timeline)

        filtered = []
        for event in self.timeline:
            if start_time and event.timestamp < start_time:
                continue
            if end_time and event.timestamp > end_time:
                continue
            filtered.append(event)

        return sorted(filtered, key=lambda x: x.timestamp)

    def summary_lines(self) -> Iterable[str]:
        """
        Human‑readable summary lines, printed when the IDS stops.
        """
        yield f"Total alerts: {self.total_alerts}"
        if not self.alerts_by_type:
            yield "No attacks detected during this run."
            return

        yield "Alerts by type:"
        for t, c in self.alerts_by_type.most_common():
            yield f"  - {t}: {c}"

        yield "Top source IPs:"
        for ip, c in self.alerts_by_src.most_common(5):
            yield f"  - {ip}: {c}"

