"""
core.prioritizer
----------------
Alert Prioritization System for SOC-style threat management.

This module scores alerts based on frequency, severity, and threat intelligence,
maintaining a priority queue to highlight the most urgent threats.
"""

from __future__ import annotations

import heapq
from collections import Counter
from dataclasses import dataclass, field
from typing import Dict, List, Optional

from .config import IDSConfig
from .correlation import CorrelationEngine
from .threat_intel import SeverityLevel, ThreatIntelligence


@dataclass
class PrioritizedAlert:
    """
    Represents an alert with a calculated priority score.
    """

    alert_type: str
    src_ip: str
    dst_ip: str
    severity: SeverityLevel
    priority_score: int
    details: str
    timestamp: float

    def __lt__(self, other: PrioritizedAlert) -> bool:
        """
        For heapq: higher priority_score = higher priority (min-heap inversion).
        """
        return self.priority_score > other.priority_score


@dataclass
class AlertPrioritizer:
    """
    Scores and prioritizes alerts based on multiple factors.

    Priority score calculation:
    - Base score from threat intelligence
    - Frequency multiplier (more alerts = higher score)
    - Severity multiplier
    - Campaign correlation bonus
    """

    config: IDSConfig
    threat_intel: ThreatIntelligence
    correlation_engine: CorrelationEngine

    # Per-source IP: alert frequency counter
    _alert_frequency: Counter = field(default_factory=Counter)

    # Priority queue (heap) of alerts
    _priority_queue: List[PrioritizedAlert] = field(default_factory=list)

    # Maximum size of priority queue
    MAX_QUEUE_SIZE: int = 1000

    def score_alert(
        self,
        alert_type: str,
        src_ip: str,
        dst_ip: str,
        details: str = "",
        timestamp: Optional[float] = None,
    ) -> PrioritizedAlert:
        """
        Score an alert and add it to the priority queue.

        Returns the PrioritizedAlert object.
        """
        import time

        if timestamp is None:
            timestamp = time.time()

        # Get base score from threat intelligence
        base_score = self.threat_intel.get_base_score(alert_type)

        # Get severity
        severity = self.threat_intel.get_severity(alert_type)

        # Frequency multiplier: more alerts from same IP = higher priority
        self._alert_frequency[src_ip] += 1
        frequency = self._alert_frequency[src_ip]
        frequency_multiplier = min(1.0 + (frequency - 1) * 0.1, 2.0)  # Cap at 2x

        # Severity multiplier
        severity_multipliers = {
            SeverityLevel.INFO: 1.0,
            SeverityLevel.WARNING: 1.5,
            SeverityLevel.CRITICAL: 2.0,
        }
        severity_multiplier = severity_multipliers.get(severity, 1.0)

        # Campaign correlation bonus
        campaign = self.correlation_engine.get_campaign_for_ip(src_ip)
        campaign_bonus = 20 if campaign else 0

        # Calculate final priority score (0-100 scale)
        priority_score = int(
            min(
                100,
                (base_score * frequency_multiplier * severity_multiplier) + campaign_bonus,
            )
        )

        prioritized = PrioritizedAlert(
            alert_type=alert_type,
            src_ip=src_ip,
            dst_ip=dst_ip,
            severity=severity,
            priority_score=priority_score,
            details=details,
            timestamp=timestamp,
        )

        # Add to priority queue
        heapq.heappush(self._priority_queue, prioritized)

        # Maintain queue size
        if len(self._priority_queue) > self.MAX_QUEUE_SIZE:
            heapq.heappop(self._priority_queue)

        return prioritized

    def get_top_alerts(self, n: int = 10) -> List[PrioritizedAlert]:
        """
        Get the top N highest-priority alerts.

        Returns alerts sorted by priority score (highest first).
        """
        if not self._priority_queue:
            return []

        # Create a copy and sort (heapq is a min-heap, we want max)
        sorted_queue = sorted(self._priority_queue, key=lambda x: x.priority_score, reverse=True)
        return sorted_queue[:n]

    def get_critical_alerts(self) -> List[PrioritizedAlert]:
        """
        Get all alerts with CRITICAL severity.
        """
        return [
            alert
            for alert in self._priority_queue
            if alert.severity == SeverityLevel.CRITICAL
        ]

    def get_alerts_by_ip(self, src_ip: str) -> List[PrioritizedAlert]:
        """
        Get all alerts from a specific source IP.
        """
        return [alert for alert in self._priority_queue if alert.src_ip == src_ip]

    def clear_queue(self) -> None:
        """
        Clear the priority queue (useful for testing or reset).
        """
        self._priority_queue.clear()
        self._alert_frequency.clear()
