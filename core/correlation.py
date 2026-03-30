"""
core.correlation
----------------
Event Correlation Engine for SOC-style attack campaign detection.

This module correlates multiple alerts from the same source IP to detect
coordinated attack campaigns and escalate severity when patterns repeat.
"""

from __future__ import annotations

import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime
from typing import Deque, Dict, List, Optional

from .config import IDSConfig
from .logger import IDSLogger
from .threat_intel import SeverityLevel, ThreatIntelligence


@dataclass
class CorrelatedAlert:
    """
    Represents a correlated alert that combines multiple related events.
    """

    campaign_id: str
    src_ip: str
    alert_types: List[str]
    first_seen: float
    last_seen: float
    alert_count: int
    escalated_severity: SeverityLevel
    description: str


@dataclass
class CorrelationEngine:
    """
    Correlates alerts from the same source to detect attack campaigns.

    When multiple alerts come from the same IP within a correlation window,
    they are grouped into a campaign and the severity may be escalated.
    """

    config: IDSConfig
    logger: IDSLogger
    threat_intel: ThreatIntelligence

    # Per-source IP: deque of (timestamp, alert_type) tuples
    _alert_history: Dict[str, Deque[tuple[float, str]]] = field(default_factory=lambda: defaultdict(deque))

    # Campaign tracking
    _campaigns: Dict[str, CorrelatedAlert] = field(default_factory=dict)
    _campaign_counter: int = 0

    # Correlation window (seconds)
    CORRELATION_WINDOW: int = 300  # 5 minutes

    def register_alert(
        self,
        alert_type: str,
        src_ip: str,
        dst_ip: str,
        timestamp: Optional[float] = None,
    ) -> Optional[CorrelatedAlert]:
        """
        Register a new alert and check for correlation.

        Returns a CorrelatedAlert if a campaign is detected, None otherwise.
        """
        if timestamp is None:
            timestamp = time.time()

        # Add to history
        history = self._alert_history[src_ip]
        history.append((timestamp, alert_type))

        # Cleanup old entries outside correlation window
        while history and timestamp - history[0][0] > self.CORRELATION_WINDOW:
            history.popleft()

        # Check if we have enough alerts to form a campaign
        if len(history) >= 3:  # At least 3 different alerts
            return self._detect_campaign(src_ip, timestamp)
        elif len(history) >= 2:
            # Check if we have repeated alerts of the same type (escalation)
            alert_types_in_window = [a_type for _, a_type in history]
            if len(set(alert_types_in_window)) == 1 and len(alert_types_in_window) >= 2:
                return self._detect_repeated_pattern(src_ip, alert_type, timestamp)

        return None

    def _detect_campaign(self, src_ip: str, timestamp: float) -> Optional[CorrelatedAlert]:
        """
        Detect a multi-stage attack campaign from correlated alerts.
        """
        history = self._alert_history[src_ip]
        alert_types = [a_type for _, a_type in history]
        unique_types = list(set(alert_types))

        # Only create a campaign if we have multiple different alert types
        if len(unique_types) < 2:
            return None

        # Check if we already have a campaign for this IP
        campaign_id = f"campaign_{src_ip}_{self._campaign_counter}"
        if src_ip in self._campaigns:
            # Update existing campaign
            campaign = self._campaigns[src_ip]
            campaign.alert_types = unique_types
            campaign.last_seen = timestamp
            campaign.alert_count = len(history)
            campaign.escalated_severity = self._escalate_severity(unique_types)
            campaign.description = self._build_campaign_description(unique_types, len(history))
            return campaign

        # Create new campaign
        first_seen = history[0][0] if history else timestamp
        escalated_severity = self._escalate_severity(unique_types)

        campaign = CorrelatedAlert(
            campaign_id=campaign_id,
            src_ip=src_ip,
            alert_types=unique_types,
            first_seen=first_seen,
            last_seen=timestamp,
            alert_count=len(history),
            escalated_severity=escalated_severity,
            description=self._build_campaign_description(unique_types, len(history)),
        )

        self._campaigns[src_ip] = campaign
        self._campaign_counter += 1

        # Log correlated alert
        self.logger.alert(
            "ATTACK_CAMPAIGN",
            src_ip,
            "-",
            f"Multi-stage campaign detected: {', '.join(unique_types)} ({len(history)} events)",
        )

        return campaign

    def _detect_repeated_pattern(self, src_ip: str, alert_type: str, timestamp: float) -> Optional[CorrelatedAlert]:
        """
        Detect repeated patterns of the same attack type (escalation).
        """
        history = self._alert_history[src_ip]
        count = len(history)

        # Escalate if we see the same attack repeated multiple times
        if count >= 3:
            campaign_id = f"escalated_{src_ip}_{alert_type}_{self._campaign_counter}"
            escalated_severity = SeverityLevel.CRITICAL  # Repeated attacks are critical

            campaign = CorrelatedAlert(
                campaign_id=campaign_id,
                src_ip=src_ip,
                alert_types=[alert_type],
                first_seen=history[0][0],
                last_seen=timestamp,
                alert_count=count,
                escalated_severity=escalated_severity,
                description=f"Repeated {alert_type} attacks ({count} occurrences)",
            )

            self._campaign_counter += 1

            self.logger.alert(
                "ESCALATED_ATTACK",
                src_ip,
                "-",
                f"Repeated {alert_type} pattern detected ({count} times) - Severity escalated to CRITICAL",
            )

            return campaign

        return None

    def _escalate_severity(self, alert_types: List[str]) -> SeverityLevel:
        """
        Determine escalated severity based on multiple alert types.

        If any alert is CRITICAL, the campaign is CRITICAL.
        If multiple WARNING alerts, escalate to CRITICAL.
        Otherwise, use the highest severity among the alerts.
        """
        severities = [self.threat_intel.get_severity(a_type) for a_type in alert_types]

        if SeverityLevel.CRITICAL in severities:
            return SeverityLevel.CRITICAL

        warning_count = severities.count(SeverityLevel.WARNING)
        if warning_count >= 2:
            return SeverityLevel.CRITICAL

        return max(severities, default=SeverityLevel.INFO)

    def _build_campaign_description(self, alert_types: List[str], event_count: int) -> str:
        """
        Build a human-readable description of the attack campaign.
        """
        if len(alert_types) == 1:
            return f"Repeated {alert_types[0]} attacks ({event_count} events)"
        else:
            return f"Multi-stage campaign: {', '.join(alert_types)} ({event_count} total events)"

    def get_campaigns(self) -> List[CorrelatedAlert]:
        """
        Return all detected campaigns.
        """
        return list(self._campaigns.values())

    def get_campaign_for_ip(self, src_ip: str) -> Optional[CorrelatedAlert]:
        """
        Get the campaign associated with a source IP, if any.
        """
        return self._campaigns.get(src_ip)

    def clear_old_campaigns(self, max_age_seconds: int = 3600) -> None:
        """
        Remove campaigns older than max_age_seconds.

        Useful for memory management in long-running sessions.
        """
        now = time.time()
        to_remove = [
            src_ip
            for src_ip, campaign in self._campaigns.items()
            if now - campaign.last_seen > max_age_seconds
        ]
        for src_ip in to_remove:
            del self._campaigns[src_ip]
