"""
core.threat_intel
-----------------
Threat Intelligence Simulation for the SOC-style IDS.

This module maintains a local threat database that assigns severity levels
and threat categories to different attack types. In a real SOC, this would
be fed by external threat feeds, but for academic demonstration we simulate
it with a simple in-memory database.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Dict, List, Optional

from .config import IDSConfig


class SeverityLevel(str, Enum):
    """
    Severity levels used throughout the SOC platform.
    """

    INFO = "INFO"
    WARNING = "WARNING"
    CRITICAL = "CRITICAL"


class ThreatCategory(str, Enum):
    """
    Threat categories for attack classification.
    """

    RECONNAISSANCE = "Reconnaissance"
    SCANNING = "Scanning"
    BRUTE_FORCE = "Brute Force"
    DENIAL_OF_SERVICE = "DoS/DDoS"
    EXPLOITATION = "Exploitation"
    ANOMALOUS = "Anomalous Behavior"


@dataclass
class ThreatSignature:
    """
    Represents a threat signature with its severity and category.
    """

    alert_type: str
    severity: SeverityLevel
    category: ThreatCategory
    description: str
    base_score: int  # Base priority score (0-100)


@dataclass
class ThreatIntelligence:
    """
    Maintains a threat database and provides lookup functionality.
    """

    config: IDSConfig
    _threat_db: Dict[str, ThreatSignature] = field(default_factory=dict)

    def __post_init__(self) -> None:
        """
        Initialize the threat database with known attack patterns.

        In a real SOC, this would be loaded from external feeds or a database.
        For academic demonstration, we hardcode a representative set.
        """
        self._initialize_threat_database()

    def _initialize_threat_database(self) -> None:
        """
        Populate the threat database with known attack signatures.

        This simulates what a real threat intelligence feed would provide.
        """
        threats = [
            ThreatSignature(
                alert_type="TCP_SYN_SCAN",
                severity=SeverityLevel.WARNING,
                category=ThreatCategory.SCANNING,
                description="TCP SYN port scanning activity",
                base_score=40,
            ),
            ThreatSignature(
                alert_type="ICMP_FLOOD",
                severity=SeverityLevel.CRITICAL,
                category=ThreatCategory.DENIAL_OF_SERVICE,
                description="ICMP flood attack (ping flood)",
                base_score=80,
            ),
            ThreatSignature(
                alert_type="SSH_BRUTEFORCE",
                severity=SeverityLevel.CRITICAL,
                category=ThreatCategory.BRUTE_FORCE,
                description="SSH brute-force attack attempt",
                base_score=90,
            ),
            ThreatSignature(
                alert_type="TCP_SYN_FLOOD",
                severity=SeverityLevel.CRITICAL,
                category=ThreatCategory.DENIAL_OF_SERVICE,
                description="TCP SYN flood attack",
                base_score=95,
            ),
            ThreatSignature(
                alert_type="PORT_SWEEP",
                severity=SeverityLevel.WARNING,
                category=ThreatCategory.RECONNAISSANCE,
                description="Port sweep reconnaissance activity",
                base_score=50,
            ),
            ThreatSignature(
                alert_type="MULTITARGET_SCAN",
                severity=SeverityLevel.WARNING,
                category=ThreatCategory.RECONNAISSANCE,
                description="Multi-target network scanning",
                base_score=45,
            ),
            ThreatSignature(
                alert_type="ANOMALOUS_BEHAVIOUR",
                severity=SeverityLevel.WARNING,
                category=ThreatCategory.ANOMALOUS,
                description="Anomalous network behavior detected",
                base_score=60,
            ),
        ]

        for threat in threats:
            self._threat_db[threat.alert_type] = threat

    def get_threat_info(self, alert_type: str) -> Optional[ThreatSignature]:
        """
        Look up threat information for a given alert type.

        Returns None if the alert type is not in the threat database.
        """
        return self._threat_db.get(alert_type)

    def get_severity(self, alert_type: str) -> SeverityLevel:
        """
        Get the severity level for an alert type.

        Defaults to INFO if not found in the threat database.
        """
        threat = self.get_threat_info(alert_type)
        return threat.severity if threat else SeverityLevel.INFO

    def get_category(self, alert_type: str) -> ThreatCategory:
        """
        Get the threat category for an alert type.

        Defaults to ANOMALOUS if not found.
        """
        threat = self.get_threat_info(alert_type)
        return threat.category if threat else ThreatCategory.ANOMALOUS

    def get_base_score(self, alert_type: str) -> int:
        """
        Get the base priority score for an alert type.

        Returns 0 if not found.
        """
        threat = self.get_threat_info(alert_type)
        return threat.base_score if threat else 0

    def is_known_malicious_pattern(self, alert_type: str) -> bool:
        """
        Check if an alert type is recognized as a known malicious pattern.

        This is useful for filtering and prioritization.
        """
        return alert_type in self._threat_db

    def get_all_threats(self) -> List[ThreatSignature]:
        """
        Return all threat signatures in the database.

        Useful for reporting and dashboard display.
        """
        return list(self._threat_db.values())
