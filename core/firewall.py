"""
core.firewall
-------------
Very small "firewall" simulation used by the IDS.

When an IP address triggers serious alerts it is added to a blacklist.
Packets from blacklisted IPs are ignored by the detection engine.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Dict

from .config import IDSConfig
from .logger import IDSLogger


@dataclass
class FirewallSimulator:
    """
    Simple in‑memory blacklist with logging.
    """

    config: IDSConfig
    logger: IDSLogger
    blocked_ips: Dict[str, Dict] = field(default_factory=dict)

    def is_blocked(self, ip: str) -> bool:
        """
        Return True if the IP is already blacklisted.
        """
        return ip in self.blocked_ips

    def block_ip(self, ip: str, reason: str) -> None:
        """
        Add an IP to the blacklist (idempotent).
        """
        if ip in self.blocked_ips:
            return

        self.blocked_ips[ip] = {
            "reason": reason,
            "time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        }

        self.logger.alert("IP_BLOCKED", ip, "-", reason)

