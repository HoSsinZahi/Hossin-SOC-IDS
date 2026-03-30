"""
core.detection
--------------
Signature‑based and behavioural detection engine for the IDS.

Implemented behaviours:
* TCP SYN port scan detection
* ICMP flood detection
* SSH brute‑force (many connections to port 22)
* TCP SYN flood behaviour
* Port sweep detection (many ports on the same target)
* Rapid multi‑target scans (many different IPs)
* Simple anomaly‑style behavioural detector (packet rate per IP)
"""

from __future__ import annotations

import time
from collections import defaultdict, deque
from dataclasses import dataclass
from typing import Deque, Dict

from .config import IDSConfig
from .correlation import CorrelationEngine
from .firewall import FirewallSimulator
from .forensic import ForensicLogger
from .logger import IDSLogger
from .prioritizer import AlertPrioritizer
from .reporter import PcapRecorder
from .stats import IDSStats
from .threat_intel import ThreatIntelligence
from .threat_intel import SeverityLevel


@dataclass
class DetectionEngine:
    """
    Stateless wrapper around several stateful detection routines.

    Each routine keeps its own per‑source or per‑destination sliding windows
    to decide when to raise an alert. Extended with SOC components:
    - Threat intelligence for severity assignment
    - Event correlation for campaign detection
    - Alert prioritization
    - Forensic logging
    """

    config: IDSConfig
    logger: IDSLogger
    stats: IDSStats
    firewall: FirewallSimulator
    pcap_recorder: PcapRecorder
    threat_intel: ThreatIntelligence
    correlation_engine: CorrelationEngine
    prioritizer: AlertPrioritizer
    forensic_logger: ForensicLogger

    def __post_init__(self) -> None:
        # Sliding windows: for each IP we keep a deque of timestamps.
        self._syn_timestamps_by_src: Dict[str, Deque[float]] = defaultdict(deque)
        self._icmp_timestamps_by_src: Dict[str, Deque[float]] = defaultdict(deque)
        self._ssh_timestamps_by_src: Dict[str, Deque[float]] = defaultdict(deque)
        self._syn_timestamps_by_dst: Dict[str, Deque[float]] = defaultdict(deque)

        # For port sweep and multi‑target scans
        self._ports_by_src: Dict[str, Deque[tuple[float, int]]] = defaultdict(deque)
        self._targets_by_src: Dict[str, Deque[tuple[float, str]]] = defaultdict(deque)

        # Behavioural anomaly detector: packet rate per IP
        self._packets_by_src: Dict[str, Deque[float]] = defaultdict(deque)

    # --- Public entry point -----------------------------------------------

    def process_packet(
        self,
        packet,
        eth,
        ip,
        tcp,
        udp,
        icmp,
        src_ip: str,
        dst_ip: str,
    ) -> None:
        """
        Main entry point called by the sniffer for each packet.
        We dispatch to dedicated detection routines based on the protocol.
        """
        now = time.time()

        # First, simulate firewall: drop packets from blocked IPs
        if self.firewall.is_blocked(src_ip):
            return

        # Behavioural / anomaly‑style detector runs for all packets
        self._detect_behavioral_anomaly(src_ip, now)

        if tcp is not None:
            self._detect_syn_scan(packet, src_ip, dst_ip, tcp, now)
            self._detect_ssh_bruteforce(packet, src_ip, dst_ip, tcp, now)
            self._detect_syn_flood(packet, src_ip, dst_ip, tcp, now)
            self._detect_port_sweep(packet, src_ip, dst_ip, tcp, now)
            self._detect_multitarget_scan(packet, src_ip, dst_ip, tcp, now)

        if icmp is not None:
            self._detect_icmp_flood(packet, src_ip, dst_ip, icmp, now)

    # --- Generic helpers --------------------------------------------------

    def _cleanup_window(self, dq: Deque[float], window_seconds: int, now: float) -> None:
        """
        Remove timestamps that are older than `window_seconds` from `dq`.

        This implements a simple sliding time window and keeps memory bounded.
        """
        while dq and now - dq[0] > window_seconds:
            dq.popleft()

    @staticmethod
    def _is_syn_flag(tcp) -> bool:
        """
        Return True if the TCP segment is a pure SYN (no ACK bit).

        This is the typical first packet of a TCP handshake and is what
        most scanners send aggressively.
        """
        flags = int(tcp.flags)
        is_syn_set = bool(flags & 0x02)  # SYN bit
        is_ack_set = bool(flags & 0x10)  # ACK bit
        return is_syn_set and not is_ack_set

    def _raise_alert_and_record(
        self,
        alert_type: str,
        packet,
        src_ip: str,
        dst_ip: str,
        details: str,
        auto_block: bool = False,
        src_port: int = None,
        dst_port: int = None,
        protocol: str = "unknown",
        packet_size: int = None,
        tcp_flags: str = None,
        icmp_type: int = None,
    ) -> None:
        """
        Central helper to:
        * get severity from threat intelligence
        * log alert
        * update statistics with severity
        * record packet to PCAP
        * register with correlation engine
        * prioritize alert
        * log forensic event
        * optionally block the attacker IP
        """
        import time

        timestamp = time.time()
        severity = self.threat_intel.get_severity(alert_type)
        severity_str = severity.value

        # Log alert
        self.logger.alert(alert_type, src_ip, dst_ip, details)

        # Update statistics with severity
        self.stats.register_alert(
            alert_type, src_ip, dst_ip, details, severity=severity_str, timestamp=timestamp
        )

        # Record packet to PCAP
        if packet is not None:
            self.pcap_recorder.record(packet)

        # Register with correlation engine
        correlated = self.correlation_engine.register_alert(
            alert_type, src_ip, dst_ip, timestamp=timestamp
        )

        # Prioritize alert
        self.prioritizer.score_alert(
            alert_type, src_ip, dst_ip, details, timestamp=timestamp
        )

        # Log forensic event
        self.forensic_logger.log_event(
            alert_type=alert_type,
            src_ip=src_ip,
            dst_ip=dst_ip,
            protocol=protocol,
            src_port=src_port,
            dst_port=dst_port,
            packet_size=packet_size,
            tcp_flags=tcp_flags,
            icmp_type=icmp_type,
            details=details,
            timestamp=timestamp,
        )

        # Block IP if configured
        if auto_block and self.config.AUTO_BLOCK_ENABLED:
            self.firewall.block_ip(src_ip, f"{alert_type}: {details}")

    # --- Behavioural anomaly detection -----------------------------------

    def _detect_behavioral_anomaly(self, src_ip: str, now: float) -> None:
        dq = self._packets_by_src[src_ip]
        dq.append(now)
        self._cleanup_window(dq, self.config.BEHAV_TIME_WINDOW, now)

        if len(dq) >= self.config.BEHAV_PACKET_RATE_THRESHOLD:
            # Simple idea: if an IP sends an abnormally high number of packets
            # in a short window, we treat it as anomalous behaviour.
            details = (
                f"Packets in {self.config.BEHAV_TIME_WINDOW}s: {len(dq)} "
                f"(threshold={self.config.BEHAV_PACKET_RATE_THRESHOLD})"
            )
            self._raise_alert_and_record(
                "ANOMALOUS_BEHAVIOUR",
                packet=None,
                src_ip=src_ip,
                dst_ip="-",
                details=details,
                auto_block=True,
                protocol="mixed",
            )
            dq.clear()

    # 1. TCP SYN scan detection --------------------------------------------

    def _detect_syn_scan(self, packet, src_ip: str, dst_ip: str, tcp, now: float) -> None:
        if not self._is_syn_flag(tcp):
            return

        dq = self._syn_timestamps_by_src[src_ip]
        dq.append(now)
        self._cleanup_window(dq, self.config.SCAN_TIME_WINDOW, now)

        if len(dq) >= self.config.SYN_SCAN_THRESHOLD:
            details = (
                f"SYN packets in {self.config.SCAN_TIME_WINDOW}s: {len(dq)} "
                f"(threshold={self.config.SYN_SCAN_THRESHOLD})"
            )
            self._raise_alert_and_record(
                "🔥 [HOSSIN-SCAN] DETECTED",
                packet,
                src_ip,
                dst_ip,
                f"HOSSIN SECURITY: Scan de ports détecté via {len(dq)} paquets SYN",
                auto_block=True,
                src_port=int(tcp.sport) if hasattr(tcp, "sport") else None,
                dst_port=int(tcp.dport) if hasattr(tcp, "dport") else None,
                protocol="TCP",
                packet_size=len(packet) if packet else None,
                tcp_flags="SYN",
            )
            dq.clear()

    # 2. ICMP flood detection ----------------------------------------------

    def _detect_icmp_flood(self, packet, src_ip: str, dst_ip: str, icmp, now: float) -> None:
        # We are mainly interested in echo‑request (ping) packets.
        icmp_type_val = getattr(icmp, "type", None)
        if icmp_type_val != 8:  # 8 == echo‑request
            return

        dq = self._icmp_timestamps_by_src[src_ip]
        dq.append(now)
        self._cleanup_window(dq, self.config.ICMP_TIME_WINDOW, now)

        if len(dq) >= self.config.ICMP_FLOOD_THRESHOLD:
            details = (
                f"ICMP echo‑requests in {self.config.ICMP_TIME_WINDOW}s: {len(dq)} "
                f"(threshold={self.config.ICMP_FLOOD_THRESHOLD})"
            )
           
            self._raise_alert_and_record(
                "🚨 [HOSSIN-IDS] ATTACK",  # هـنا السمية لي غاتطلع فـ لـكادر لـحمر
                packet,
                src_ip,
                dst_ip,
                f"ALERT HOSSIN: ICMP Flood détecté ({len(dq)} paquets)", # هاد لـكـتيبة لي غاتبان لـتـحت
                auto_block=True,
                protocol="ICMP",
                packet_size=len(packet) if packet else None,
                icmp_type=int(icmp_type_val),
            )
            dq.clear()

    # 3. SSH brute‑force detection -----------------------------------------

    def _detect_ssh_bruteforce(self, packet, src_ip: str, dst_ip: str, tcp, now: float) -> None:
        """
        Detect repeated connection attempts to TCP port 22.

        We approximate "attempt" as a SYN packet directed at port 22.
        Tracking the full authentication result (success/failure) would
        require correlation with host logs, which is out of scope here.
        """
        if tcp.dport != 22:
            return

        if not self._is_syn_flag(tcp):
            return

        dq = self._ssh_timestamps_by_src[src_ip]
        dq.append(now)
        self._cleanup_window(dq, self.config.SSH_TIME_WINDOW, now)

        if len(dq) >= self.config.SSH_BRUTEFORCE_THRESHOLD:
            details = (
                f"SSH connection attempts to port 22 in "
                f"{self.config.SSH_TIME_WINDOW}s: {len(dq)} "
                f"(threshold={self.config.SSH_BRUTEFORCE_THRESHOLD})"
            )
            # Ensure SSH brute-force is treated as CRITICAL by threat intel
            try:
                sig = self.threat_intel.get_threat_info("SSH_BRUTEFORCE")
                if sig:
                    sig.severity = SeverityLevel.CRITICAL
            except Exception:
                # Best-effort: do not fail detection if threat intel modification fails
                pass

            self._raise_alert_and_record(
                "SSH_BRUTEFORCE",
                packet,
                src_ip,
                dst_ip,
                details,
                auto_block=True,
                src_port=int(tcp.sport) if hasattr(tcp, "sport") else None,
                dst_port=22,
                protocol="TCP",
                packet_size=len(packet) if packet else None,
                tcp_flags="SYN",
            )
            dq.clear()

    # 4. SYN flood detection -----------------------------------------------

    def _detect_syn_flood(self, packet, src_ip: str, dst_ip: str, tcp, now: float) -> None:
        """
        Detect a SYN flood against a single victim.

        Here we count SYN packets by destination IP. If a server receives more
        than SYN_FLOOD_THRESHOLD SYN packets in SYN_FLOOD_TIME_WINDOW seconds
        we treat it as a flood.
        """
        if not self._is_syn_flag(tcp):
            return

        dq = self._syn_timestamps_by_dst[dst_ip]
        dq.append(now)
        self._cleanup_window(dq, self.config.SYN_FLOOD_TIME_WINDOW, now)

        if len(dq) >= self.config.SYN_FLOOD_THRESHOLD:
            details = (
                f"SYN packets to {dst_ip} in {self.config.SYN_FLOOD_TIME_WINDOW}s: {len(dq)} "
                f"(threshold={self.config.SYN_FLOOD_THRESHOLD})"
            )
            self._raise_alert_and_record(
                "TCP_SYN_FLOOD",
                packet,
                src_ip,
                dst_ip,
                details,
                auto_block=True,
                src_port=int(tcp.sport) if hasattr(tcp, "sport") else None,
                dst_port=int(tcp.dport) if hasattr(tcp, "dport") else None,
                protocol="TCP",
                packet_size=len(packet) if packet else None,
                tcp_flags="SYN",
            )
            dq.clear()

    # 5. Port sweep detection ----------------------------------------------

    def _detect_port_sweep(self, packet, src_ip: str, dst_ip: str, tcp, now: float) -> None:
        """
        Detect a single attacker probing many different ports on the same
        or multiple targets within a short time window.
        """
        if not self._is_syn_flag(tcp):
            return

        dq = self._ports_by_src[src_ip]
        dq.append((now, int(tcp.dport)))

        # Clean up items outside the time window
        while dq and now - dq[0][0] > self.config.PORT_SWEEP_TIME_WINDOW:
            dq.popleft()

        unique_ports = {port for _, port in dq}

        if len(unique_ports) >= self.config.PORT_SWEEP_UNIQUE_PORTS:
            details = (
                f"Unique destination ports in {self.config.PORT_SWEEP_TIME_WINDOW}s: "
                f"{len(unique_ports)} (threshold={self.config.PORT_SWEEP_UNIQUE_PORTS})"
            )
            self._raise_alert_and_record(
                "PORT_SWEEP",
                packet,
                src_ip,
                dst_ip,
                details,
                auto_block=True,
                src_port=int(tcp.sport) if hasattr(tcp, "sport") else None,
                dst_port=int(tcp.dport) if hasattr(tcp, "dport") else None,
                protocol="TCP",
                packet_size=len(packet) if packet else None,
                tcp_flags="SYN",
            )
            dq.clear()

    # 6. Multi‑target scan detection ---------------------------------------

    def _detect_multitarget_scan(self, packet, src_ip: str, dst_ip: str, tcp, now: float) -> None:
        """
        Detect an attacker probing many different hosts in the network.
        """
        if not self._is_syn_flag(tcp):
            return

        dq = self._targets_by_src[src_ip]
        dq.append((now, dst_ip))

        while dq and now - dq[0][0] > self.config.MULTITARGET_TIME_WINDOW:
            dq.popleft()

        unique_targets = {target for _, target in dq}

        if len(unique_targets) >= self.config.MULTITARGET_UNIQUE_IPS:
            details = (
                f"Unique destination IPs in {self.config.MULTITARGET_TIME_WINDOW}s: "
                f"{len(unique_targets)} (threshold={self.config.MULTITARGET_UNIQUE_IPS})"
            )
            self._raise_alert_and_record(
                "MULTITARGET_SCAN",
                packet,
                src_ip,
                dst_ip,
                details,
                auto_block=True,
                src_port=int(tcp.sport) if hasattr(tcp, "sport") else None,
                dst_port=int(tcp.dport) if hasattr(tcp, "dport") else None,
                protocol="TCP",
                packet_size=len(packet) if packet else None,
                tcp_flags="SYN",
            )
            dq.clear()

