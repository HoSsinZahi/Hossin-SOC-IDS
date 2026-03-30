"""
core.sniffer
------------
Packet capture component using Scapy.

This module is responsible for:
* Sniffing live traffic on a given interface
* Parsing basic protocol layers (Ethernet/IP/TCP/UDP/ICMP)
* Handing packets to the detection engine
"""

from __future__ import annotations

from scapy.all import sniff, Ether, IP, TCP, UDP, ICMP  # type: ignore

from .config import IDSConfig
from .detection import DetectionEngine


class PacketSniffer:
    """
    High‑level wrapper around Scapy's sniff() function.
    """

    def __init__(
        self,
        interface: str,
        detection_engine: DetectionEngine,
        config: IDSConfig,
    ) -> None:
        self.interface = interface
        self.engine = detection_engine
        self.config = config

    # --- Packet parsing helpers -------------------------------------------

    @staticmethod
    def _get_ip(packet) -> tuple[str, str]:
        if IP in packet:
            return packet[IP].src, packet[IP].dst
        return "unknown", "unknown"

    def _handle_packet(self, packet) -> None:
        """
        Callback for each captured packet.

        We extract basic protocol information and forward the packet
        to the detection engine. Heavy processing is avoided here to
        keep up with traffic (store=0 is used in sniff()).
        """

        src_ip, dst_ip = self._get_ip(packet)

        eth = packet[Ether] if Ether in packet else None
        ip = packet[IP] if IP in packet else None
        tcp = packet[TCP] if TCP in packet else None
        udp = packet[UDP] if UDP in packet else None
        icmp = packet[ICMP] if ICMP in packet else None

        self.engine.process_packet(
            packet=packet,
            eth=eth,
            ip=ip,
            tcp=tcp,
            udp=udp,
            icmp=icmp,
            src_ip=src_ip,
            dst_ip=dst_ip,
        )

    # --- Public API -------------------------------------------------------

    def start(self) -> None:
        """
        Start sniffing packets on the configured interface.

        The `store=0` option avoids storing packets in memory (better performance).
        """
        sniff(
            iface=self.interface,
            prn=self._handle_packet,
            store=0,  # IMPORTANT: do not keep packets in memory
        )

