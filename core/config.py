"""
core.config
-----------
Central configuration for the IDS platform.

For an academic project this is kept in a Python module so that all
thresholds and options are visible and documented in one place.
"""

from dataclasses import dataclass
from pathlib import Path


@dataclass
class IDSConfig:
    """
    Configuration object used by all components.
    """

    # === Network / interface =============================================
    # Interface on the IDS that is connected to the internal lab network.
    # Adjust this for your Debian VM (e.g. "eth1", "enp0s8", "ens33", ...).
    MONITOR_INTERFACE: str = "eth1"

    # === Signature‑based detection thresholds ============================
    # TCP SYN port scan (single source host scanning ports on targets)
    SYN_SCAN_THRESHOLD: int = 20
    SCAN_TIME_WINDOW: int = 5  # seconds

    # ICMP flood (ping flood) thresholds
    ICMP_FLOOD_THRESHOLD: int = 30
    ICMP_TIME_WINDOW: int = 5  # seconds

    # SSH brute‑force (many connection attempts to port 22)
    SSH_BRUTEFORCE_THRESHOLD: int = 10
    SSH_TIME_WINDOW: int = 60  # seconds

    # SYN flood (many SYN packets towards a single victim)
    SYN_FLOOD_THRESHOLD: int = 100
    SYN_FLOOD_TIME_WINDOW: int = 5  # seconds

    # Port sweep (one attacker probing many different ports)
    PORT_SWEEP_UNIQUE_PORTS: int = 15
    PORT_SWEEP_TIME_WINDOW: int = 10  # seconds

    # Multi‑target scan (same attacker touching many different IPs quickly)
    MULTITARGET_UNIQUE_IPS: int = 20
    MULTITARGET_TIME_WINDOW: int = 20  # seconds

    # === Behavioural / anomaly‑style thresholds ==========================
    # Simple "AI‑style" anomaly detector: if an IP sends more than this
    # many packets in BEHAV_TIME_WINDOW seconds we treat it as abnormal.
    BEHAV_PACKET_RATE_THRESHOLD: int = 200
    BEHAV_TIME_WINDOW: int = 10  # seconds

    # Automatically block IPs that trigger serious alerts.
    AUTO_BLOCK_ENABLED: bool = True

    # === Paths / logging ==================================================
    PROJECT_ROOT: Path = Path(__file__).resolve().parents[1]

    LOG_DIR: Path = PROJECT_ROOT / "logs"
    ALERT_LOG_FILE: Path = LOG_DIR / "alerts.log"
    CAPTURE_DIR: Path = LOG_DIR / "captures"
    FORENSIC_DIR: Path = LOG_DIR / "forensic"

    REPORT_DIR: Path = PROJECT_ROOT / "reports"

    # Enable/disable coloured console output (useful if redirecting to file).
    COLOR_OUTPUT: bool = True

    # Flask dashboard options
    DASHBOARD_HOST: str = "127.0.0.1"
    DASHBOARD_PORT: int = 5000

    # === SOC / Correlation settings =======================================
    # Correlation window for detecting attack campaigns (seconds)
    CORRELATION_WINDOW: int = 300  # 5 minutes

    # Priority queue maximum size
    PRIORITY_QUEUE_MAX_SIZE: int = 1000

    def __post_init__(self) -> None:
        # Ensure required directories exist
        self.LOG_DIR.mkdir(parents=True, exist_ok=True)
        self.CAPTURE_DIR.mkdir(parents=True, exist_ok=True)
        self.FORENSIC_DIR.mkdir(parents=True, exist_ok=True)
        self.REPORT_DIR.mkdir(parents=True, exist_ok=True)

