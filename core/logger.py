"""
core.logger
-----------
Logging and coloured console output for the IDS.
"""

import logging
import sys
from datetime import datetime
from typing import Optional

from .config import IDSConfig


class IDSLogger:
    """
    Wraps Python's logging module and adds coloured console output
    tailored for intrusion detection alerts.
    """

    COLOR_RESET = "\033[0m"
    COLOR_RED = "\033[91m"
    COLOR_YELLOW = "\033[93m"
    COLOR_GREEN = "\033[92m"
    COLOR_CYAN = "\033[96m"

    def __init__(self, config: IDSConfig) -> None:
        self.config = config
        self._logger = logging.getLogger("IDS")
        self._logger.setLevel(logging.INFO)

        # File handler for persistent log file
        file_handler = logging.FileHandler(config.ALERT_LOG_FILE, encoding="utf-8")
        file_formatter = logging.Formatter(
            "%(asctime)s [%(levelname)s] %(message)s", datefmt="%Y-%m-%d %H:%M:%S"
        )
        file_handler.setFormatter(file_formatter)
        self._logger.addHandler(file_handler)

        # Stream handler for console output (simple formatting)
        stream_handler = logging.StreamHandler(sys.stdout)
        stream_formatter = logging.Formatter("%(message)s")
        stream_handler.setFormatter(stream_formatter)
        self._logger.addHandler(stream_handler)

    # --- Internal helpers -------------------------------------------------

    def _fmt_console(
        self, level: str, msg: str, color: Optional[str] = None
    ) -> str:
        timestamp = datetime.now().strftime("%H:%M:%S")
        base = f"[{timestamp}] [{level}] {msg}"
        if self.config.COLOR_OUTPUT and color:
            return f"{color}{base}{self.COLOR_RESET}"
        return base

    # --- Public logging methods -------------------------------------------

    def console_info(self, msg: str) -> None:
        """
        Informational console message (green).
        """
        console_msg = self._fmt_console("INFO", msg, self.COLOR_GREEN)
        self._logger.info(msg)  # persistent
        print(console_msg)

    def alert(self, alert_type: str, src: str, dst: str, details: str = "") -> None:
        """
        Emit a security alert to console (red) and file.

        Log format is consistent to ease parsing and demonstration:
        [TIME] [ALERT_TYPE] SRC -> DST DETAILS
        """
        body = f"[{alert_type}] {src} -> {dst}"
        if details:
            body += f" | {details}"

        # Log to file with level WARNING
        self._logger.warning(body)

        # Coloured console output
        console_msg = self._fmt_console(alert_type, f"{src} -> {dst} {details}", self.COLOR_RED)
        print(console_msg)

