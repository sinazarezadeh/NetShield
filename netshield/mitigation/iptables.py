from __future__ import annotations

import logging
import subprocess
from typing import List

logger = logging.getLogger(__name__)

_CHAIN = "NETSHIELD"


class IPTablesController:
    """Manages a dedicated iptables chain for NetShield block rules."""

    def __init__(self, dry_run: bool = False) -> None:
        self._dry_run = dry_run
        self._initialized = False

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------

    def initialize(self) -> None:
        """Create the NETSHIELD chain and hook it into INPUT (idempotent)."""
        if self._initialized:
            return
        # Create chain — ignore if it already exists
        self._run(["iptables", "-N", _CHAIN], ignore_errors=True)
        # Jump to chain from INPUT — ignore if rule already exists
        already_hooked = self._run(
            ["iptables", "-C", "INPUT", "-j", _CHAIN], ignore_errors=True
        )
        if not already_hooked:
            self._run(["iptables", "-I", "INPUT", "1", "-j", _CHAIN])
        self._initialized = True
        logger.info(f"iptables chain '{_CHAIN}' ready (dry_run={self._dry_run})")

    def teardown(self) -> None:
        """Remove the NETSHIELD chain and all its rules."""
        self._run(["iptables", "-D", "INPUT", "-j", _CHAIN], ignore_errors=True)
        self._run(["iptables", "-F", _CHAIN], ignore_errors=True)
        self._run(["iptables", "-X", _CHAIN], ignore_errors=True)
        self._initialized = False
        logger.info(f"iptables chain '{_CHAIN}' removed")

    # ------------------------------------------------------------------
    # Block / Unblock
    # ------------------------------------------------------------------

    def block_ip(self, ip: str) -> bool:
        self.initialize()
        if self._run(["iptables", "-C", _CHAIN, "-s", ip, "-j", "DROP"], ignore_errors=True):
            return True  # already blocked
        result = self._run(["iptables", "-A", _CHAIN, "-s", ip, "-j", "DROP"])
        if result:
            logger.info(f"iptables: blocked {ip}")
        return result

    def unblock_ip(self, ip: str) -> bool:
        result = self._run(
            ["iptables", "-D", _CHAIN, "-s", ip, "-j", "DROP"], ignore_errors=True
        )
        if result:
            logger.info(f"iptables: unblocked {ip}")
        return result

    def flush_chain(self) -> None:
        self._run(["iptables", "-F", _CHAIN], ignore_errors=True)
        logger.info(f"iptables chain '{_CHAIN}' flushed")

    # ------------------------------------------------------------------
    # Inspection
    # ------------------------------------------------------------------

    def list_blocked(self) -> List[str]:
        try:
            out = subprocess.check_output(
                ["iptables", "-n", "-L", _CHAIN, "--line-numbers"],
                stderr=subprocess.DEVNULL,
                text=True,
            )
        except Exception:
            return []
        ips: List[str] = []
        for line in out.splitlines():
            parts = line.split()
            # Line format: num DROP all -- src dst ...
            if len(parts) >= 5 and parts[1] == "DROP":
                ips.append(parts[4])
        return ips

    # ------------------------------------------------------------------
    # Internal
    # ------------------------------------------------------------------

    def _run(self, cmd: List[str], ignore_errors: bool = False) -> bool:
        if self._dry_run:
            logger.debug(f"[DRY-RUN] {' '.join(cmd)}")
            return True
        try:
            subprocess.run(cmd, check=True, capture_output=True)
            return True
        except subprocess.CalledProcessError as exc:
            if not ignore_errors:
                stderr = exc.stderr.decode(errors="replace").strip()
                logger.error(f"iptables error running {cmd}: {stderr}")
            return False
