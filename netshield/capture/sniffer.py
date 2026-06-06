from __future__ import annotations

import logging
import threading
from typing import Callable, Optional

from .packet_parser import ParsedPacket, parse_packet
from ..config import get_config

logger = logging.getLogger(__name__)


class PacketSniffer:
    def __init__(
        self,
        callback: Callable[[ParsedPacket], None],
        interface: Optional[str] = None,
        bpf_filter: str = "",
    ) -> None:
        cfg = get_config()
        self._callback = callback
        self._interface = interface or cfg.network.interface
        self._bpf_filter = bpf_filter or cfg.network.bpf_filter
        self._promiscuous = cfg.network.promiscuous
        self._running = False
        self._thread: Optional[threading.Thread] = None
        self._packet_count = 0
        self._error_count = 0

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def start(self) -> None:
        if self._running:
            return
        self._running = True
        self._thread = threading.Thread(target=self._sniff_loop, daemon=True, name="netshield-sniffer")
        self._thread.start()
        logger.info(f"Sniffer started on interface '{self._interface}' filter='{self._bpf_filter}'")

    def stop(self) -> None:
        self._running = False
        logger.info(f"Sniffer stopping — captured {self._packet_count} packets ({self._error_count} parse errors)")

    @property
    def packet_count(self) -> int:
        return self._packet_count

    @property
    def is_running(self) -> bool:
        return self._running

    # ------------------------------------------------------------------
    # Internal
    # ------------------------------------------------------------------

    def _sniff_loop(self) -> None:
        try:
            from scapy.sendrecv import sniff
            sniff(
                iface=self._interface,
                filter=self._bpf_filter or None,
                prn=self._handle_packet,
                store=False,
                stop_filter=lambda _: not self._running,
                promisc=self._promiscuous,
            )
        except Exception as exc:
            logger.error(f"Sniffer loop terminated: {exc}")
            self._running = False

    def _handle_packet(self, pkt) -> None:
        parsed = parse_packet(pkt)
        if parsed is None:
            self._error_count += 1
            return
        self._packet_count += 1
        try:
            self._callback(parsed)
        except Exception as exc:
            logger.debug(f"Packet callback error: {exc}")
