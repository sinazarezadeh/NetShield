"""Tests for the packet capture and parsing layer."""
from __future__ import annotations

import time
import unittest
from unittest.mock import MagicMock, patch

from netshield.capture.packet_parser import (
    ParsedPacket, TCP_SYN, TCP_ACK, TCP_FIN, parse_packet
)


class TestParsedPacketDefaults(unittest.TestCase):
    def _make_packet(self, **kwargs):
        defaults = dict(
            timestamp=time.time(), src_ip="1.2.3.4", dst_ip="5.6.7.8",
            protocol="TCP", src_port=12345, dst_port=80, size=100,
            ttl=64, tcp_flags=0, icmp_type=-1, raw_payload_size=0,
        )
        defaults.update(kwargs)
        return ParsedPacket(**defaults)

    def test_syn_flag(self):
        pkt = self._make_packet(tcp_flags=TCP_SYN)
        self.assertTrue(pkt.tcp_flags & TCP_SYN)
        self.assertFalse(pkt.tcp_flags & TCP_ACK)

    def test_syn_ack_flags(self):
        pkt = self._make_packet(tcp_flags=TCP_SYN | TCP_ACK)
        self.assertTrue(pkt.tcp_flags & TCP_SYN)
        self.assertTrue(pkt.tcp_flags & TCP_ACK)

    def test_fin_flag(self):
        pkt = self._make_packet(tcp_flags=TCP_FIN)
        self.assertTrue(pkt.tcp_flags & TCP_FIN)


class TestParsePacketNoScapy(unittest.TestCase):
    def test_returns_none_on_non_ip(self):
        # A mock packet with neither IP nor IPv6 layer should return None
        mock_pkt = MagicMock()
        # Simulate `IP in pkt` → False, `IPv6 in pkt` → False
        mock_pkt.__contains__ = MagicMock(return_value=False)
        result = parse_packet(mock_pkt)
        self.assertIsNone(result)

    def test_returns_none_on_exception(self):
        result = parse_packet(None)
        self.assertIsNone(result)


class TestPacketSniffer(unittest.TestCase):
    def test_sniffer_not_running_initially(self):
        from netshield.capture.sniffer import PacketSniffer
        sniffer = PacketSniffer(callback=lambda p: None, interface="lo")
        self.assertFalse(sniffer.is_running)
        self.assertEqual(sniffer.packet_count, 0)


if __name__ == "__main__":
    unittest.main()
