"""Tests for feature extraction and traffic aggregation."""
from __future__ import annotations

import time
import unittest

from netshield.capture.packet_parser import ParsedPacket, TCP_SYN, TCP_ACK
from netshield.features.extractor import FeatureExtractor
from netshield.features.aggregator import TrafficAggregator, FEATURE_DIM


def _make_parsed(
    src="1.2.3.4", dst="5.6.7.8", protocol="TCP",
    src_port=1234, dst_port=80, size=100, ttl=64,
    tcp_flags=0, icmp_type=-1, payload=0,
) -> ParsedPacket:
    return ParsedPacket(
        timestamp=time.time(),
        src_ip=src, dst_ip=dst, protocol=protocol,
        src_port=src_port, dst_port=dst_port, size=size, ttl=ttl,
        tcp_flags=tcp_flags, icmp_type=icmp_type, raw_payload_size=payload,
    )


class TestFeatureExtractor(unittest.TestCase):
    def setUp(self):
        self.extractor = FeatureExtractor()

    def test_tcp_syn_flag(self):
        pkt = _make_parsed(tcp_flags=TCP_SYN)
        feat = self.extractor.extract(pkt)
        self.assertTrue(feat.is_syn)
        self.assertFalse(feat.is_ack)
        self.assertEqual(feat.protocol, "TCP")

    def test_tcp_syn_ack(self):
        pkt = _make_parsed(tcp_flags=TCP_SYN | TCP_ACK)
        feat = self.extractor.extract(pkt)
        self.assertTrue(feat.is_syn)
        self.assertTrue(feat.is_ack)

    def test_icmp_packet(self):
        pkt = _make_parsed(protocol="ICMP", icmp_type=8, tcp_flags=0)
        feat = self.extractor.extract(pkt)
        self.assertTrue(feat.is_icmp)
        self.assertEqual(feat.icmp_type, 8)

    def test_udp_packet(self):
        pkt = _make_parsed(protocol="UDP", src_port=5353, dst_port=5353)
        feat = self.extractor.extract(pkt)
        self.assertEqual(feat.protocol, "UDP")
        self.assertFalse(feat.is_syn)


class TestTrafficAggregator(unittest.TestCase):
    def test_no_flow_before_window_expires(self):
        agg = TrafficAggregator(window_size=10.0)
        extractor = FeatureExtractor()
        pkt = _make_parsed()
        feat = extractor.extract(pkt)
        result = agg.add_packet(feat)
        self.assertIsNone(result)

    def test_flow_emitted_when_window_expires(self):
        agg = TrafficAggregator(window_size=1.0)
        extractor = FeatureExtractor()

        # First packet opens the window
        pkt1 = _make_parsed()
        feat1 = extractor.extract(pkt1)
        agg.add_packet(feat1)

        # Second packet arriving after window_size triggers a flush
        pkt2 = _make_parsed()
        pkt2 = ParsedPacket(
            timestamp=pkt1.timestamp + 2.0,
            src_ip=pkt1.src_ip, dst_ip=pkt1.dst_ip,
            protocol=pkt1.protocol, src_port=pkt1.src_port,
            dst_port=pkt1.dst_port, size=pkt1.size, ttl=pkt1.ttl,
            tcp_flags=pkt1.tcp_flags, icmp_type=pkt1.icmp_type,
            raw_payload_size=0,
        )
        feat2 = extractor.extract(pkt2)
        flow = agg.add_packet(feat2)
        self.assertIsNotNone(flow)
        self.assertEqual(flow.src_ip, pkt1.src_ip)

    def test_feature_vector_length(self):
        agg = TrafficAggregator(window_size=1.0)
        extractor = FeatureExtractor()
        pkt = _make_parsed()
        feat = extractor.extract(pkt)
        agg.add_packet(feat)
        flows = agg.flush_all()
        self.assertEqual(len(flows), 1)
        self.assertEqual(len(flows[0].to_vector()), FEATURE_DIM)

    def test_syn_ratio_calculation(self):
        agg = TrafficAggregator(window_size=60.0)
        extractor = FeatureExtractor()
        base_ts = time.time()
        # 4 SYN packets + 1 ACK-only
        for i in range(4):
            pkt = ParsedPacket(
                timestamp=base_ts + i * 0.1,
                src_ip="10.0.0.1", dst_ip="10.0.0.2",
                protocol="TCP", src_port=1234 + i, dst_port=80,
                size=60, ttl=64, tcp_flags=TCP_SYN, icmp_type=-1, raw_payload_size=0,
            )
            agg.add_packet(extractor.extract(pkt))
        pkt_ack = ParsedPacket(
            timestamp=base_ts + 0.5,
            src_ip="10.0.0.1", dst_ip="10.0.0.2",
            protocol="TCP", src_port=9999, dst_port=80,
            size=60, ttl=64, tcp_flags=TCP_ACK, icmp_type=-1, raw_payload_size=0,
        )
        agg.add_packet(extractor.extract(pkt_ack))
        flows = agg.flush_all()
        self.assertEqual(len(flows), 1)
        flow = flows[0]
        self.assertEqual(flow.syn_count, 4)
        self.assertEqual(flow.tcp_count, 5)
        self.assertAlmostEqual(flow.syn_ratio, 4 / 5, places=5)

    def test_flush_all_clears_windows(self):
        agg = TrafficAggregator(window_size=60.0)
        extractor = FeatureExtractor()
        agg.add_packet(extractor.extract(_make_parsed()))
        first_flush = agg.flush_all()
        second_flush = agg.flush_all()
        self.assertEqual(len(first_flush), 1)
        self.assertEqual(len(second_flush), 0)


if __name__ == "__main__":
    unittest.main()
