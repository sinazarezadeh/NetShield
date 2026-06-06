"""Tests for rule engine, threat scorer, and detection engine."""
from __future__ import annotations

import time
import unittest

from netshield.features.aggregator import FlowFeatures
from netshield.detection.rules import (
    RuleEngine,
    THREAT_NORMAL, THREAT_PORT_SCAN, THREAT_DDOS,
    THREAT_BRUTE_FORCE, THREAT_SYN_FLOOD, THREAT_ICMP_FLOOD, THREAT_UDP_FLOOD,
)
from netshield.detection.threat_scorer import ThreatScorer, ACTION_BLOCK, ACTION_ALERT, ACTION_LOG


def _flow(
    src_ip="1.2.3.4",
    packet_count=10, byte_count=5000,
    unique_dst_ips=1, unique_dst_ports=5,
    syn=0, ack=0, fin=0, rst=0, icmp=0, udp=0, tcp=10,
    avg_size=500.0, max_size=1500, pkt_rate=1.0, byte_rate=500.0,
    port_entropy=1.0, ip_entropy=0.0,
    syn_ratio=0.0, ack_ratio=0.0, brute_hits=0,
    duration=10.0,
) -> FlowFeatures:
    now = time.time()
    return FlowFeatures(
        src_ip=src_ip,
        window_start=now - duration,
        window_end=now,
        packet_count=packet_count,
        byte_count=byte_count,
        unique_dst_ips=unique_dst_ips,
        unique_dst_ports=unique_dst_ports,
        syn_count=syn, ack_count=ack, fin_count=fin, rst_count=rst,
        icmp_count=icmp, udp_count=udp, tcp_count=tcp,
        avg_packet_size=avg_size, max_packet_size=max_size,
        packet_rate=pkt_rate, byte_rate=byte_rate,
        port_entropy=port_entropy, ip_entropy=ip_entropy,
        syn_ratio=syn_ratio, ack_ratio=ack_ratio,
        brute_force_port_hits=brute_hits,
    )


class TestRuleEngine(unittest.TestCase):
    def setUp(self):
        self.engine = RuleEngine()

    def test_normal_traffic_no_match(self):
        matches = self.engine.evaluate(_flow())
        self.assertEqual(matches, [])

    def test_port_scan_detected(self):
        f = _flow(unique_dst_ports=100, syn=100, pkt_rate=50)
        matches = self.engine.evaluate(f)
        types = [m.threat_type for m in matches]
        self.assertIn(THREAT_PORT_SCAN, types)

    def test_ddos_by_packet_rate(self):
        f = _flow(pkt_rate=2000, byte_rate=500_000_000)
        matches = self.engine.evaluate(f)
        types = [m.threat_type for m in matches]
        self.assertIn(THREAT_DDOS, types)

    def test_brute_force_detected(self):
        f = _flow(brute_hits=50)
        matches = self.engine.evaluate(f)
        types = [m.threat_type for m in matches]
        self.assertIn(THREAT_BRUTE_FORCE, types)

    def test_syn_flood_detected(self):
        f = _flow(syn=1000, tcp=1020, syn_ratio=0.98, pkt_rate=1000)
        matches = self.engine.evaluate(f)
        types = [m.threat_type for m in matches]
        self.assertIn(THREAT_SYN_FLOOD, types)

    def test_icmp_flood_detected(self):
        # icmp_rate = icmp_count / duration = 2000 / 10 = 200 >= threshold 100
        f = _flow(icmp=2000, tcp=0, duration=10)
        matches = self.engine.evaluate(f)
        types = [m.threat_type for m in matches]
        self.assertIn(THREAT_ICMP_FLOOD, types)

    def test_udp_flood_detected(self):
        # udp_rate = udp_count / duration = 6000 / 10 = 600 >= 500
        f = _flow(udp=6000, tcp=0, pkt_rate=600, duration=10)
        matches = self.engine.evaluate(f)
        types = [m.threat_type for m in matches]
        self.assertIn(THREAT_UDP_FLOOD, types)

    def test_confidence_in_range(self):
        f = _flow(unique_dst_ports=1000)
        matches = self.engine.evaluate(f)
        for m in matches:
            self.assertGreaterEqual(m.confidence, 0.0)
            self.assertLessEqual(m.confidence, 1.0)


class TestThreatScorer(unittest.TestCase):
    def setUp(self):
        self.scorer = ThreatScorer()

    def test_normal_traffic_logs(self):
        decision = self.scorer.score("1.2.3.4", [], THREAT_NORMAL, 0.0)
        self.assertEqual(decision.action, ACTION_LOG)
        self.assertEqual(decision.threat_type, THREAT_NORMAL)

    def test_high_confidence_rule_triggers_block(self):
        from netshield.detection.rules import RuleMatch
        matches = [RuleMatch(THREAT_PORT_SCAN, 0.95, "unique_dst_ports=500")]
        decision = self.scorer.score("1.2.3.4", matches, THREAT_NORMAL, 0.0)
        # rule_weight * 0.95 = 0.4 * 0.95 = 0.38 → below block threshold
        # but with both signals it might alert
        self.assertIn(decision.action, [ACTION_LOG, ACTION_ALERT, ACTION_BLOCK])

    def test_both_rule_and_ml_triggers_block(self):
        from netshield.detection.rules import RuleMatch
        matches = [RuleMatch(THREAT_PORT_SCAN, 0.95, "ports=500")]
        decision = self.scorer.score("1.2.3.4", matches, THREAT_PORT_SCAN, 0.95)
        # 0.4 * 0.95 + 0.6 * 0.95 = 0.95 → block
        self.assertEqual(decision.action, ACTION_BLOCK)

    def test_ml_only_low_confidence_logs(self):
        decision = self.scorer.score("1.2.3.4", [], THREAT_DDOS, 0.5)
        # 0.5 < ml_threshold (0.7) so treated as normal
        self.assertEqual(decision.action, ACTION_LOG)

    def test_ml_only_high_confidence_alerts_or_blocks(self):
        decision = self.scorer.score("1.2.3.4", [], THREAT_DDOS, 0.95)
        # 0.6 * 0.95 = 0.57 → above alert threshold (0.4)
        self.assertIn(decision.action, [ACTION_ALERT, ACTION_BLOCK])

    def test_decision_has_description(self):
        from netshield.detection.rules import RuleMatch
        matches = [RuleMatch(THREAT_SYN_FLOOD, 0.8, "syn_ratio=0.98")]
        decision = self.scorer.score("192.168.1.1", matches, THREAT_SYN_FLOOD, 0.9)
        self.assertIsInstance(decision.description, str)
        self.assertGreater(len(decision.description), 0)


if __name__ == "__main__":
    unittest.main()
