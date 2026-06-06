from __future__ import annotations

from dataclasses import dataclass
from typing import List

from ..features.aggregator import FlowFeatures
from ..config import get_config

THREAT_NORMAL = "normal"
THREAT_PORT_SCAN = "port_scan"
THREAT_DDOS = "ddos"
THREAT_BRUTE_FORCE = "brute_force"
THREAT_SYN_FLOOD = "syn_flood"
THREAT_ICMP_FLOOD = "icmp_flood"
THREAT_UDP_FLOOD = "udp_flood"

ALL_THREATS: List[str] = [
    THREAT_NORMAL,
    THREAT_PORT_SCAN,
    THREAT_DDOS,
    THREAT_BRUTE_FORCE,
    THREAT_SYN_FLOOD,
    THREAT_ICMP_FLOOD,
    THREAT_UDP_FLOOD,
]


@dataclass
class RuleMatch:
    threat_type: str
    confidence: float
    description: str


class RuleEngine:
    def __init__(self) -> None:
        self._t = get_config().thresholds

    def evaluate(self, flow: FlowFeatures) -> List[RuleMatch]:
        matches: List[RuleMatch] = []
        t = self._t
        duration = max(flow.window_end - flow.window_start, 1e-3)

        # ── Port scan ────────────────────────────────────────────────
        if flow.unique_dst_ports >= t.port_scan_unique_ports:
            conf = min(1.0, flow.unique_dst_ports / (t.port_scan_unique_ports * 2))
            matches.append(RuleMatch(
                THREAT_PORT_SCAN, conf,
                f"unique_dst_ports={flow.unique_dst_ports}"
            ))

        # ── Volumetric DDoS ──────────────────────────────────────────
        if flow.packet_rate >= t.ddos_packet_rate or flow.byte_rate >= t.ddos_byte_rate:
            pkt_conf = min(1.0, flow.packet_rate / (t.ddos_packet_rate * 2))
            byte_conf = min(1.0, flow.byte_rate / (t.ddos_byte_rate * 2))
            conf = max(pkt_conf, byte_conf)
            matches.append(RuleMatch(
                THREAT_DDOS, conf,
                f"pkt_rate={flow.packet_rate:.0f}/s byte_rate={flow.byte_rate:.0f}B/s"
            ))

        # ── Brute force ──────────────────────────────────────────────
        if flow.brute_force_port_hits >= t.brute_force_attempts:
            conf = min(1.0, flow.brute_force_port_hits / (t.brute_force_attempts * 3))
            matches.append(RuleMatch(
                THREAT_BRUTE_FORCE, conf,
                f"auth_port_hits={flow.brute_force_port_hits}"
            ))

        # ── SYN flood ────────────────────────────────────────────────
        if flow.syn_ratio >= t.syn_flood_ratio and flow.packet_rate >= t.syn_flood_rate:
            conf = min(1.0, flow.packet_rate / (t.syn_flood_rate * 2)) * flow.syn_ratio
            matches.append(RuleMatch(
                THREAT_SYN_FLOOD, conf,
                f"syn_ratio={flow.syn_ratio:.2f} pkt_rate={flow.packet_rate:.0f}/s"
            ))

        # ── ICMP flood ───────────────────────────────────────────────
        icmp_rate = flow.icmp_count / duration
        if icmp_rate >= t.icmp_flood_rate:
            conf = min(1.0, icmp_rate / (t.icmp_flood_rate * 2))
            matches.append(RuleMatch(
                THREAT_ICMP_FLOOD, conf,
                f"icmp_rate={icmp_rate:.0f}/s"
            ))

        # ── UDP flood ────────────────────────────────────────────────
        udp_rate = flow.udp_count / duration
        if udp_rate >= t.udp_flood_rate:
            conf = min(1.0, udp_rate / (t.udp_flood_rate * 2))
            matches.append(RuleMatch(
                THREAT_UDP_FLOOD, conf,
                f"udp_rate={udp_rate:.0f}/s"
            ))

        return matches
