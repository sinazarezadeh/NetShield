from __future__ import annotations

import math
import time
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Dict, List, Optional

from .extractor import PacketFeatures

FEATURE_DIM = 20

# Ports associated with authentication/remote-access services
_BRUTE_FORCE_PORTS: frozenset = frozenset([22, 21, 23, 3389, 5900, 3306, 5432, 1433])


def _entropy(counts: Dict) -> float:
    total = sum(counts.values())
    if total == 0:
        return 0.0
    result = 0.0
    for cnt in counts.values():
        if cnt > 0:
            p = cnt / total
            result -= p * math.log2(p)
    return result


@dataclass
class FlowFeatures:
    src_ip: str
    window_start: float
    window_end: float
    packet_count: int
    byte_count: int
    unique_dst_ips: int
    unique_dst_ports: int
    syn_count: int
    ack_count: int
    fin_count: int
    rst_count: int
    icmp_count: int
    udp_count: int
    tcp_count: int
    avg_packet_size: float
    max_packet_size: int
    packet_rate: float
    byte_rate: float
    port_entropy: float
    ip_entropy: float
    syn_ratio: float
    ack_ratio: float
    brute_force_port_hits: int

    def to_vector(self) -> List[float]:
        """Return a fixed-length feature vector aligned with FEATURE_DIM."""
        return [
            float(self.packet_count),
            float(self.byte_count),
            float(self.unique_dst_ips),
            float(self.unique_dst_ports),
            float(self.syn_count),
            float(self.ack_count),
            float(self.fin_count),
            float(self.rst_count),
            float(self.icmp_count),
            float(self.udp_count),
            float(self.tcp_count),
            self.avg_packet_size,
            float(self.max_packet_size),
            self.packet_rate,
            self.byte_rate,
            self.port_entropy,
            self.ip_entropy,
            self.syn_ratio,
            self.ack_ratio,
            float(self.brute_force_port_hits),
        ]


class _FlowWindow:
    """Accumulates per-source-IP packet statistics inside a time window."""

    def __init__(self, src_ip: str, start_time: float) -> None:
        self.src_ip = src_ip
        self.start_time = start_time
        self._dst_ip_counts: Dict[str, int] = defaultdict(int)
        self._dst_port_counts: Dict[int, int] = defaultdict(int)
        self._total_bytes = 0
        self._max_size = 0
        self._packet_count = 0
        self._syn = self._ack = self._fin = self._rst = 0
        self._icmp = self._udp = self._tcp = 0
        self._brute_hits = 0

    def add(self, pkt: PacketFeatures) -> None:
        self._packet_count += 1
        self._total_bytes += pkt.size
        if pkt.size > self._max_size:
            self._max_size = pkt.size
        self._dst_ip_counts[pkt.dst_ip] += 1
        if pkt.dst_port > 0:
            self._dst_port_counts[pkt.dst_port] += 1
        if pkt.is_syn:
            self._syn += 1
        if pkt.is_ack:
            self._ack += 1
        if pkt.is_fin:
            self._fin += 1
        if pkt.is_rst:
            self._rst += 1
        if pkt.is_icmp:
            self._icmp += 1
        if pkt.protocol == "UDP":
            self._udp += 1
        if pkt.protocol == "TCP":
            self._tcp += 1
        if pkt.dst_port in _BRUTE_FORCE_PORTS:
            self._brute_hits += 1

    def to_flow_features(self, window_end: float) -> FlowFeatures:
        n = self._packet_count
        duration = max(window_end - self.start_time, 1e-3)
        avg_size = self._total_bytes / n if n > 0 else 0.0
        tcp = self._tcp
        return FlowFeatures(
            src_ip=self.src_ip,
            window_start=self.start_time,
            window_end=window_end,
            packet_count=n,
            byte_count=self._total_bytes,
            unique_dst_ips=len(self._dst_ip_counts),
            unique_dst_ports=len(self._dst_port_counts),
            syn_count=self._syn,
            ack_count=self._ack,
            fin_count=self._fin,
            rst_count=self._rst,
            icmp_count=self._icmp,
            udp_count=self._udp,
            tcp_count=self._tcp,
            avg_packet_size=avg_size,
            max_packet_size=self._max_size,
            packet_rate=n / duration,
            byte_rate=self._total_bytes / duration,
            port_entropy=_entropy(self._dst_port_counts),
            ip_entropy=_entropy(self._dst_ip_counts),
            syn_ratio=self._syn / tcp if tcp > 0 else 0.0,
            ack_ratio=self._ack / tcp if tcp > 0 else 0.0,
            brute_force_port_hits=self._brute_hits,
        )


class TrafficAggregator:
    """Groups packets by source IP into fixed-duration sliding windows."""

    def __init__(self, window_size: float = 10.0) -> None:
        self._window_size = window_size
        self._windows: Dict[str, _FlowWindow] = {}

    def add_packet(self, pkt: PacketFeatures) -> Optional[FlowFeatures]:
        """Returns a completed FlowFeatures when the current window expires, else None."""
        src = pkt.src_ip
        now = pkt.timestamp

        if src not in self._windows:
            self._windows[src] = _FlowWindow(src, now)

        window = self._windows[src]
        if now - window.start_time >= self._window_size:
            flow = window.to_flow_features(now)
            self._windows[src] = _FlowWindow(src, now)
            self._windows[src].add(pkt)
            return flow

        window.add(pkt)
        return None

    def flush_all(self) -> List[FlowFeatures]:
        """Drain all in-progress windows — call on shutdown."""
        now = time.time()
        flows = [w.to_flow_features(now) for w in self._windows.values() if w._packet_count > 0]
        self._windows.clear()
        return flows
