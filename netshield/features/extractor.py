from __future__ import annotations

from dataclasses import dataclass

from ..capture.packet_parser import (
    ParsedPacket,
    TCP_SYN, TCP_ACK, TCP_FIN, TCP_RST, TCP_PSH,
)


@dataclass
class PacketFeatures:
    timestamp: float
    src_ip: str
    dst_ip: str
    protocol: str
    src_port: int
    dst_port: int
    size: int
    ttl: int
    is_syn: bool
    is_ack: bool
    is_fin: bool
    is_rst: bool
    is_psh: bool
    is_icmp: bool
    icmp_type: int
    payload_size: int


class FeatureExtractor:
    def extract(self, packet: ParsedPacket) -> PacketFeatures:
        flags = packet.tcp_flags
        return PacketFeatures(
            timestamp=packet.timestamp,
            src_ip=packet.src_ip,
            dst_ip=packet.dst_ip,
            protocol=packet.protocol,
            src_port=packet.src_port,
            dst_port=packet.dst_port,
            size=packet.size,
            ttl=packet.ttl,
            is_syn=bool(flags & TCP_SYN),
            is_ack=bool(flags & TCP_ACK),
            is_fin=bool(flags & TCP_FIN),
            is_rst=bool(flags & TCP_RST),
            is_psh=bool(flags & TCP_PSH),
            is_icmp=packet.protocol == "ICMP",
            icmp_type=packet.icmp_type,
            payload_size=packet.raw_payload_size,
        )
