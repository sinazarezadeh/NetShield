from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Optional

# TCP flag bitmasks
TCP_FIN = 0x01
TCP_SYN = 0x02
TCP_RST = 0x04
TCP_PSH = 0x08
TCP_ACK = 0x10
TCP_URG = 0x20

_FLAG_CHARS = {"F": TCP_FIN, "S": TCP_SYN, "R": TCP_RST, "P": TCP_PSH, "A": TCP_ACK, "U": TCP_URG}


@dataclass
class ParsedPacket:
    timestamp: float
    src_ip: str
    dst_ip: str
    protocol: str          # TCP | UDP | ICMP | OTHER
    src_port: int
    dst_port: int
    size: int
    ttl: int
    tcp_flags: int         # bitmask using TCP_* constants above
    icmp_type: int         # -1 if not ICMP
    raw_payload_size: int


def parse_packet(pkt) -> Optional[ParsedPacket]:
    try:
        from scapy.layers.inet import IP, TCP, UDP, ICMP
        from scapy.layers.inet6 import IPv6

        if IP in pkt:
            ip_layer = pkt[IP]
            src_ip, dst_ip, ttl = ip_layer.src, ip_layer.dst, ip_layer.ttl
        elif IPv6 in pkt:
            ip_layer = pkt[IPv6]
            src_ip, dst_ip, ttl = ip_layer.src, ip_layer.dst, ip_layer.hlim
        else:
            return None

        size = len(pkt)
        src_port = dst_port = tcp_flags = 0
        icmp_type = -1
        protocol = "OTHER"
        payload_size = 0

        if TCP in pkt:
            protocol = "TCP"
            tcp = pkt[TCP]
            src_port, dst_port = tcp.sport, tcp.dport
            flag_str = str(tcp.flags)
            for ch, val in _FLAG_CHARS.items():
                if ch in flag_str:
                    tcp_flags |= val
            payload_size = len(tcp.payload) if tcp.payload else 0

        elif UDP in pkt:
            protocol = "UDP"
            udp = pkt[UDP]
            src_port, dst_port = udp.sport, udp.dport
            payload_size = len(udp.payload) if udp.payload else 0

        elif ICMP in pkt:
            protocol = "ICMP"
            icmp_type = pkt[ICMP].type

        return ParsedPacket(
            timestamp=time.time(),
            src_ip=src_ip,
            dst_ip=dst_ip,
            protocol=protocol,
            src_port=src_port,
            dst_port=dst_port,
            size=size,
            ttl=ttl,
            tcp_flags=tcp_flags,
            icmp_type=icmp_type,
            raw_payload_size=payload_size,
        )
    except Exception:
        return None
