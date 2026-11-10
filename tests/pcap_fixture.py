"""Builds small capture files for tests. Timestamps are integer microseconds."""

from __future__ import annotations

import socket
import struct
from pathlib import Path

import dpkt

T0 = 1_700_000_000_000_000  # microseconds
CLIENT = "10.0.0.5"
SERVER = "192.0.2.80"

SYN = dpkt.tcp.TH_SYN
ACK = dpkt.tcp.TH_ACK
FIN = dpkt.tcp.TH_FIN
RST = dpkt.tcp.TH_RST
PSH = dpkt.tcp.TH_PUSH

Record = tuple[int, bytes]  # (microseconds after T0, frame)


def _addr(ip: str) -> bytes:
    family = socket.AF_INET6 if ":" in ip else socket.AF_INET
    return socket.inet_pton(family, ip)


def ip_packet(src: str, dst: str, proto: int, transport: bytes) -> bytes:
    if ":" in src:
        packet = dpkt.ip6.IP6(src=_addr(src), dst=_addr(dst), nxt=proto, hlim=64)
        packet.data = transport
        packet.plen = len(transport)
        return bytes(packet)
    return bytes(dpkt.ip.IP(src=_addr(src), dst=_addr(dst), p=proto, data=transport))


def ethernet(ip: bytes, vlan: int | None = None) -> bytes:
    ethertype = 0x86DD if ip[0] >> 4 == 6 else 0x0800
    header = b"\x02\x00\x00\x00\x00\x02" + b"\x02\x00\x00\x00\x00\x01"
    if vlan is not None:
        header += struct.pack(">HH", 0x8100, vlan)
    return header + struct.pack(">H", ethertype) + ip


def tcp(src: str, sport: int, dst: str, dport: int, flags: int, payload: bytes = b"") -> bytes:
    segment = dpkt.tcp.TCP(sport=sport, dport=dport, flags=flags, seq=1, data=payload)
    return ethernet(ip_packet(src, dst, 6, bytes(segment)))


def udp(src: str, sport: int, dst: str, dport: int, payload: bytes = b"") -> bytes:
    datagram = dpkt.udp.UDP(sport=sport, dport=dport, data=payload)
    datagram.ulen = 8 + len(payload)
    return ethernet(ip_packet(src, dst, 17, bytes(datagram)))


def icmp_echo(src: str, dst: str, reply: bool = False) -> bytes:
    message = dpkt.icmp.ICMP(type=0 if reply else 8, data=dpkt.icmp.ICMP.Echo(id=1, seq=1))
    return ethernet(ip_packet(src, dst, 1, bytes(message)))


def write_pcap(
    path: Path,
    records: list[Record],
    *,
    link_type: int = 1,
    nanosecond: bool = False,
    snaplen: int = 65535,
) -> Path:
    magic = 0xA1B23C4D if nanosecond else 0xA1B2C3D4
    out = bytearray(struct.pack("<IHHiIII", magic, 2, 4, 0, 0, snaplen, link_type))
    for offset, frame in records:
        seconds, micros = divmod(T0 + offset, 1_000_000)
        fraction = micros * 1000 if nanosecond else micros
        captured = frame[:snaplen]
        out += struct.pack("<IIII", seconds, fraction, len(captured), len(frame)) + captured
    path.write_bytes(bytes(out))
    return path


def seconds(value: float) -> int:
    return round(value * 1_000_000)
