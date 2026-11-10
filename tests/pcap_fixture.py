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


def _block(order: str, block_type: int, body: bytes) -> bytes:
    body += b"\x00" * (-len(body) % 4)
    length = struct.pack(order + "I", 12 + len(body))
    return struct.pack(order + "I", block_type) + length + body + length


def _option(order: str, code: int, value: bytes) -> bytes:
    return struct.pack(order + "HH", code, len(value)) + value + b"\x00" * (-len(value) % 4)


def pcapng_section(order: str = "<") -> bytes:
    body = struct.pack(order + "IHHq", 0x1A2B3C4D, 1, 0, -1)
    return _block(order, 0x0A0D0D0A, body)


def pcapng_interface(
    order: str = "<", link_type: int = 1, tsresol: int | None = None, tsoffset_s: int | None = None
) -> bytes:
    options = _option(order, 2, b"eth0")  # if_name, which readers must skip over
    if tsresol is not None:
        options += _option(order, 9, bytes([tsresol]))
    if tsoffset_s is not None:
        options += _option(order, 14, struct.pack(order + "q", tsoffset_s))
    options += _option(order, 0, b"")
    return _block(order, 1, struct.pack(order + "HHI", link_type, 0, 65535) + options)


def pcapng_packet(order: str, interface: int, timestamp: int, frame: bytes) -> bytes:
    """An Enhanced Packet Block. `timestamp` is in the interface's own units."""
    head = struct.pack(
        order + "IIIII", interface, timestamp >> 32, timestamp & 0xFFFFFFFF, len(frame), len(frame)
    )
    return _block(order, 6, head + frame)


def pcapng_old_packet(order: str, interface: int, timestamp: int, frame: bytes) -> bytes:
    head = struct.pack(
        order + "HHIIII",
        interface,
        0,
        timestamp >> 32,
        timestamp & 0xFFFFFFFF,
        len(frame),
        len(frame),
    )
    return _block(order, 2, head + frame)


def pcapng_simple_packet(order: str, frame: bytes) -> bytes:
    return _block(order, 3, struct.pack(order + "I", len(frame)) + frame)
