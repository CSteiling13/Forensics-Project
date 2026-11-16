"""ntad against tshark on captures built to exercise the awkward parts of decoding.

Skipped where tshark is not installed.
"""

from __future__ import annotations

import ipaddress
import shutil
import struct
from pathlib import Path

import pytest

from pcap_fixture import ethernet, write_pcap
from tshark_comparison import compare

pytestmark = pytest.mark.skipif(shutil.which("tshark") is None, reason="tshark is not installed")

DATA = Path(__file__).resolve().parents[1] / "data"
A, B = "10.0.0.5", "192.0.2.80"
A6, B6 = "2001:db8::5", "2001:db8::80"


def _packed(address: str) -> bytes:
    return ipaddress.ip_address(address).packed


def ip4(src: str, dst: str, proto: int, payload: bytes, ident: int = 1, frag: int = 0) -> bytes:
    """IPv4 header and payload. `frag` is the flags and fragment offset field as sent."""
    header = struct.pack(">BBHHHBBH", 0x45, 0, 20 + len(payload), ident, frag, 64, proto, 0)
    return header + _packed(src) + _packed(dst) + payload


def ip6(src: str, dst: str, next_header: int, payload: bytes) -> bytes:
    header = struct.pack(">IHBB", 0x60000000, len(payload), next_header, 64)
    return header + _packed(src) + _packed(dst) + payload


def udp(sport: int, dport: int, payload: bytes) -> bytes:
    return struct.pack(">HHHH", sport, dport, 8 + len(payload), 0) + payload


SYN = struct.pack(">HHIIBBHHH", 40000, 80, 1, 0, 0x50, 0x02, 8192, 0, 0)
DATAGRAM = udp(5000, 88, b"x" * 2992)
MORE = 0x2000  # the "more fragments" flag; offsets count 8-byte units
HOP_BY_HOP = struct.pack(">BBHI", 17, 0, 0x0502, 0)  # next header UDP, then padding


def fragment_header(offset: int, more: int) -> bytes:
    return struct.pack(">BBHI", 17, 0, offset << 3 | more, 99)


CASES = {
    "an ICMP error quoting the packet it answers": (
        [ip4(A, B, 6, SYN), ip4(B, A, 1, struct.pack(">BBHI", 3, 3, 0, 0) + ip4(A, B, 6, SYN))],
        2,
    ),
    "a UDP datagram in three IPv4 fragments": (
        [
            ip4(A, B, 17, DATAGRAM[:1000], 7, MORE),
            ip4(A, B, 17, DATAGRAM[1000:2000], 7, MORE | 125),
            ip4(A, B, 17, DATAGRAM[2000:], 7, 250),
        ],
        1,
    ),
    "a UDP datagram in three IPv4 fragments, its last one captured twice": (
        [
            ip4(A, B, 17, DATAGRAM[:1000], 7, MORE),
            ip4(A, B, 17, DATAGRAM[1000:2000], 7, MORE | 125),
            ip4(A, B, 17, DATAGRAM[2000:], 7, 250),
            ip4(A, B, 17, DATAGRAM[2000:], 7, 250),
        ],
        1,
    ),
    "a UDP datagram in two IPv6 fragments": (
        [
            ip6(A6, B6, 44, fragment_header(0, 1) + DATAGRAM[:800]),
            ip6(A6, B6, 44, fragment_header(100, 0) + DATAGRAM[800:1600]),
        ],
        1,
    ),
    "UDP behind an IPv6 hop-by-hop header": ([ip6(A6, B6, 0, HOP_BY_HOP + udp(5000, 53, b"q"))], 1),
    "IPv4 inside IPv4, keyed on the outer header": (
        [ip4(A, B, 4, ip4("172.16.0.1", "172.16.0.2", 6, SYN))],
        1,
    ),
}


@pytest.mark.parametrize("name", CASES)
def test_awkward_packets_are_counted_as_tshark_counts_them(name: str, tmp_path: Path) -> None:
    packets, conversations = CASES[name]
    capture = write_pcap(
        tmp_path / "c.pcap", [(n * 1000, ethernet(p)) for n, p in enumerate(packets)]
    )

    result = compare(capture, "tshark")

    assert result["conversations_in_both"] == conversations
    assert result["identical_packets_and_bytes"] == conversations
    assert (result["only_tshark_total"], result["only_ntad_total"]) == (0, 0)
    ntad = result["ntad"]
    assert isinstance(ntad, dict)
    assert (ntad["packets"], ntad["skipped"]) == (len(packets), {})


def test_vlan_tagged_packet_agrees(tmp_path: Path) -> None:
    capture = write_pcap(tmp_path / "c.pcap", [(0, ethernet(ip4(A, B, 6, SYN), vlan=10))])
    result = compare(capture, "tshark")
    assert (result["conversations_in_both"], result["identical_packets_and_bytes"]) == (1, 1)


def test_demo_capture_agrees_with_tshark() -> None:
    result = compare(DATA / "demo-suspect.pcap", "tshark")
    assert result["conversations_in_both"] == result["identical_packets_and_bytes"] == 3684
    assert (result["only_tshark_total"], result["only_ntad_total"]) == (0, 0)
