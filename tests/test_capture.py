from __future__ import annotations

import io
import random
import struct
from pathlib import Path

import dpkt
import pytest

import reference_decoder
from ntad import capture
from ntad.capture import CaptureError, CaptureReader, Packet
from pcap_fixture import (
    ACK,
    CLIENT,
    SERVER,
    SYN,
    T0,
    ethernet,
    ip_packet,
    pcapng_interface,
    pcapng_old_packet,
    pcapng_packet,
    pcapng_section,
    pcapng_simple_packet,
    tcp,
    udp,
    write_pcap,
)

T0_NS = T0 * 1000
decode_ethernet = capture._DECODERS[1]


def read(data: bytes) -> tuple[list[Packet], CaptureReader]:
    reader = CaptureReader(io.BytesIO(data))
    return list(reader), reader


def test_decoded_fields_of_a_tcp_packet() -> None:
    frame = tcp(CLIENT, 40000, SERVER, 443, SYN | ACK, b"x" * 7)
    assert decode_ethernet(99, frame) == (
        99,
        bytes([10, 0, 0, 5]),
        40000,
        bytes([192, 0, 2, 80]),
        443,
        6,
        47,
        7,
        SYN | ACK,
    )


def test_ip_and_tcp_options_are_headers_not_payload() -> None:
    segment = dpkt.tcp.TCP(sport=1, dport=2, flags=ACK, data=b"p" * 5)
    segment.opts = b"\x01" * 12
    segment.off = 8
    packet = bytearray(ip_packet(CLIENT, SERVER, 6, bytes(segment)))
    packet[0] = 0x46  # 24-byte IP header
    packet[2:4] = struct.pack(">H", len(packet) + 4)
    with_ip_option = bytes(packet[:20]) + b"\x00" * 4 + bytes(packet[20:])
    decoded = decode_ethernet(0, ethernet(with_ip_option))
    assert isinstance(decoded, tuple)
    assert decoded[6:8] == (24 + 32 + 5, 5)


def test_stacked_vlan_tags() -> None:
    inner = ethernet(ip_packet(CLIENT, SERVER, 17, bytes(dpkt.udp.UDP(sport=1, dport=2))), 20)
    frame = inner[:12] + struct.pack(">HH", 0x88A8, 10) + inner[12:]
    decoded = decode_ethernet(0, frame)
    assert isinstance(decoded, tuple)
    assert decoded[2:6] == (1, bytes([192, 0, 2, 80]), 2, 17)


def test_sctp_ports_are_read() -> None:
    chunk = struct.pack(">HHII", 5000, 6000, 1, 0) + b"c" * 20
    decoded = decode_ethernet(0, ethernet(ip_packet(CLIENT, SERVER, 132, chunk)))
    assert isinstance(decoded, tuple)
    assert (decoded[2], decoded[4], decoded[5], decoded[7]) == (5000, 6000, 132, 20)


def test_ipv6_first_fragment_and_auth_header_are_walked() -> None:
    datagram = dpkt.udp.UDP(sport=1, dport=2, data=b"p" * 4)
    datagram.ulen = 12
    fragment_header = struct.pack(">BBHI", 51, 0, 1, 7)  # offset 0, more fragments
    auth_header = bytes([17, 1]) + b"\x00" * 10  # (1 + 2) * 4 = 12 bytes
    packet = ip_packet("2001:db8::1", "2001:db8::2", 44, fragment_header + auth_header)
    packet = packet[:4] + struct.pack(">H", 8 + 12 + 12) + packet[6:] + bytes(datagram)
    decoded = decode_ethernet(0, ethernet(packet))
    assert isinstance(decoded, tuple)
    assert decoded[5:8] == (17, 40 + 32, 4)


def test_esp_is_an_opaque_portless_protocol() -> None:
    packet = ip_packet("2001:db8::1", "2001:db8::2", 50, b"e" * 24)
    decoded = decode_ethernet(0, ethernet(packet))
    assert isinstance(decoded, tuple)
    assert (decoded[2], decoded[4], decoded[5], decoded[7]) == (0, 0, 50, 24)


@pytest.mark.parametrize(
    "frame",
    [
        b"",
        b"\x00" * 13,
        ethernet(b"\x45" + b"\x00" * 18),
        ethernet(b"\x65" + b"\x00" * 30),  # IPv6 ethertype would need 40 bytes
        ethernet(ip_packet(CLIENT, SERVER, 6, b"\x00" * 13)),
        ethernet(ip_packet(CLIENT, SERVER, 132, b"\x00" * 11)),
        ethernet(b"\x44" + ip_packet(CLIENT, SERVER, 17, b"\x00" * 8)[1:]),  # header length 16
        ethernet(ip_packet("2001:db8::1", "2001:db8::2", 0, b"\x11\x00")),  # cut extension header
        b"\x02" * 12 + struct.pack(">HH", 0x8100, 5),  # VLAN tag with nothing after it
    ],
)
def test_malformed_frames(frame: bytes) -> None:
    assert decode_ethernet(0, frame) == "malformed"


def test_ip_version_must_match_the_ethertype() -> None:
    v4 = ip_packet(CLIENT, SERVER, 17, bytes(dpkt.udp.UDP(sport=1, dport=2)))
    as_v6 = ethernet(v4)[:12] + struct.pack(">H", 0x86DD) + v4
    assert decode_ethernet(0, as_v6) == "malformed"


def test_tcp_header_shorter_than_twenty_bytes_is_malformed() -> None:
    segment = dpkt.tcp.TCP(sport=1, dport=2)
    segment.off = 4
    assert decode_ethernet(0, ethernet(ip_packet(CLIENT, SERVER, 6, bytes(segment)))) == "malformed"


def _random_frame(rng: random.Random) -> bytes:
    v6 = rng.random() < 0.3
    if v6:
        a, b = (":".join(f"{rng.randrange(1, 65535):x}" for _ in range(8)) for _ in range(2))
    else:
        a, b = (".".join(str(rng.randrange(1, 255)) for _ in range(4)) for _ in range(2))
    payload = rng.randbytes(rng.randrange(0, 80))
    kind = rng.choice(["tcp", "tcp", "udp", "icmp"])
    if kind == "tcp":
        segment = dpkt.tcp.TCP(
            sport=rng.randrange(65536), dport=rng.randrange(65536), flags=rng.randrange(256)
        )
        segment.data = payload
        if rng.random() < 0.4:
            segment.opts = rng.randbytes(4 * rng.randrange(1, 10))
            segment.off = 5 + len(segment.opts) // 4
        transport, proto = bytes(segment), 6
    elif kind == "udp":
        datagram = dpkt.udp.UDP(sport=rng.randrange(65536), dport=rng.randrange(65536))
        datagram.data = payload
        datagram.ulen = 8 + len(payload)
        transport, proto = bytes(datagram), 17
    else:
        transport, proto = bytes([8, 0, 0, 0, 0, 1, 0, 1]) + payload, 58 if v6 else 1
    return ethernet(ip_packet(a, b, proto, transport), vlan=rng.choice([None, None, 7]))


def test_decoder_agrees_with_dpkt_on_valid_packets() -> None:
    rng = random.Random(11)
    for _ in range(3000):
        frame = _random_frame(rng)
        assert decode_ethernet(5, frame) == reference_decoder.decode(1, 5, frame), frame.hex()


def test_decoder_never_raises_on_damaged_packets() -> None:
    rng = random.Random(12)
    for _ in range(6000):
        frame = bytearray(_random_frame(rng))
        if rng.random() < 0.5:
            del frame[rng.randrange(0, len(frame) + 1) :]
        else:
            for _ in range(rng.randrange(1, 4)):
                frame[rng.randrange(len(frame))] = rng.randrange(256)
        result = decode_ethernet(0, bytes(frame))
        assert isinstance(result, tuple) or result in ("non_ip", "fragment", "malformed")


def test_big_endian_pcap() -> None:
    frame = udp(CLIENT, 1, SERVER, 2)
    header = struct.pack(">IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    record = struct.pack(">IIII", 1_700_000_000, 250_000, len(frame), len(frame))
    (packet,), reader = read(header + record + frame)
    assert packet[0] == 1_700_000_000_250_000_000
    assert (reader.packets, reader.link_types) == (1, [1])


def test_pcap_with_incomplete_file_header_is_an_error() -> None:
    with pytest.raises(CaptureError, match="file header is incomplete"):
        read(b"\xd4\xc3\xb2\xa1" + b"\x00" * 10)


def test_absurd_record_length_stops_reading_and_is_counted(tmp_path: Path) -> None:
    path = write_pcap(tmp_path / "c.pcap", [(0, udp(CLIENT, 1, SERVER, 2))])
    damaged = path.read_bytes() + struct.pack("<IIII", 1, 0, 0x7FFFFFFF, 0x7FFFFFFF)
    packets, reader = read(damaged)
    assert len(packets) == 1
    assert reader.skipped == {"corrupt_record": 1}


def test_record_cut_inside_packet_data_is_counted(tmp_path: Path) -> None:
    path = write_pcap(tmp_path / "c.pcap", [(0, udp(CLIENT, 1, SERVER, 2))] * 2)
    packets, reader = read(path.read_bytes()[:-3])
    assert len(packets) == 1
    assert reader.skipped == {"truncated_file": 1}


def test_pcapng_nanosecond_interface_keeps_exact_timestamps() -> None:
    stamp = T0_NS + 123_456_789
    data = (
        pcapng_section()
        + pcapng_interface(tsresol=9)
        + pcapng_packet("<", 0, stamp, udp(CLIENT, 1, SERVER, 2))
    )
    (packet,), _ = read(data)
    assert packet[0] == stamp


def test_pcapng_default_resolution_is_microseconds() -> None:
    data = (
        pcapng_section()
        + pcapng_interface()
        + pcapng_packet("<", 0, T0 + 7, udp(CLIENT, 1, SERVER, 2))
    )
    (packet,), _ = read(data)
    assert packet[0] == T0_NS + 7000


def test_pcapng_binary_resolution_and_offset() -> None:
    # Units of 1/1024 s, with the interface clock 10 s behind.
    data = (
        pcapng_section()
        + pcapng_interface(tsresol=0x80 | 10, tsoffset_s=10)
        + pcapng_packet("<", 0, 1024 * 5 + 512, udp(CLIENT, 1, SERVER, 2))
    )
    (packet,), _ = read(data)
    assert packet[0] == 15_500_000_000


def test_pcapng_interfaces_with_different_link_types() -> None:
    raw_ip = ip_packet(CLIENT, SERVER, 17, bytes(dpkt.udp.UDP(sport=3, dport=4)))
    data = (
        pcapng_section()
        + pcapng_interface(link_type=1)
        + pcapng_interface(link_type=101)
        + pcapng_interface(link_type=105)  # 802.11, not supported
        + pcapng_packet("<", 0, T0, udp(CLIENT, 1, SERVER, 2))
        + pcapng_packet("<", 1, T0 + 1, raw_ip)
        + pcapng_packet("<", 2, T0 + 2, b"\x00" * 30)
    )
    packets, reader = read(data)
    assert [(p[2], p[4]) for p in packets] == [(1, 2), (3, 4)]
    assert reader.link_types == [1, 101, 105]
    assert reader.packets == 3
    assert reader.skipped == {"unsupported_link_type": 1}


def test_pcapng_big_endian_section_after_a_little_endian_one() -> None:
    data = (
        pcapng_section("<")
        + pcapng_interface("<")
        + pcapng_packet("<", 0, T0, udp(CLIENT, 1, SERVER, 2))
        + pcapng_section(">")
        + pcapng_interface(">", tsresol=9)
        + pcapng_packet(">", 0, T0_NS + 5, udp(CLIENT, 3, SERVER, 4))
    )
    packets, _ = read(data)
    assert [(p[0], p[2]) for p in packets] == [(T0_NS, 1), (T0_NS + 5, 3)]


def test_pcapng_obsolete_and_simple_packet_blocks() -> None:
    data = (
        pcapng_section()
        + pcapng_interface()
        + pcapng_old_packet("<", 0, T0 + 1, udp(CLIENT, 1, SERVER, 2))
        + pcapng_simple_packet("<", udp(CLIENT, 3, SERVER, 4))
    )
    packets, reader = read(data)
    assert [p[0] for p in packets] == [T0_NS + 1000]
    assert reader.packets == 2
    assert reader.skipped == {"no_timestamp": 1}


def test_pcapng_packet_for_unknown_interface_or_overlong_length_is_corrupt() -> None:
    frame = udp(CLIENT, 1, SERVER, 2)
    overlong = bytearray(pcapng_packet("<", 0, T0, frame))
    overlong[20:24] = struct.pack("<I", len(frame) + 100)  # captured length field
    data = (
        pcapng_section()
        + pcapng_interface()
        + pcapng_packet("<", 3, T0, frame)
        + bytes(overlong)
        + pcapng_packet("<", 0, T0, frame)
    )
    packets, reader = read(data)
    assert len(packets) == 1
    assert reader.skipped == {"corrupt_record": 2}


@pytest.mark.parametrize(
    "tail",
    [
        b"\x06\x00\x00\x00",  # half a block header
        struct.pack("<II", 6, 64) + b"\x00" * 10,  # block body cut short
    ],
)
def test_pcapng_cut_off_is_counted(tail: bytes) -> None:
    data = (
        pcapng_section() + pcapng_interface() + pcapng_packet("<", 0, T0, udp(CLIENT, 1, SERVER, 2))
    )
    packets, reader = read(data + tail)
    assert len(packets) == 1
    assert reader.skipped == {"truncated_file": 1}


@pytest.mark.parametrize(
    "tail",
    [
        struct.pack("<II", 6, 7),  # length not a multiple of four
        struct.pack("<II", 6, 8),  # shorter than any block
        b"\x0a\x0d\x0d\x0a" + struct.pack("<I", 28) + b"\xff\xff\xff\xff",  # bad byte-order mark
    ],
)
def test_pcapng_corrupt_block_stops_reading(tail: bytes) -> None:
    data = (
        pcapng_section() + pcapng_interface() + pcapng_packet("<", 0, T0, udp(CLIENT, 1, SERVER, 2))
    )
    packets, reader = read(data + tail)
    assert len(packets) == 1
    assert reader.skipped == {"corrupt_record": 1}


def test_pcapng_unknown_blocks_and_options_are_ignored() -> None:
    name_resolution = struct.pack("<II", 4, 16) + b"\x00" * 4 + struct.pack("<I", 16)
    interface = bytearray(pcapng_interface(tsresol=6))
    data = (
        pcapng_section()
        + bytes(interface)
        + name_resolution
        + pcapng_packet("<", 0, T0, udp(CLIENT, 1, SERVER, 2))
    )
    packets, reader = read(data)
    assert len(packets) == 1
    assert not reader.skipped


@pytest.mark.parametrize(("link_type", "frame"), [(113, b"\x00" * 15), (276, b"\x00" * 19)])
def test_short_cooked_frames_are_malformed(link_type: int, frame: bytes) -> None:
    assert capture._DECODERS[link_type](0, frame) == "malformed"


def test_cooked_frame_carrying_arp_is_non_ip() -> None:
    assert capture._DECODERS[113](0, b"\x00" * 14 + b"\x08\x06" + b"\x00" * 28) == "non_ip"
    assert capture._DECODERS[276](0, b"\x08\x06" + b"\x00" * 46) == "non_ip"


def test_pcapng_counts_undecodable_packets_by_reason() -> None:
    arp = b"\xff" * 12 + b"\x08\x06" + b"\x00" * 28
    data = pcapng_section() + pcapng_interface() + pcapng_packet("<", 0, T0, arp)
    packets, reader = read(data)
    assert packets == []
    assert (reader.packets, reader.skipped) == (1, {"non_ip": 1})
