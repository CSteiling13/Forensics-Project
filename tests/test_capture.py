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


def decode_ethernet(ts_ns: int, frame: bytes) -> Packet | str:
    return capture._DECODERS[1](ts_ns, frame, {})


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
    assert capture._DECODERS[link_type](0, frame, {}) == "malformed"


def test_cooked_frame_carrying_arp_is_non_ip() -> None:
    assert capture._DECODERS[113](0, b"\x00" * 14 + b"\x08\x06" + b"\x00" * 28, {}) == "non_ip"
    assert capture._DECODERS[276](0, b"\x08\x06" + b"\x00" * 46, {}) == "non_ip"


def test_pcapng_counts_undecodable_packets_by_reason() -> None:
    arp = b"\xff" * 12 + b"\x08\x06" + b"\x00" * 28
    data = pcapng_section() + pcapng_interface() + pcapng_packet("<", 0, T0, arp)
    packets, reader = read(data)
    assert packets == []
    assert (reader.packets, reader.skipped) == (1, {"non_ip": 1})


def test_mpls_and_pppoe_carrying_ip_are_decoded() -> None:
    packet = ip_packet(CLIENT, SERVER, 17, bytes(dpkt.udp.UDP(sport=1, dport=2)))
    two_labels = struct.pack(">II", 100 << 12 | 64, 200 << 12 | 0x100 | 64)
    mpls = b"\x02" * 12 + struct.pack(">H", 0x8847) + two_labels + packet
    pppoe = b"\x02" * 12 + struct.pack(">HBBHHH", 0x8864, 0x11, 0, 1, len(packet) + 2, 0x0021)
    for frame in (mpls, pppoe + packet):
        decoded = decode_ethernet(0, frame)
        assert isinstance(decoded, tuple)
        assert decoded[2:6] == (1, bytes([192, 0, 2, 80]), 2, 17)


def test_mpls_and_pppoe_edge_cases() -> None:
    head = b"\x02" * 12
    assert decode_ethernet(0, head + struct.pack(">HI", 0x8847, 100 << 12)) == "malformed"
    pseudowire = head + struct.pack(">HI", 0x8847, 0x100) + b"\x00" * 30
    assert decode_ethernet(0, pseudowire) == "non_ip"
    assert decode_ethernet(0, head + struct.pack(">H", 0x8864) + b"\x00" * 7) == "malformed"
    lcp = head + struct.pack(">HBBHHH", 0x8864, 0x11, 0, 1, 2, 0xC021)
    assert decode_ethernet(0, lcp) == "non_ip"
    v6 = ip_packet("2001:db8::1", "2001:db8::2", 17, bytes(dpkt.udp.UDP(sport=1, dport=2)))
    over_pppoe = head + struct.pack(">HBBHHH", 0x8864, 0x11, 0, 1, len(v6) + 2, 0x0057) + v6
    decoded = decode_ethernet(0, over_pppoe)
    assert isinstance(decoded, tuple)
    assert decoded[5] == 17


def test_vlan_tag_inside_a_cooked_capture() -> None:
    packet = ip_packet(CLIENT, SERVER, 17, bytes(dpkt.udp.UDP(sport=1, dport=2)))
    cooked = struct.pack(">HHH8sH", 0, 1, 6, b"\x02" * 8, 0x8100) + struct.pack(">HH", 30, 0x0800)
    decoded = capture._DECODERS[113](0, cooked + packet, {})
    assert isinstance(decoded, tuple)
    assert decoded[4] == 2


@pytest.mark.parametrize("length", [12, 16, 20, 24])
@pytest.mark.parametrize("block_type", [6, 2])
def test_pcapng_packet_block_too_short_for_its_header_is_corrupt(
    length: int, block_type: int
) -> None:
    short = struct.pack("<II", block_type, length) + b"\x00" * (length - 12)
    short += struct.pack("<I", length)
    good = pcapng_packet("<", 0, T0, udp(CLIENT, 1, SERVER, 2))
    packets, reader = read(pcapng_section() + pcapng_interface() + short + good)
    assert len(packets) == 1
    assert reader.skipped == {"corrupt_record": 1}


@pytest.mark.parametrize("length", [12, 16])
def test_pcapng_interface_block_too_short_stops_reading(length: int) -> None:
    short = struct.pack("<II", 1, length) + b"\x00" * (length - 12) + struct.pack("<I", length)
    good = pcapng_packet("<", 0, T0, udp(CLIENT, 1, SERVER, 2))
    packets, reader = read(pcapng_section() + short + good)
    assert packets == []
    assert (reader.link_types, reader.skipped) == ([], {"corrupt_record": 1})


@pytest.mark.parametrize(
    "options",
    [
        struct.pack("<HH", 9, 1),  # if_tsresol announced, value missing
        struct.pack("<HH", 14, 8) + b"\x00" * 3,  # if_tsoffset cut short
        struct.pack("<HH", 9, 4) + b"\x06\x00\x00\x00",  # if_tsresol with the wrong size
    ],
)
def test_pcapng_damaged_interface_options_fall_back_to_microseconds(options: bytes) -> None:
    body = struct.pack("<HHI", 1, 0, 65535) + options
    body += b"\x00" * (-len(body) % 4)
    length = struct.pack("<I", 12 + len(body))
    interface = struct.pack("<I", 1) + length + body + length
    data = pcapng_section() + interface + pcapng_packet("<", 0, T0, udp(CLIENT, 1, SERVER, 2))
    (packet,), _ = read(data)
    assert packet[0] == T0_NS


def test_pcapng_timestamp_before_the_epoch_is_corrupt() -> None:
    data = (
        pcapng_section()
        + pcapng_interface(tsoffset_s=-10)
        + pcapng_packet("<", 0, 5, udp(CLIENT, 1, SERVER, 2))
    )
    packets, reader = read(data)
    assert packets == []
    assert reader.skipped == {"corrupt_record": 1}


def test_pcapng_with_only_unsupported_interfaces_is_an_error() -> None:
    data = (
        pcapng_section() + pcapng_interface(link_type=105) + pcapng_packet("<", 0, T0, b"\x00" * 30)
    )
    with pytest.raises(CaptureError, match=r"unsupported link types \[105\]"):
        read(data)


def _sample_files(tmp_path: Path) -> list[bytes]:
    frames = [tcp(CLIENT, 40000, SERVER, 443, SYN), udp(CLIENT, 1, SERVER, 2, b"u" * 20)]
    pcap = write_pcap(tmp_path / "s.pcap", [(i, f) for i, f in enumerate(frames * 3)]).read_bytes()
    pcapng = pcapng_section() + pcapng_interface(tsresol=9, tsoffset_s=1)
    pcapng += b"".join(pcapng_packet("<", 0, T0_NS + i, f) for i, f in enumerate(frames * 3))
    pcapng += pcapng_old_packet("<", 0, T0_NS, frames[0]) + pcapng_simple_packet("<", frames[1])
    return [pcap, pcapng]


def test_damaged_capture_files_never_raise_anything_but_capture_error(tmp_path: Path) -> None:
    rng = random.Random(13)
    reasons = {
        "non_ip",
        "fragment",
        "malformed",
        "truncated_file",
        "corrupt_record",
        "no_timestamp",
        "unsupported_link_type",
    }
    for original in _sample_files(tmp_path):
        for _ in range(4000):
            data = bytearray(original)
            if rng.random() < 0.3:
                del data[rng.randrange(len(data)) :]
            for _ in range(rng.randrange(0, 4)):
                if data:
                    data[rng.randrange(len(data))] = rng.randrange(256)
            try:
                packets, reader = read(bytes(data))
            except CaptureError:
                continue
            assert set(reader.skipped) <= reasons
            assert all(p[0] >= 0 and p[6] >= 0 and p[7] >= 0 for p in packets)


def test_later_fragment_claiming_less_than_its_header_is_malformed() -> None:
    fragments: capture._Fragments = {
        (bytes([10, 0, 0, 5]), bytes([192, 0, 2, 80]), 17 << 16 | 7): (1, 2, 17)
    }
    packet = bytearray(ip_packet(CLIENT, SERVER, 17, b"f" * 8))
    packet[2:4] = struct.pack(">H", 12)  # total length shorter than the IP header
    packet[4:8] = struct.pack(">HH", 7, 185)  # id 7, fragment offset 185
    assert capture._DECODERS[1](0, ethernet(bytes(packet)), fragments) == "malformed"


def test_ipv6_atomic_fragment_is_an_ordinary_packet() -> None:
    datagram = dpkt.udp.UDP(sport=1, dport=2)
    header = struct.pack(">BBHI", 17, 0, 0, 9)  # offset 0, no more fragments
    packet = ip_packet("2001:db8::1", "2001:db8::2", 44, header + bytes(datagram))
    fragments: capture._Fragments = {}
    decoded = capture._DECODERS[1](0, ethernet(packet), fragments)
    assert isinstance(decoded, tuple)
    assert decoded[5] == 17
    assert not fragments


def ipv4_fragment(part: bytes, offset_units: int, more: bool, ident: int = 7) -> bytes:
    packet = bytearray(ip_packet(CLIENT, SERVER, 17, part))
    packet[4:8] = struct.pack(">HH", ident, (0x2000 if more else 0) | offset_units)
    return ethernet(bytes(packet))


UDP_DATAGRAM = bytes(dpkt.udp.UDP(sport=5000, dport=88, ulen=8 + 2992, data=b"x" * 2992))
FIRST = ipv4_fragment(UDP_DATAGRAM[:1000], 0, True)
MIDDLE = ipv4_fragment(UDP_DATAGRAM[1000:2000], 125, True)
LAST = ipv4_fragment(UDP_DATAGRAM[2000:], 250, False)


@pytest.mark.parametrize(
    "order",
    [
        [FIRST, MIDDLE, LAST],
        [FIRST, MIDDLE, LAST, LAST],
        [FIRST, FIRST, LAST, LAST],
        [FIRST, LAST, MIDDLE],
    ],
    ids=["in order", "last duplicated", "first and last duplicated", "middle after last"],
)
def test_every_fragment_after_the_first_joins_its_flow(order: list[bytes]) -> None:
    fragments: capture._Fragments = {}
    decoded = [capture._DECODERS[1](0, frame, fragments) for frame in order]
    assert all(isinstance(packet, tuple) for packet in decoded)
    assert {packet[2:6] for packet in decoded if isinstance(packet, tuple)} == {
        (5000, bytes([192, 0, 2, 80]), 88, 17)
    }


def test_ipv6_fragment_after_the_last_joins_its_flow() -> None:
    datagram = bytes(dpkt.udp.UDP(sport=5000, dport=88, ulen=8 + 1592, data=b"x" * 1592))

    def fragment(offset_units: int, more: int, part: bytes) -> bytes:
        header = struct.pack(">BBHI", 17, 0, offset_units << 3 | more, 99)
        return ethernet(ip_packet("2001:db8::1", "2001:db8::2", 44, header + part))

    first, middle, last = (
        fragment(0, 1, datagram[:800]),
        fragment(100, 1, datagram[800:1200]),
        fragment(150, 0, datagram[1200:]),
    )
    fragments: capture._Fragments = {}
    decoded = [capture._DECODERS[1](0, frame, fragments) for frame in (first, last, middle)]
    assert [p[4] for p in decoded if isinstance(p, tuple)] == [88, 88, 88]


def test_new_first_fragment_with_a_reused_id_replaces_the_old_datagram() -> None:
    fragments: capture._Fragments = {}
    capture._DECODERS[1](0, FIRST, fragments)
    capture._DECODERS[1](0, LAST, fragments)
    other = bytes(dpkt.udp.UDP(sport=6000, dport=53, ulen=8 + 2992, data=b"y" * 2992))
    capture._DECODERS[1](0, ipv4_fragment(other[:1000], 0, True), fragments)
    later = capture._DECODERS[1](0, LAST, fragments)
    assert isinstance(later, tuple)
    assert (later[2], later[4]) == (6000, 53)


def test_datagram_with_a_reused_id_survives_the_next_time_the_table_is_halved() -> None:
    client, server = bytes([10, 0, 0, 5]), bytes([192, 0, 2, 80])
    fragments: capture._Fragments = {(client, server, 17 << 16 | 7): (5000, 88, 17)}
    for n in range(capture._MAX_FRAGMENT_TRAINS - 2):
        fragments[(client, n.to_bytes(4), 17 << 16 | 1)] = (1, 2, 17)
    other = bytes(dpkt.udp.UDP(sport=6000, dport=53, ulen=8 + 2992, data=b"y" * 2992))
    capture._DECODERS[1](0, ipv4_fragment(other[:1000], 0, True), fragments)
    for ident in (8, 9):  # the second of these fills the table and halves it
        capture._DECODERS[1](0, ipv4_fragment(other[:1000], 0, True, ident=ident), fragments)
    later = capture._DECODERS[1](0, LAST, fragments)
    assert isinstance(later, tuple)
    assert (later[2], later[4]) == (6000, 53)


def test_full_table_is_not_halved_by_a_first_fragment_it_already_holds() -> None:
    client, server = bytes([10, 0, 0, 5]), bytes([192, 0, 2, 80])
    fragments: capture._Fragments = {(client, server, 17 << 16 | 7): (5000, 88, 17)}
    for n in range(capture._MAX_FRAGMENT_TRAINS - 1):
        fragments[(client, n.to_bytes(4), 17 << 16 | 1)] = (1, 2, 17)
    capture._DECODERS[1](0, FIRST, fragments)
    assert len(fragments) == capture._MAX_FRAGMENT_TRAINS
