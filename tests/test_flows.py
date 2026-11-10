from __future__ import annotations

import csv
import io
import random
import struct
from collections import defaultdict
from collections.abc import Iterator
from pathlib import Path

import dpkt
import pytest

import ntad.flows
from ntad.capture import CaptureError
from ntad.contracts import Flow
from ntad.flows import (
    FLOW_COLUMNS,
    CaptureStats,
    FlowConfig,
    FlowError,
    FlowExtractor,
    evidence_hashes,
    read_flows_csv,
    write_flows_csv,
)
from ntad.integrity import register_evidence, sha256_file
from pcap_fixture import (
    ACK,
    CLIENT,
    FIN,
    PSH,
    RST,
    SERVER,
    SYN,
    T0,
    Record,
    ethernet,
    icmp_echo,
    ip_packet,
    seconds,
    tcp,
    udp,
    write_pcap,
)

T0_NS = T0 * 1000


def extract(path: Path, config: FlowConfig | None = None) -> tuple[list[Flow], CaptureStats]:
    extractor = FlowExtractor(register_evidence(path), config)
    flows = sorted(extractor.flows(path), key=lambda f: (f.ts_start_ns, f.key.src_port))
    return flows, extractor.stats


def capture(tmp_path: Path, records: list[Record], **options: int | bool) -> Path:
    return write_pcap(tmp_path / "capture.pcap", records, **options)  # type: ignore[arg-type]


def tcp_session(sport: int = 40000, start: float = 0.0) -> list[Record]:
    c2s = (CLIENT, sport, SERVER, 443)
    s2c = (SERVER, 443, CLIENT, sport)
    steps = [
        (0.000, tcp(*c2s, SYN)),
        (0.010, tcp(*s2c, SYN | ACK)),
        (0.020, tcp(*c2s, ACK)),
        (0.030, tcp(*c2s, PSH | ACK, b"x" * 100)),
        (0.040, tcp(*s2c, ACK)),
        (0.540, tcp(*s2c, PSH | ACK, b"y" * 300)),
        (0.550, tcp(*c2s, FIN | ACK)),
        (0.560, tcp(*s2c, FIN | ACK)),
        (0.570, tcp(*c2s, ACK)),
    ]
    return [(seconds(start + offset), frame) for offset, frame in steps]


def test_complete_tcp_session_is_one_flow_with_exact_counters(tmp_path: Path) -> None:
    flows, stats = extract(capture(tmp_path, tcp_session()))

    assert len(flows) == 1
    flow = flows[0]
    key = flow.key
    assert (key.src_ip, key.src_port, key.dst_ip, key.dst_port, key.proto) == (
        CLIENT,
        40000,
        SERVER,
        443,
        6,
    )
    assert flow.ts_start_ns == T0_NS
    assert flow.ts_end_ns == T0_NS + 570_000_000
    assert flow.duration_ns == 570_000_000
    assert flow.end_reason == "fin"

    # A TCP/IPv4 packet without options is 40 bytes of headers plus payload.
    fwd, bwd = flow.fwd, flow.bwd
    assert (fwd.packets, fwd.bytes, fwd.payload_bytes) == (5, 5 * 40 + 100, 100)
    assert (bwd.packets, bwd.bytes, bwd.payload_bytes) == (4, 4 * 40 + 300, 300)
    assert (fwd.len_min, fwd.len_max, fwd.len_sq_sum) == (40, 140, 4 * 40**2 + 140**2)
    assert (bwd.len_min, bwd.len_max, bwd.len_sq_sum) == (40, 340, 3 * 40**2 + 340**2)
    assert (fwd.syn, fwd.ack, fwd.psh, fwd.fin, fwd.rst, fwd.urg) == (1, 4, 1, 1, 0, 0)
    assert (bwd.syn, bwd.ack, bwd.psh, bwd.fin, bwd.rst, bwd.urg) == (1, 4, 1, 1, 0, 0)

    # Seven gaps of 10 ms and one of 500 ms.
    assert flow.iat_min_ns == 10_000_000
    assert flow.iat_max_ns == 500_000_000
    assert flow.iat_sq_sum_ns2 == 7 * 10_000_000**2 + 500_000_000**2

    assert (stats.packets, stats.flow_packets, stats.flows) == (9, 9, 1)
    assert stats.link_types == (1,)
    assert not stats.skipped


def test_udp_exchange_is_one_bidirectional_flow(tmp_path: Path) -> None:
    records = [
        (0, udp(CLIENT, 5353, SERVER, 53, b"q" * 30)),
        (seconds(0.02), udp(SERVER, 53, CLIENT, 5353, b"r" * 90)),
    ]
    (flow,), _ = extract(capture(tmp_path, records))
    assert (flow.key.src_ip, flow.key.dst_port, flow.key.proto) == (CLIENT, 53, 17)
    assert (flow.fwd.packets, flow.fwd.bytes, flow.fwd.payload_bytes) == (1, 28 + 30, 30)
    assert (flow.bwd.packets, flow.bwd.bytes, flow.bwd.payload_bytes) == (1, 28 + 90, 90)
    assert flow.end_reason == "eof"


def test_single_packet_flow_has_zero_gaps(tmp_path: Path) -> None:
    (flow,), _ = extract(capture(tmp_path, [(0, udp(CLIENT, 1, SERVER, 2))]))
    assert (flow.packets, flow.duration_ns) == (1, 0)
    assert (flow.iat_min_ns, flow.iat_max_ns, flow.iat_sq_sum_ns2) == (0, 0, 0)
    assert flow.bwd.packets == 0


def test_flows_are_separated_by_port_address_and_protocol(tmp_path: Path) -> None:
    records = [
        (0, udp(CLIENT, 1000, SERVER, 53)),
        (1, udp(CLIENT, 1001, SERVER, 53)),
        (2, udp(CLIENT, 1000, "192.0.2.81", 53)),
        (3, tcp(CLIENT, 1000, SERVER, 53, ACK)),
        (4, udp(SERVER, 53, CLIENT, 1000)),
    ]
    flows, _ = extract(capture(tmp_path, records))
    assert len(flows) == 4
    assert sorted(f.packets for f in flows) == [1, 1, 1, 2]


def test_same_ports_swapped_is_a_different_flow_only_if_endpoints_differ(tmp_path: Path) -> None:
    # 10.0.0.5:53 -> server:1000 is not the reverse of 10.0.0.5:1000 -> server:53.
    records = [(0, udp(CLIENT, 1000, SERVER, 53)), (1, udp(CLIENT, 53, SERVER, 1000))]
    flows, _ = extract(capture(tmp_path, records))
    assert len(flows) == 2


@pytest.mark.parametrize(("gap_s", "expected"), [(60.0, 1), (60.000001, 2)])
def test_udp_idle_timeout_boundary(tmp_path: Path, gap_s: float, expected: int) -> None:
    records = [(0, udp(CLIENT, 1, SERVER, 2)), (seconds(gap_s), udp(CLIENT, 1, SERVER, 2))]
    flows, _ = extract(capture(tmp_path, records))
    assert len(flows) == expected
    if expected == 2:
        assert [f.end_reason for f in flows] == ["idle", "eof"]


def test_idle_timeout_depends_on_protocol(tmp_path: Path) -> None:
    gap = seconds(120)
    records = [
        (0, udp(CLIENT, 1, SERVER, 2)),
        (0, tcp(CLIENT, 1, SERVER, 2, ACK)),
        (0, icmp_echo(CLIENT, SERVER)),
        (gap, udp(CLIENT, 1, SERVER, 2)),
        (gap, tcp(CLIENT, 1, SERVER, 2, ACK)),
        (gap, icmp_echo(CLIENT, SERVER)),
    ]
    flows, _ = extract(capture(tmp_path, records))
    by_proto = defaultdict(list)
    for flow in flows:
        by_proto[flow.key.proto].append(flow.packets)
    assert by_proto == {6: [2], 17: [1, 1], 1: [1, 1]}


def test_configured_timeouts_are_used(tmp_path: Path) -> None:
    records = [(0, udp(CLIENT, 1, SERVER, 2)), (seconds(5), udp(CLIENT, 1, SERVER, 2))]
    flows, _ = extract(capture(tmp_path, records), FlowConfig(udp_idle_s=2))
    assert len(flows) == 2


def test_active_timeout_splits_a_long_flow(tmp_path: Path) -> None:
    # One packet every 100 s for 2000 s: never idle, but longer than 1800 s.
    records = [(seconds(100 * i), tcp(CLIENT, 1, SERVER, 2, ACK)) for i in range(21)]
    flows, _ = extract(capture(tmp_path, records))
    assert [(f.packets, f.end_reason) for f in flows] == [(19, "active"), (2, "eof")]
    assert flows[0].duration_ns == 1800 * 10**9
    assert flows[1].ts_start_ns == T0_NS + 1900 * 10**9
    assert flows[0].flow_id != flows[1].flow_id


def test_refused_connection_ends_with_rst(tmp_path: Path) -> None:
    records = [
        (0, tcp(CLIENT, 40000, SERVER, 23, SYN)),
        (1000, tcp(SERVER, 23, CLIENT, 40000, RST | ACK)),
    ]
    (flow,), _ = extract(capture(tmp_path, records))
    assert flow.end_reason == "rst"
    assert (flow.fwd.syn, flow.bwd.rst, flow.bwd.syn) == (1, 1, 0)


def test_new_syn_after_close_starts_a_new_flow(tmp_path: Path) -> None:
    records = tcp_session() + tcp_session(start=5.0)
    flows, _ = extract(capture(tmp_path, records))
    assert [(f.packets, f.end_reason) for f in flows] == [(9, "fin"), (9, "fin")]
    assert flows[1].ts_start_ns == T0_NS + 5 * 10**9


def test_new_syn_after_rst_starts_a_new_flow(tmp_path: Path) -> None:
    attempt = [tcp(CLIENT, 40000, SERVER, 23, SYN), tcp(SERVER, 23, CLIENT, 40000, RST | ACK)]
    records = [(i * 1000, frame) for i, frame in enumerate(attempt * 3)]
    flows, _ = extract(capture(tmp_path, records))
    assert [(f.packets, f.end_reason) for f in flows] == [(2, "rst")] * 3


def test_retransmitted_syn_stays_in_the_same_flow(tmp_path: Path) -> None:
    records = [(seconds(i), tcp(CLIENT, 40000, SERVER, 443, SYN)) for i in (0, 1, 3)]
    (flow,), _ = extract(capture(tmp_path, records))
    assert (flow.fwd.packets, flow.fwd.syn, flow.end_reason) == (3, 3, "eof")


def test_packets_after_close_stay_with_the_closed_flow(tmp_path: Path) -> None:
    records = [*tcp_session(), (seconds(1.0), tcp(SERVER, 443, CLIENT, 40000, ACK))]
    (flow,), _ = extract(capture(tmp_path, records))
    assert (flow.packets, flow.end_reason) == (10, "fin")


def test_closed_flow_keeps_its_reason_when_it_later_idles_out(tmp_path: Path) -> None:
    records = [*tcp_session(), (seconds(900), tcp(CLIENT, 40000, SERVER, 443, ACK))]
    flows, _ = extract(capture(tmp_path, records))
    assert [(f.packets, f.end_reason) for f in flows] == [(9, "fin"), (1, "eof")]


def test_syn_ack_seen_first_makes_its_receiver_the_initiator(tmp_path: Path) -> None:
    records = [
        (0, tcp(SERVER, 443, CLIENT, 40000, SYN | ACK)),
        (1000, tcp(CLIENT, 40000, SERVER, 443, ACK)),
    ]
    (flow,), _ = extract(capture(tmp_path, records))
    assert (flow.key.src_ip, flow.key.src_port, flow.key.dst_port) == (CLIENT, 40000, 443)
    assert (flow.fwd.packets, flow.bwd.packets, flow.bwd.syn) == (1, 1, 1)


def test_lone_syn_ack_is_a_flow_with_no_forward_packets(tmp_path: Path) -> None:
    (flow,), _ = extract(capture(tmp_path, [(0, tcp(SERVER, 443, CLIENT, 40000, SYN | ACK))]))
    assert (flow.key.src_ip, flow.fwd.packets, flow.bwd.packets) == (CLIENT, 0, 1)


def test_midstream_tcp_uses_the_first_sender_as_initiator(tmp_path: Path) -> None:
    records = [
        (0, tcp(SERVER, 443, CLIENT, 40000, PSH | ACK, b"z" * 10)),
        (1000, tcp(CLIENT, 40000, SERVER, 443, ACK)),
    ]
    (flow,), _ = extract(capture(tmp_path, records))
    assert (flow.key.src_ip, flow.key.src_port) == (SERVER, 443)


def test_icmp_request_and_reply_share_a_flow_with_zero_ports(tmp_path: Path) -> None:
    records = [(0, icmp_echo(CLIENT, SERVER)), (500, icmp_echo(SERVER, CLIENT, reply=True))]
    (flow,), _ = extract(capture(tmp_path, records))
    assert (flow.key.proto, flow.key.src_port, flow.key.dst_port) == (1, 0, 0)
    assert (flow.fwd.packets, flow.bwd.packets) == (1, 1)
    # 20 bytes of IP header, then the 8-byte ICMP header counts as payload of IP.
    assert (flow.fwd.bytes, flow.fwd.payload_bytes) == (28, 8)


def test_ipv6_flow(tmp_path: Path) -> None:
    a, b = "2001:db8::1", "2001:db8::2"
    records = [
        (0, tcp(a, 50000, b, 443, SYN)),
        (1000, tcp(b, 443, a, 50000, SYN | ACK)),
        (2000, udp(a, 50000, b, 443, b"p" * 12)),
    ]
    flows, stats = extract(capture(tmp_path, records))
    tcp_flow = next(f for f in flows if f.key.proto == 6)
    udp_flow = next(f for f in flows if f.key.proto == 17)
    assert (tcp_flow.key.src_ip, tcp_flow.key.dst_ip) == (a, b)
    # 40-byte IPv6 header + 20-byte TCP header.
    assert (tcp_flow.fwd.bytes, tcp_flow.bwd.bytes, tcp_flow.fwd.payload_bytes) == (60, 60, 0)
    assert (udp_flow.fwd.bytes, udp_flow.fwd.payload_bytes) == (40 + 8 + 12, 12)
    assert stats.flow_packets == 3


def test_ipv6_extension_headers_are_not_counted_as_payload(tmp_path: Path) -> None:
    a, b = "2001:db8::1", "2001:db8::2"
    datagram = dpkt.udp.UDP(sport=1, dport=2, data=b"p" * 12)
    datagram.ulen = 20
    # Hop-by-hop options header: next header UDP, length 0 (8 bytes), padding.
    hop_by_hop = bytes([17, 0, 1, 4, 0, 0, 0, 0])
    packet = ip_packet(a, b, 0, hop_by_hop + bytes(datagram))
    (flow,), _ = extract(capture(tmp_path, [(0, ethernet(packet))]))
    assert (flow.key.proto, flow.key.src_port, flow.key.dst_port) == (17, 1, 2)
    assert (flow.fwd.bytes, flow.fwd.payload_bytes) == (40 + 8 + 8 + 12, 12)


def test_vlan_tagged_frames_are_decoded(tmp_path: Path) -> None:
    datagram = dpkt.udp.UDP(sport=1, dport=2, data=b"abc")
    datagram.ulen = 11
    frame = ethernet(ip_packet(CLIENT, SERVER, 17, bytes(datagram)), vlan=100)
    (flow,), stats = extract(capture(tmp_path, [(0, frame)]))
    assert (flow.key.src_ip, flow.fwd.payload_bytes) == (CLIENT, 3)
    assert not stats.skipped


def test_non_ip_fragments_and_garbage_are_counted_not_dropped_silently(tmp_path: Path) -> None:
    arp = b"\xff" * 6 + b"\x02" + b"\x00" * 5 + struct.pack(">H", 0x0806) + b"\x00" * 28
    later_fragment = dpkt.ip.IP(
        src=bytes([10, 0, 0, 5]), dst=bytes([192, 0, 2, 80]), p=17, data=b"f" * 16
    )
    later_fragment.offset = 185
    truncated_ip = ethernet(b"\x45\x00\x00")
    tcp_header_cut = ethernet(ip_packet(CLIENT, SERVER, 6, b"\x00\x01\x00\x02"))
    records = [
        (0, arp),
        (1, ethernet(bytes(later_fragment))),
        (2, truncated_ip),
        (3, tcp_header_cut),
        (4, udp(CLIENT, 1, SERVER, 2)),
    ]
    flows, stats = extract(capture(tmp_path, records))
    assert len(flows) == 1
    assert stats.skipped == {"non_ip": 1, "fragment": 1, "malformed": 2}
    assert (stats.packets, stats.flow_packets) == (5, 1)


def test_first_fragment_is_counted_with_its_own_length(tmp_path: Path) -> None:
    datagram = dpkt.udp.UDP(sport=1, dport=2, data=b"f" * 16)
    datagram.ulen = 8 + 3000
    first = dpkt.ip.IP(src=bytes([10, 0, 0, 5]), dst=bytes([192, 0, 2, 80]), p=17)
    first.data = bytes(datagram)
    first.mf = 1
    (flow,), stats = extract(capture(tmp_path, [(0, ethernet(bytes(first)))]))
    assert (flow.key.src_port, flow.fwd.bytes, flow.fwd.payload_bytes) == (1, 44, 16)
    assert not stats.skipped


def test_truncated_packets_are_measured_from_their_headers(tmp_path: Path) -> None:
    frame = tcp(CLIENT, 40000, SERVER, 443, PSH | ACK, b"x" * 1000)
    # Keep Ethernet (14) + IP (20) + TCP (20) + 10 bytes of payload.
    (flow,), _ = extract(capture(tmp_path, [(0, frame)], snaplen=64))
    assert (flow.fwd.bytes, flow.fwd.payload_bytes) == (1040, 1000)


def test_segmentation_offload_packets_use_the_captured_length(tmp_path: Path) -> None:
    packet = bytearray(ip_packet(CLIENT, SERVER, 6, bytes(dpkt.tcp.TCP(sport=1, dport=2))))
    packet[2:4] = b"\x00\x00"  # total length 0, as written by a host that offloads segmentation
    (flow,), _ = extract(capture(tmp_path, [(0, ethernet(bytes(packet) + b"d" * 50))]))
    assert (flow.fwd.bytes, flow.fwd.payload_bytes) == (90, 50)


def test_out_of_order_timestamps_are_counted_and_do_not_go_negative(tmp_path: Path) -> None:
    records = [
        (seconds(2), udp(CLIENT, 1, SERVER, 2)),
        (seconds(1), udp(SERVER, 2, CLIENT, 1)),
        (seconds(3), udp(CLIENT, 1, SERVER, 2)),
    ]
    (flow,), stats = extract(capture(tmp_path, records))
    assert stats.out_of_order == 1
    assert flow.ts_start_ns == T0_NS + 10**9
    assert flow.ts_end_ns == T0_NS + 3 * 10**9
    # Only the in-order gap from 2 s to 3 s is measured.
    assert (flow.iat_count, flow.iat_min_ns, flow.iat_max_ns) == (1, 10**9, 10**9)


def test_nanosecond_capture_keeps_exact_timestamps(tmp_path: Path) -> None:
    records = [(0, udp(CLIENT, 1, SERVER, 2)), (123_457, udp(CLIENT, 1, SERVER, 2))]
    (flow,), _ = extract(capture(tmp_path, records, nanosecond=True))
    assert flow.ts_start_ns == T0_NS
    assert flow.duration_ns == 123_457_000


def test_microsecond_timestamps_survive_exactly(tmp_path: Path) -> None:
    offsets = [0, 1, 999_999, 1_000_001, 86_399_999_999]
    records = [(o, udp(CLIENT, 1000 + i, SERVER, 2)) for i, o in enumerate(offsets)]
    flows, _ = extract(capture(tmp_path, records))
    assert [f.ts_start_ns for f in flows] == [T0_NS + o * 1000 for o in offsets]


@pytest.mark.parametrize("link_type", [101, 12, 228])
def test_raw_ip_link_types(tmp_path: Path, link_type: int) -> None:
    datagram = dpkt.udp.UDP(sport=1, dport=2)
    packet = ip_packet(CLIENT, SERVER, 17, bytes(datagram))
    (flow,), stats = extract(capture(tmp_path, [(0, packet)], link_type=link_type))
    assert (flow.key.src_ip, stats.link_types) == (CLIENT, (link_type,))


def test_raw_ip_with_unknown_version_is_non_ip(tmp_path: Path) -> None:
    _, stats = extract(capture(tmp_path, [(0, b"\x00" * 20), (1, b"")], link_type=101))
    assert stats.skipped == {"non_ip": 2}


def test_linux_cooked_capture(tmp_path: Path) -> None:
    datagram = dpkt.udp.UDP(sport=1, dport=2)
    packet = ip_packet(CLIENT, SERVER, 17, bytes(datagram))
    cooked = struct.pack(">HHH8sH", 0, 1, 6, b"\x02" * 8, 0x0800) + packet
    (flow,), _ = extract(capture(tmp_path, [(0, cooked)], link_type=113))
    assert flow.key.dst_ip == SERVER


def test_loopback_capture(tmp_path: Path) -> None:
    datagram = dpkt.udp.UDP(sport=1, dport=2)
    packet = ip_packet(CLIENT, SERVER, 17, bytes(datagram))
    frame = struct.pack("<I", 2) + packet  # AF_INET
    (flow,), _ = extract(capture(tmp_path, [(0, frame)], link_type=0))
    assert flow.key.dst_ip == SERVER


def test_linux_cooked_v2_capture(tmp_path: Path) -> None:
    datagram = dpkt.udp.UDP(sport=1, dport=2)
    packet = ip_packet(CLIENT, SERVER, 17, bytes(datagram))
    cooked = struct.pack(">HHIHBB8s", 0x0800, 0, 2, 1, 0, 6, b"\x02" * 8) + packet
    (flow,), _ = extract(capture(tmp_path, [(0, cooked)], link_type=276))
    assert flow.key.dst_ip == SERVER


def test_raw_ipv6_link_type(tmp_path: Path) -> None:
    datagram = dpkt.udp.UDP(sport=1, dport=2)
    packet = ip_packet("2001:db8::1", "2001:db8::2", 17, bytes(datagram))
    (flow,), _ = extract(capture(tmp_path, [(0, packet)], link_type=229))
    assert flow.key.src_ip == "2001:db8::1"


def test_later_ipv6_fragment_is_skipped(tmp_path: Path) -> None:
    # Fragment header: next header UDP, reserved, offset 1 (in 8-byte units), id.
    fragment_header = struct.pack(">BBHI", 17, 0, 1 << 3, 7)
    packet = ip_packet("2001:db8::1", "2001:db8::2", 44, fragment_header + b"f" * 16)
    _, stats = extract(capture(tmp_path, [(0, ethernet(packet))]))
    assert stats.skipped == {"fragment": 1}


def test_cut_udp_header_and_impossible_tcp_offset_are_malformed(tmp_path: Path) -> None:
    udp_cut = ethernet(ip_packet(CLIENT, SERVER, 17, b"\x00\x01\x00\x02"))
    segment = dpkt.tcp.TCP(sport=1, dport=2)
    segment.off = 15  # claims 60 bytes of header in a 20-byte segment
    tcp_bad_offset = ethernet(ip_packet(CLIENT, SERVER, 6, bytes(segment)))
    _, stats = extract(capture(tmp_path, [(0, udp_cut), (1, tcp_bad_offset)]))
    assert stats.skipped == {"malformed": 2}


def test_unsupported_link_type_is_an_error(tmp_path: Path) -> None:
    path = capture(tmp_path, [(0, b"\x00" * 40)], link_type=105)  # 802.11
    with pytest.raises(CaptureError, match="unsupported link type 105"):
        extract(path)


def test_file_that_is_not_a_capture_is_an_error(tmp_path: Path) -> None:
    path = tmp_path / "notes.pcap"
    path.write_bytes(b"this is not a capture file at all")
    with pytest.raises(CaptureError, match="not a pcap or pcapng capture"):
        extract(path)


def test_empty_capture_has_no_flows(tmp_path: Path) -> None:
    flows, stats = extract(capture(tmp_path, []))
    assert flows == []
    assert (stats.packets, stats.flows) == (0, 0)


def test_capture_cut_off_mid_record_keeps_the_complete_packets(tmp_path: Path) -> None:
    path = capture(tmp_path, [(0, udp(CLIENT, 1, SERVER, 2)), (1, udp(CLIENT, 1, SERVER, 2))])
    data = path.read_bytes()
    path.write_bytes(data[:-45])  # leaves 5 bytes of the second record header
    flows, stats = extract(path)
    assert [f.packets for f in flows] == [1]
    assert stats.skipped == {"truncated_file": 1}


def test_pcapng_gives_the_same_flows_as_pcap(tmp_path: Path) -> None:
    records = tcp_session()
    pcap = capture(tmp_path, records)
    pcapng = tmp_path / "capture.pcapng"
    with pcapng.open("wb") as handle:
        writer = dpkt.pcapng.Writer(handle)
        for offset, frame in records:
            writer.writepkt(frame, ts=(T0 + offset) / 1_000_000)

    def comparable(path: Path) -> list[tuple[object, ...]]:
        flows, _ = extract(path)
        return [(f.key, f.ts_start_ns, f.ts_end_ns, f.fwd, f.bwd, f.end_reason) for f in flows]

    assert comparable(pcapng) == comparable(pcap)


def test_flow_ids_are_stable_and_tied_to_the_capture(tmp_path: Path) -> None:
    first = write_pcap(tmp_path / "a.pcap", tcp_session())
    same = write_pcap(tmp_path / "b.pcap", tcp_session())
    other = write_pcap(
        tmp_path / "c.pcap", [*tcp_session(), (seconds(9), udp(CLIENT, 1, SERVER, 2))]
    )

    (a,), _ = extract(first)
    (b,), _ = extract(same)
    c = extract(other)[0][0]
    assert a.flow_id == b.flow_id
    assert a.evidence_sha256 == sha256_file(first)
    assert c.key == a.key
    assert c.flow_id != a.flow_id


def test_extraction_does_not_modify_the_capture(tmp_path: Path) -> None:
    path = capture(tmp_path, tcp_session())
    before = (sha256_file(path), path.stat().st_mtime_ns)
    extract(path)
    assert (sha256_file(path), path.stat().st_mtime_ns) == before


def _random_capture(seed: int) -> tuple[list[Record], dict[tuple[int, int], list[int]]]:
    """Interleaved flows that never time out or close, plus what each should contain."""
    rng = random.Random(seed)
    records: list[Record] = []
    expected: dict[tuple[int, int], list[int]] = {}
    for index in range(60):
        proto = rng.choice([6, 17])
        sport = 20000 + index
        counts = [0, 0, 0, 0]  # fwd packets, fwd bytes, bwd packets, bwd bytes
        at = rng.randrange(0, seconds(200))
        for step in range(rng.randrange(1, 25)):
            forward = step == 0 or rng.random() < 0.6
            payload = b"p" * rng.randrange(0, 600)
            src, dst = (CLIENT, SERVER) if forward else (SERVER, CLIENT)
            ports = (sport, 8080) if forward else (8080, sport)
            if proto == 6:
                frame = tcp(src, ports[0], dst, ports[1], ACK, payload)
                size = 40 + len(payload)
            else:
                frame = udp(src, ports[0], dst, ports[1], payload)
                size = 28 + len(payload)
            records.append((at, frame))
            counts[0 if forward else 2] += 1
            counts[1 if forward else 3] += size
            at += rng.randrange(1, seconds(20))
        expected[(proto, sport)] = counts
    records.sort(key=lambda record: record[0])
    return records, expected


@pytest.mark.parametrize("seed", [1, 2, 3])
def test_interleaved_flows_match_an_independent_tally(tmp_path: Path, seed: int) -> None:
    records, expected = _random_capture(seed)
    flows, stats = extract(capture(tmp_path, records))
    found = {
        (f.key.proto, f.key.src_port): [f.fwd.packets, f.fwd.bytes, f.bwd.packets, f.bwd.bytes]
        for f in flows
    }
    assert found == expected
    assert len(flows) == 60
    assert stats.flow_packets == len(records) == sum(f.packets for f in flows)
    assert {f.end_reason for f in flows} <= {"idle", "eof"}


@pytest.mark.parametrize("interval_ns", [1, 10**18])
def test_periodic_expiry_does_not_change_the_result(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, interval_ns: int
) -> None:
    records, _ = _random_capture(seed=4)
    records += tcp_session(start=400.0) + tcp_session(start=900.0)
    records.sort(key=lambda record: record[0])
    path = capture(tmp_path, records)
    reference, _ = extract(path)
    monkeypatch.setattr(ntad.flows, "_SWEEP_INTERVAL_NS", interval_ns)
    assert extract(path)[0] == reference


def test_csv_is_complete_and_reproducible(tmp_path: Path) -> None:
    path = capture(tmp_path, [(0, udp(CLIENT, 1, SERVER, 2)), *tcp_session(start=3.0)])

    def render() -> str:
        extractor = FlowExtractor(register_evidence(path))
        out = io.StringIO()
        assert write_flows_csv(extractor.flows(path), out) == 2
        return out.getvalue()

    text = render()
    assert render() == text
    lines = text.splitlines()
    assert lines[0].split(",") == list(FLOW_COLUMNS)
    rows = {row["proto"]: row for row in csv.DictReader(io.StringIO(text))}
    assert rows["6"]["fwd_packets"] == "5"
    assert rows["6"]["bwd_payload_bytes"] == "300"
    assert rows["6"]["end_reason"] == "fin"
    assert rows["6"]["iat_count"] == "8"
    assert rows["17"]["evidence_sha256"] == sha256_file(path)


def test_csv_rows_are_written_as_flows_arrive() -> None:
    written: list[int] = []

    class Recorder(io.StringIO):
        def write(self, text: str) -> int:
            written.append(len(text))
            return super().write(text)

    def flows() -> Iterator[Flow]:
        extractor_done_rows = len(written)
        assert extractor_done_rows == 1  # only the header so far
        yield from ()

    assert write_flows_csv(flows(), Recorder()) == 0


@pytest.mark.parametrize("name", ["tcp_idle_s", "udp_idle_s", "other_idle_s", "active_s"])
@pytest.mark.parametrize("value", [0, -1])
def test_timeouts_must_be_positive(name: str, value: float) -> None:
    with pytest.raises(FlowError, match=name):
        FlowConfig(**{name: value})


def test_direction_is_kept_across_an_active_timeout_split(tmp_path: Path) -> None:
    # The first packet after the split comes from the server, which must not become the initiator.
    records = [(seconds(100 * i), tcp(CLIENT, 40000, SERVER, 443, ACK)) for i in range(19)]
    records.append((seconds(1900), tcp(SERVER, 443, CLIENT, 40000, ACK)))
    flows, _ = extract(capture(tmp_path, records))
    assert [f.end_reason for f in flows] == ["active", "eof"]
    assert [(f.key.src_ip, f.key.src_port) for f in flows] == [(CLIENT, 40000)] * 2
    assert (flows[1].fwd.packets, flows[1].bwd.packets) == (0, 1)


@pytest.mark.parametrize(("delay_s", "expected"), [(5.0, [10]), (5.000001, [9, 1])])
def test_closed_connection_collects_stray_packets_only_briefly(
    tmp_path: Path, delay_s: float, expected: list[int]
) -> None:
    closed_at = 0.560  # second FIN of tcp_session()
    stray = (seconds(closed_at + delay_s), tcp(SERVER, 443, CLIENT, 40000, ACK))
    flows, _ = extract(capture(tmp_path, [*tcp_session(), stray]))
    assert [f.packets for f in flows] == expected
    assert flows[0].end_reason == "fin"


def test_close_linger_is_configurable(tmp_path: Path) -> None:
    stray = (seconds(2), tcp(SERVER, 443, CLIENT, 40000, ACK))
    path = capture(tmp_path, [*tcp_session(), stray])
    flows, _ = extract(path, FlowConfig(tcp_close_linger_s=1))
    assert [f.packets for f in flows] == [9, 1]


def test_one_sided_fin_does_not_close_the_flow(tmp_path: Path) -> None:
    records = [
        (0, tcp(CLIENT, 40000, SERVER, 443, FIN | ACK)),
        (seconds(30), tcp(SERVER, 443, CLIENT, 40000, PSH | ACK, b"late")),
    ]
    (flow,), _ = extract(capture(tmp_path, records))
    assert (flow.packets, flow.end_reason) == (2, "eof")


def test_reset_after_fin_keeps_the_first_close_reason(tmp_path: Path) -> None:
    records = [*tcp_session(), (seconds(1), tcp(CLIENT, 40000, SERVER, 443, RST))]
    (flow,), _ = extract(capture(tmp_path, records))
    assert (flow.packets, flow.end_reason, flow.fwd.rst) == (10, "fin", 1)


def test_sctp_flows_are_separated_by_port(tmp_path: Path) -> None:
    def sctp(sport: int) -> bytes:
        return ethernet(ip_packet(CLIENT, SERVER, 132, struct.pack(">HHII", sport, 9, 1, 0)))

    flows, _ = extract(capture(tmp_path, [(0, sctp(1)), (1, sctp(2)), (2, sctp(1))]))
    assert sorted(f.packets for f in flows) == [1, 2]


def test_urgent_flag_is_counted(tmp_path: Path) -> None:
    (flow,), _ = extract(capture(tmp_path, [(0, tcp(CLIENT, 1, SERVER, 2, ACK | 0x20))]))
    assert (flow.fwd.urg, flow.fwd.ack) == (1, 1)


def test_late_packet_inside_the_flow_does_not_move_its_start_or_end(tmp_path: Path) -> None:
    records = [(seconds(t), udp(CLIENT, 1, SERVER, 2)) for t in (0, 2, 1)]
    (flow,), stats = extract(capture(tmp_path, records))
    assert stats.out_of_order == 1
    assert (flow.ts_start_ns, flow.ts_end_ns) == (T0_NS, T0_NS + 2 * 10**9)


def test_gap_statistics_add_up_to_the_duration_for_ordered_flows(tmp_path: Path) -> None:
    (flow,), _ = extract(capture(tmp_path, tcp_session()))
    assert (flow.iat_count, flow.iat_sum_ns) == (flow.packets - 1, flow.duration_ns)


def test_reconnects_within_one_clock_tick_get_distinct_flow_ids(tmp_path: Path) -> None:
    attempt = [tcp(CLIENT, 40000, SERVER, 23, SYN), tcp(SERVER, 23, CLIENT, 40000, RST | ACK)]
    flows, _ = extract(capture(tmp_path, [(0, frame) for frame in attempt * 3]))
    assert [f.packets for f in flows] == [2, 2, 2]
    assert len({f.ts_start_ns for f in flows}) == 1
    assert len({f.flow_id for f in flows}) == 3


def test_capture_that_is_not_in_time_order_is_refused(tmp_path: Path) -> None:
    records = [(seconds(7200), udp(CLIENT, 1, SERVER, 2)), (0, udp(CLIENT, 1, SERVER, 2))]
    with pytest.raises(FlowError, match=r"not in time order.*7200\.000 s older.*reordercap"):
        extract(capture(tmp_path, records))


@pytest.mark.parametrize(("behind_s", "accepted"), [(1.0, True), (1.000001, False)])
def test_disorder_tolerance_boundary(tmp_path: Path, behind_s: float, accepted: bool) -> None:
    records = [
        (seconds(10), udp(CLIENT, 1, SERVER, 2)),
        (seconds(10 - behind_s), udp(CLIENT, 3, SERVER, 4)),
    ]
    path = capture(tmp_path, records)
    if accepted:
        assert len(extract(path)[0]) == 2
    else:
        with pytest.raises(FlowError, match="not in time order"):
            extract(path)
    assert len(extract(path, FlowConfig(max_disorder_s=5))[0]) == 2


@pytest.mark.parametrize("interval_ns", [1, 10**18])
def test_expiry_of_slightly_disordered_traffic_does_not_depend_on_the_sweep(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, interval_ns: int
) -> None:
    # Flow A idles out because flow B has moved time on, then A's late packet arrives.
    records = [
        (0, udp(CLIENT, 1, SERVER, 2)),
        (seconds(60.5), udp(CLIENT, 3, SERVER, 4)),
        (seconds(59.9), udp(CLIENT, 1, SERVER, 2)),
        (seconds(130), udp(CLIENT, 3, SERVER, 4)),
    ]
    path = capture(tmp_path, records)
    reference = [(f.key.src_port, f.packets, f.end_reason) for f in extract(path)[0]]
    monkeypatch.setattr(ntad.flows, "_SWEEP_INTERVAL_NS", interval_ns)
    assert [(f.key.src_port, f.packets, f.end_reason) for f in extract(path)[0]] == reference


def test_fin_seen_before_an_active_timeout_split_still_closes_the_flow(tmp_path: Path) -> None:
    records = [(seconds(100 * i), tcp(CLIENT, 40000, SERVER, 443, ACK)) for i in range(18)]
    records.append((seconds(1799), tcp(CLIENT, 40000, SERVER, 443, FIN | ACK)))
    records.append((seconds(1801), tcp(SERVER, 443, CLIENT, 40000, FIN | ACK)))
    flows, _ = extract(capture(tmp_path, records))
    assert [(f.packets, f.end_reason) for f in flows] == [(19, "active"), (1, "fin")]


def _fragments(payload_len: int, ident: int = 77) -> list[bytes]:
    """A UDP datagram split into 3 IPv4 fragments of at most 1480 payload bytes."""
    datagram = dpkt.udp.UDP(sport=5000, dport=6000, data=b"f" * payload_len)
    datagram.ulen = 8 + payload_len
    data = bytes(datagram)
    frames = []
    for start in range(0, len(data), 1480):
        piece = dpkt.ip.IP(src=bytes([10, 0, 0, 5]), dst=bytes([192, 0, 2, 80]), p=17, id=ident)
        piece.data = data[start : start + 1480]
        piece.offset = start
        piece.mf = int(start + 1480 < len(data))
        frames.append(ethernet(bytes(piece)))
    return frames


def test_all_fragments_of_a_datagram_are_counted_in_its_flow(tmp_path: Path) -> None:
    frames = _fragments(3040)
    assert len(frames) == 3
    (flow,), stats = extract(capture(tmp_path, [(i, f) for i, f in enumerate(frames)]))
    assert (flow.key.src_port, flow.key.dst_port, flow.key.proto) == (5000, 6000, 17)
    # 3048 bytes of UDP in three IP packets, each with its own 20-byte header.
    assert (flow.fwd.packets, flow.fwd.bytes, flow.fwd.payload_bytes) == (3, 3048 + 60, 3040)
    assert not stats.skipped


def test_fragments_without_their_first_fragment_are_skipped(tmp_path: Path) -> None:
    frames = _fragments(3040)
    records = [(0, frames[1]), (1, frames[2]), (2, frames[0])]
    (flow,), stats = extract(capture(tmp_path, records))
    assert flow.fwd.packets == 1
    assert stats.skipped == {"fragment": 2}


def test_fragment_trains_do_not_leak_into_each_other(tmp_path: Path) -> None:
    first, second = _fragments(3040, ident=1), _fragments(3040, ident=2)
    records = [(i, f) for i, f in enumerate([*first, second[1]])]
    (flow,), stats = extract(capture(tmp_path, records))
    assert flow.fwd.packets == 3
    assert stats.skipped == {"fragment": 1}
    # The last fragment of a train forgets it, so a stray duplicate is not counted.
    (flow,), stats = extract(capture(tmp_path, [(i, f) for i, f in enumerate([*first, first[2]])]))
    assert (flow.fwd.packets, stats.skipped) == (3, {"fragment": 1})


def test_ipv6_fragments_are_counted_in_their_flow(tmp_path: Path) -> None:
    a, b = "2001:db8::1", "2001:db8::2"
    datagram = dpkt.udp.UDP(sport=5000, dport=6000, data=b"f" * 24)
    datagram.ulen = 32 + 16
    first = ip_packet(a, b, 44, struct.pack(">BBHI", 17, 0, 1, 9) + bytes(datagram))
    last = ip_packet(a, b, 44, struct.pack(">BBHI", 17, 0, 4 << 3, 9) + b"f" * 16)
    stray = ip_packet(a, b, 44, struct.pack(">BBHI", 17, 0, 4 << 3, 10) + b"f" * 16)
    records = [(0, ethernet(first)), (1, ethernet(last)), (2, ethernet(stray))]
    (flow,), stats = extract(capture(tmp_path, records))
    assert (flow.key.src_port, flow.fwd.packets) == (5000, 2)
    assert flow.fwd.bytes == (40 + 8 + 32) + (40 + 8 + 16)
    assert flow.fwd.payload_bytes == 24 + 16
    assert stats.skipped == {"fragment": 1}


def test_many_unfinished_fragment_trains_are_bounded(tmp_path: Path) -> None:
    def first_fragment(ident: int) -> bytes:
        return _fragments(3040, ident=ident)[0]

    records = [(i, first_fragment(i)) for i in range(ntad.capture._MAX_FRAGMENT_TRAINS + 5)]
    records.append((len(records), _fragments(3040, ident=0)[1]))  # its train was forgotten
    records.append((len(records), _fragments(3040, ident=4100)[1]))  # this one is remembered
    (flow,), stats = extract(capture(tmp_path, records))
    assert flow.fwd.packets == len(records) - 1
    assert stats.skipped == {"fragment": 1}


def test_flows_read_back_from_csv_equal_the_originals(tmp_path: Path) -> None:
    records = [*tcp_session(), (seconds(2), udp(CLIENT, 5353, SERVER, 53, b"query"))]
    flows, _ = extract(capture(tmp_path, records))
    assert len(flows) == 2
    out = io.StringIO()
    write_flows_csv(flows, out)

    assert list(read_flows_csv(io.StringIO(out.getvalue()))) == flows


def test_reading_a_damaged_flow_csv_fails_with_the_line(tmp_path: Path) -> None:
    flows, _ = extract(capture(tmp_path, tcp_session()))
    out = io.StringIO()
    write_flows_csv(flows, out)
    header, row = out.getvalue().splitlines()

    for text in ("", "flow_id,label\n"):
        with pytest.raises(FlowError, match="not a flow CSV"):
            list(read_flows_csv(io.StringIO(text)))
    with pytest.raises(FlowError, match="line 2: expected"):
        list(read_flows_csv(io.StringIO(f"{header}\n{row},1\n")))
    not_a_number = row.rsplit(",", 1)[0] + ",x"
    with pytest.raises(FlowError, match="line 2: invalid literal"):
        list(read_flows_csv(io.StringIO(f"{header}\n{not_a_number}\n")))
    bad_reason = row.replace(f",{flows[0].end_reason},", ",melted,")
    with pytest.raises(FlowError, match="line 2: end_reason"):
        list(read_flows_csv(io.StringIO(f"{header}\n{bad_reason}\n")))


def test_evidence_hashes_are_distinct_and_sorted(tmp_path: Path) -> None:
    first, _ = extract(capture(tmp_path, tcp_session()))
    second, _ = extract(write_pcap(tmp_path / "other.pcap", tcp_session(sport=40001)))
    hashes = evidence_hashes([*second, *first, *second])
    assert hashes == sorted({first[0].evidence_sha256, second[0].evidence_sha256})
    assert len(hashes) == 2
