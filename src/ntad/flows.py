"""Packets to bidirectional flows.

A flow is the set of packets sharing a 5-tuple in either direction, bounded by an idle
timeout, an active timeout, and for TCP a new SYN after the connection closed. Only
counters are kept per flow, so memory grows with concurrent flows, not with packets.
"""

from __future__ import annotations

import csv
import ipaddress
from collections import Counter
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from decimal import Decimal
from pathlib import Path
from typing import BinaryIO, TextIO

import dpkt

from ntad.contracts import DirectionStats, EvidenceFile, Flow, FlowKey, flow_id
from ntad.integrity import open_evidence

TCP = 6
UDP = 17

_PCAPNG_MAGIC = b"\x0a\x0d\x0d\x0a"
_LINKTYPE_ETHERNET = 1
_IP_ETHERTYPES = (0x0800, 0x86DD)
_LINKTYPE_NULL = (0, 108)
_LINKTYPE_SLL = 113
_LINKTYPE_SLL2 = 276
_LINKTYPE_RAW_IP = (12, 14, 101, 228, 229)
_IP6_FRAGMENT = 44
_SWEEP_INTERVAL_NS = 60 * 10**9

# (lower endpoint, higher endpoint, protocol): the same for both directions of a flow.
_TableKey = tuple[bytes, int, bytes, int, int]


class FlowError(ValueError):
    pass


@dataclass(frozen=True, slots=True)
class FlowConfig:
    """Timeouts in seconds of capture time."""

    tcp_idle_s: float = 300.0
    udp_idle_s: float = 60.0
    other_idle_s: float = 60.0
    active_s: float = 1800.0

    def __post_init__(self) -> None:
        for name in ("tcp_idle_s", "udp_idle_s", "other_idle_s", "active_s"):
            if getattr(self, name) <= 0:
                raise FlowError(f"{name} must be positive, got {getattr(self, name)}")

    def idle_ns(self, proto: int) -> int:
        if proto == TCP:
            return int(self.tcp_idle_s * 10**9)
        if proto == UDP:
            return int(self.udp_idle_s * 10**9)
        return int(self.other_idle_s * 10**9)

    @property
    def active_ns(self) -> int:
        return int(self.active_s * 10**9)


@dataclass(slots=True)
class CaptureStats:
    link_type: int = -1
    packets: int = 0  # every record in the capture
    flow_packets: int = 0  # packets assigned to a flow
    flows: int = 0
    out_of_order: int = 0  # packets timestamped before the previous packet of their flow
    skipped: Counter[str] = field(default_factory=Counter)  # reason -> packets


@dataclass(frozen=True, slots=True)
class _Packet:
    ts_ns: int
    src: bytes
    sport: int
    dst: bytes
    dport: int
    proto: int
    ip_len: int
    payload_len: int
    tcp_flags: int


class _Direction:
    __slots__ = tuple(DirectionStats.__dataclass_fields__)

    def __init__(self) -> None:
        self.packets = self.bytes = self.payload_bytes = 0
        self.len_min = self.len_max = self.len_sq_sum = 0
        self.syn = self.fin = self.rst = self.psh = self.ack = self.urg = 0

    def add(self, packet: _Packet) -> None:
        length = packet.ip_len
        self.len_min = length if self.packets == 0 else min(self.len_min, length)
        self.len_max = max(self.len_max, length)
        self.len_sq_sum += length * length
        self.packets += 1
        self.bytes += length
        self.payload_bytes += packet.payload_len
        flags = packet.tcp_flags
        self.syn += bool(flags & dpkt.tcp.TH_SYN)
        self.fin += bool(flags & dpkt.tcp.TH_FIN)
        self.rst += bool(flags & dpkt.tcp.TH_RST)
        self.psh += bool(flags & dpkt.tcp.TH_PUSH)
        self.ack += bool(flags & dpkt.tcp.TH_ACK)
        self.urg += bool(flags & dpkt.tcp.TH_URG)

    def freeze(self) -> DirectionStats:
        return DirectionStats(**{name: getattr(self, name) for name in self.__slots__})


class _OpenFlow:
    __slots__ = (
        "bwd",
        "dport",
        "dst",
        "fwd",
        "iat_max",
        "iat_min",
        "iat_sq_sum",
        "proto",
        "sport",
        "src",
        "ts_last",
        "ts_start",
    )

    def __init__(self, first: _Packet) -> None:
        # A capture that starts mid-handshake shows the SYN-ACK first: its sender is the server.
        syn_ack = dpkt.tcp.TH_SYN | dpkt.tcp.TH_ACK
        ends = (first.src, first.sport, first.dst, first.dport)
        if first.tcp_flags & syn_ack == syn_ack:
            ends = (first.dst, first.dport, first.src, first.sport)
        self.src, self.sport, self.dst, self.dport = ends
        self.proto = first.proto
        self.ts_start = self.ts_last = first.ts_ns
        self.fwd = _Direction()
        self.bwd = _Direction()
        self.iat_min = self.iat_max = self.iat_sq_sum = 0

    @property
    def packets(self) -> int:
        return self.fwd.packets + self.bwd.packets

    def add(self, packet: _Packet) -> bool:
        """Add a packet. Returns False if it was timestamped before the previous one."""
        in_order = True
        if self.packets:
            gap = packet.ts_ns - self.ts_last
            if gap < 0:
                in_order = False
                gap = 0
            self.iat_min = gap if self.packets == 1 else min(self.iat_min, gap)
            self.iat_max = max(self.iat_max, gap)
            self.iat_sq_sum += gap * gap
        self.ts_start = min(self.ts_start, packet.ts_ns)
        self.ts_last = max(self.ts_last, packet.ts_ns)
        forward = (packet.src, packet.sport) == (self.src, self.sport)
        (self.fwd if forward else self.bwd).add(packet)
        return in_order

    def close_reason(self) -> str | None:
        if self.fwd.rst or self.bwd.rst:
            return "rst"
        if self.fwd.fin and self.bwd.fin:
            return "fin"
        return None


def _timestamp_ns(ts: float | Decimal) -> int:
    if isinstance(ts, Decimal):  # nanosecond-resolution pcap
        return int(ts * 10**9)
    # dpkt gives other timestamps as float seconds, which cannot hold nanoseconds at
    # current epoch values. Rounding to the microsecond recovers a microsecond capture exactly.
    return round(ts * 10**6) * 1000


def _ip_layer(link_type: int, frame: bytes) -> object:
    if link_type == _LINKTYPE_ETHERNET:
        eth = dpkt.ethernet.Ethernet(frame)
        # dpkt leaves the payload as bytes when the IP header does not parse.
        if eth.type in _IP_ETHERTYPES and isinstance(eth.data, bytes):
            raise dpkt.UnpackError("bad IP header")
        return eth.data
    if link_type == _LINKTYPE_SLL:
        return dpkt.sll.SLL(frame).data
    if link_type == _LINKTYPE_SLL2:
        return dpkt.sll2.SLL2(frame).data
    if link_type in _LINKTYPE_NULL:
        return dpkt.loopback.Loopback(frame).data
    version = frame[0] >> 4 if frame else 0
    if version == 4:
        return dpkt.ip.IP(frame)
    if version == 6:
        return dpkt.ip6.IP6(frame)
    return None


def _decode(link_type: int, ts_ns: int, frame: bytes) -> _Packet | str:
    """Return the packet, or the reason it cannot belong to a flow."""
    try:
        ip = _ip_layer(link_type, frame)
    except (dpkt.UnpackError, IndexError, ValueError):
        return "malformed"

    if isinstance(ip, dpkt.ip.IP):
        if ip.offset:
            return "fragment"
        proto = ip.p
        # ip.len is 0 when the capturing host offloaded segmentation to the NIC.
        ip_len = ip.len or len(ip)
        transport_len = ip_len - ip.hl * 4
    elif isinstance(ip, dpkt.ip6.IP6):
        fragment = ip.extension_hdrs.get(_IP6_FRAGMENT)
        if fragment is not None and fragment.frag_off:
            return "fragment"
        proto = ip.p
        ip_len = 40 + ip.plen if ip.plen else len(ip)
        transport_len = ip_len - 40 - sum(h.length for h in ip.all_extension_headers)
    else:
        return "non_ip"

    transport = ip.data
    sport = dport = flags = 0
    if proto == TCP:
        if not isinstance(transport, dpkt.tcp.TCP):
            return "malformed"
        sport, dport, flags = transport.sport, transport.dport, transport.flags
        payload_len = transport_len - transport.off * 4
    elif proto == UDP:
        if not isinstance(transport, dpkt.udp.UDP):
            return "malformed"
        sport, dport = transport.sport, transport.dport
        payload_len = transport_len - 8
    else:
        payload_len = transport_len
    if payload_len < 0:
        return "malformed"
    return _Packet(ts_ns, ip.src, sport, ip.dst, dport, proto, ip_len, payload_len, flags)


def _reader(handle: BinaryIO) -> tuple[Iterable[tuple[float | Decimal, bytes]], int]:
    magic = handle.read(4)
    handle.seek(0)
    try:
        reader = dpkt.pcapng.Reader(handle) if magic == _PCAPNG_MAGIC else dpkt.pcap.Reader(handle)
    except (ValueError, dpkt.UnpackError) as exc:
        raise FlowError(f"not a pcap or pcapng capture: {exc}") from exc
    return reader, reader.datalink()


class FlowExtractor:
    """Reads one capture. `stats` is complete once `flows()` is exhausted."""

    def __init__(self, evidence: EvidenceFile, config: FlowConfig | None = None) -> None:
        self.evidence = evidence
        self.config = config or FlowConfig()
        self.stats = CaptureStats()
        self._table: dict[_TableKey, _OpenFlow] = {}
        self._now = 0  # latest packet timestamp seen

    def flows(self, path: Path) -> Iterator[Flow]:
        """Yield flows as they end. The order follows the capture, not start time."""
        with open_evidence(path) as handle:
            records, link_type = _reader(handle)
            self.stats.link_type = link_type
            supported = (_LINKTYPE_ETHERNET, _LINKTYPE_SLL, _LINKTYPE_SLL2)
            if link_type not in supported + _LINKTYPE_NULL + _LINKTYPE_RAW_IP:
                raise FlowError(f"unsupported link type {link_type}")
            next_sweep = None
            try:
                for ts, frame in records:
                    self.stats.packets += 1
                    packet = _decode(link_type, _timestamp_ns(ts), frame)
                    if isinstance(packet, str):
                        self.stats.skipped[packet] += 1
                        continue
                    yield from self._add(packet)
                    if next_sweep is None:
                        next_sweep = self._now + _SWEEP_INTERVAL_NS
                    elif self._now >= next_sweep:
                        yield from self._sweep()
                        next_sweep = self._now + _SWEEP_INTERVAL_NS
            except (dpkt.NeedData, dpkt.UnpackError):
                # The file ends inside a record, as when a capture is cut off.
                self.stats.skipped["truncated_file"] += 1
        yield from self._sweep(final=True)

    def _add(self, packet: _Packet) -> Iterator[Flow]:
        self._now = max(self._now, packet.ts_ns)
        a, b = (packet.src, packet.sport), (packet.dst, packet.dport)
        key = (*min(a, b), *max(a, b), packet.proto)
        flow = self._table.get(key)
        if flow is not None:
            reason = self._ended_before(flow, packet)
            if reason is not None:
                yield self._finish(key, flow, reason)
                flow = None
        if flow is None:
            flow = self._table[key] = _OpenFlow(packet)
        if not flow.add(packet):
            self.stats.out_of_order += 1
        self.stats.flow_packets += 1

    def _ended_before(self, flow: _OpenFlow, packet: _Packet) -> str | None:
        closed = flow.close_reason()
        if packet.ts_ns - flow.ts_last > self.config.idle_ns(flow.proto):
            return closed or "idle"
        new_syn = packet.tcp_flags & (dpkt.tcp.TH_SYN | dpkt.tcp.TH_ACK) == dpkt.tcp.TH_SYN
        if closed and new_syn:  # the port pair is being reused
            return closed
        if packet.ts_ns - flow.ts_start > self.config.active_ns:
            return "active"
        return None

    def _sweep(self, final: bool = False) -> Iterator[Flow]:
        for key, flow in list(self._table.items()):
            closed = flow.close_reason()
            if self._now - flow.ts_last > self.config.idle_ns(flow.proto):
                yield self._finish(key, flow, closed or "idle")
            elif final:
                yield self._finish(key, flow, closed or "eof")

    def _finish(self, key: _TableKey, flow: _OpenFlow, reason: str) -> Flow:
        del self._table[key]
        self.stats.flows += 1
        flow_key = FlowKey(
            src_ip=str(ipaddress.ip_address(flow.src)),
            src_port=flow.sport,
            dst_ip=str(ipaddress.ip_address(flow.dst)),
            dst_port=flow.dport,
            proto=flow.proto,
        )
        return Flow(
            flow_id=flow_id(flow_key, flow.ts_start, self.evidence.sha256),
            evidence_sha256=self.evidence.sha256,
            key=flow_key,
            ts_start_ns=flow.ts_start,
            ts_end_ns=flow.ts_last,
            fwd=flow.fwd.freeze(),
            bwd=flow.bwd.freeze(),
            iat_min_ns=flow.iat_min,
            iat_max_ns=flow.iat_max,
            iat_sq_sum_ns2=flow.iat_sq_sum,
            end_reason=reason,
        )


_DIRECTION_FIELDS = tuple(DirectionStats.__dataclass_fields__)
FLOW_COLUMNS = (
    "flow_id",
    "evidence_sha256",
    "src_ip",
    "src_port",
    "dst_ip",
    "dst_port",
    "proto",
    "ts_start_ns",
    "ts_end_ns",
    "end_reason",
    *(f"fwd_{name}" for name in _DIRECTION_FIELDS),
    *(f"bwd_{name}" for name in _DIRECTION_FIELDS),
    "iat_min_ns",
    "iat_max_ns",
    "iat_sq_sum_ns2",
)


def write_flows_csv(flows: Iterable[Flow], out: TextIO) -> int:
    """Write flows sorted by start time, then ID, so the same input gives the same file."""
    writer = csv.writer(out, lineterminator="\n")
    writer.writerow(FLOW_COLUMNS)
    ordered = sorted(flows, key=lambda f: (f.ts_start_ns, f.flow_id))
    for flow in ordered:
        k = flow.key
        writer.writerow(
            [
                flow.flow_id,
                flow.evidence_sha256,
                k.src_ip,
                k.src_port,
                k.dst_ip,
                k.dst_port,
                k.proto,
                flow.ts_start_ns,
                flow.ts_end_ns,
                flow.end_reason,
                *(getattr(flow.fwd, name) for name in _DIRECTION_FIELDS),
                *(getattr(flow.bwd, name) for name in _DIRECTION_FIELDS),
                flow.iat_min_ns,
                flow.iat_max_ns,
                flow.iat_sq_sum_ns2,
            ]
        )
    return len(ordered)
