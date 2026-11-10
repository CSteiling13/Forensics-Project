"""Packets to bidirectional flows.

A flow is the set of packets sharing a 5-tuple in either direction. It ends on an idle
timeout, on an active timeout, or for TCP shortly after the connection closes. Only
counters are kept per flow, so memory grows with concurrent flows, not with packets.
"""

from __future__ import annotations

import csv
import ipaddress
from collections import Counter
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import TextIO

from ntad.capture import TCP, UDP, CaptureReader, Packet
from ntad.contracts import DirectionStats, EvidenceFile, Flow, FlowKey, flow_id
from ntad.integrity import open_evidence

_FIN = 0x01
_SYN = 0x02
_RST = 0x04
_PSH = 0x08
_ACK = 0x10
_URG = 0x20
_SYN_ACK = _SYN | _ACK
_SWEEP_INTERVAL_NS = 60 * 10**9

# Endpoints in sorted order, then protocol: the same for both directions of a flow.
_TableKey = tuple[bytes, int, bytes, int, int]


@lru_cache(maxsize=65536)
def _ip_text(packed: bytes) -> str:
    return str(ipaddress.ip_address(packed))


class FlowError(ValueError):
    pass


@dataclass(frozen=True, slots=True)
class FlowConfig:
    """Timeouts in seconds of capture time."""

    tcp_idle_s: float = 300.0
    udp_idle_s: float = 60.0
    other_idle_s: float = 60.0
    active_s: float = 1800.0
    # How long a closed TCP connection still collects stray packets.
    tcp_close_linger_s: float = 5.0

    def __post_init__(self) -> None:
        for name in self.__dataclass_fields__:
            if getattr(self, name) <= 0:
                raise FlowError(f"{name} must be positive, got {getattr(self, name)}")


@dataclass(slots=True)
class CaptureStats:
    link_types: tuple[int, ...] = ()
    packets: int = 0  # every packet record in the capture
    flow_packets: int = 0  # packets assigned to a flow
    flows: int = 0
    out_of_order: int = 0  # packets timestamped before the previous packet of their flow
    skipped: Counter[str] = field(default_factory=Counter)  # reason -> packets


class _Direction:
    __slots__ = tuple(DirectionStats.__dataclass_fields__)

    def __init__(self) -> None:
        self.packets = self.bytes = self.payload_bytes = 0
        self.len_min = self.len_max = self.len_sq_sum = 0
        self.syn = self.fin = self.rst = self.psh = self.ack = self.urg = 0

    def add(self, ip_len: int, payload_len: int, flags: int) -> None:
        if self.packets == 0 or ip_len < self.len_min:
            self.len_min = ip_len
        if ip_len > self.len_max:
            self.len_max = ip_len
        self.len_sq_sum += ip_len * ip_len
        self.packets += 1
        self.bytes += ip_len
        self.payload_bytes += payload_len
        if flags:
            if flags & _ACK:
                self.ack += 1
            if flags & _PSH:
                self.psh += 1
            if flags & _SYN:
                self.syn += 1
            if flags & _FIN:
                self.fin += 1
            if flags & _RST:
                self.rst += 1
            if flags & _URG:
                self.urg += 1

    def freeze(self) -> DirectionStats:
        return DirectionStats(**{name: getattr(self, name) for name in self.__slots__})


class _OpenFlow:
    __slots__ = (
        "bwd",
        "closed",
        "closed_at",
        "dport",
        "dst",
        "fwd",
        "iat_max",
        "iat_min",
        "iat_sq_sum",
        "packets",
        "proto",
        "sport",
        "src",
        "ts_last",
        "ts_start",
    )

    def __init__(self, src: bytes, sport: int, dst: bytes, dport: int, proto: int, ts: int) -> None:
        self.src, self.sport, self.dst, self.dport, self.proto = src, sport, dst, dport, proto
        self.ts_start = self.ts_last = ts
        self.fwd = _Direction()
        self.bwd = _Direction()
        self.packets = 0
        self.iat_min = self.iat_max = self.iat_sq_sum = 0
        self.closed: str | None = None  # "fin" or "rst" once the connection is over
        self.closed_at = 0


class FlowExtractor:
    """Reads one capture. `stats` is complete once `flows()` is exhausted."""

    def __init__(self, evidence: EvidenceFile, config: FlowConfig | None = None) -> None:
        self.evidence = evidence
        self.config = config = config or FlowConfig()
        self.stats = CaptureStats()
        self._table: dict[_TableKey, _OpenFlow] = {}
        self._now = 0  # latest packet timestamp seen
        self._tcp_idle = int(config.tcp_idle_s * 10**9)
        self._udp_idle = int(config.udp_idle_s * 10**9)
        self._other_idle = int(config.other_idle_s * 10**9)
        self._active = int(config.active_s * 10**9)
        self._linger = int(config.tcp_close_linger_s * 10**9)

    def flows(self, path: Path) -> Iterator[Flow]:
        """Yield flows as they end. The order follows the capture, not start time."""
        stats = self.stats
        with open_evidence(path) as handle:
            reader = CaptureReader(handle)
            stats.skipped = reader.skipped
            next_sweep = None
            for packet in reader:
                ended = self._add(packet)
                if ended is not None:
                    yield ended
                if next_sweep is None:
                    next_sweep = self._now + _SWEEP_INTERVAL_NS
                elif self._now >= next_sweep:
                    yield from self._sweep()
                    next_sweep = self._now + _SWEEP_INTERVAL_NS
            stats.packets = reader.packets
            stats.link_types = tuple(reader.link_types)
        yield from self._sweep(final=True)

    def _idle(self, proto: int) -> int:
        if proto == TCP:
            return self._tcp_idle
        return self._udp_idle if proto == UDP else self._other_idle

    def _add(self, packet: Packet) -> Flow | None:
        ts, src, sport, dst, dport, proto, ip_len, payload_len, flags = packet
        if ts > self._now:
            self._now = ts
        if (src, sport) <= (dst, dport):
            key = (src, sport, dst, dport, proto)
        else:
            key = (dst, dport, src, sport, proto)

        ended = None
        flow = self._table.get(key)
        if flow is not None:
            reason = None
            if flow.closed is not None:
                # A fresh SYN means the port pair is being reused for a new connection.
                if flags & _SYN_ACK == _SYN or ts - flow.closed_at > self._linger:
                    reason = flow.closed
            elif ts - flow.ts_last > self._idle(proto):
                reason = "idle"
            elif ts - flow.ts_start > self._active:
                reason = "active"
            if reason is not None:
                ended = self._finish(key, flow, reason)
                if reason == "active":
                    # The next record of the same conversation keeps its direction.
                    flow = _OpenFlow(flow.src, flow.sport, flow.dst, flow.dport, proto, ts)
                    self._table[key] = flow
                else:
                    flow = None
        if flow is None:
            # A capture that starts mid-handshake shows the SYN-ACK first: its sender is the server.
            if flags & _SYN_ACK == _SYN_ACK:
                flow = _OpenFlow(dst, dport, src, sport, proto, ts)
            else:
                flow = _OpenFlow(src, sport, dst, dport, proto, ts)
            self._table[key] = flow

        if flow.packets:
            gap = ts - flow.ts_last
            if gap < 0:
                self.stats.out_of_order += 1
                gap = 0
                if ts < flow.ts_start:
                    flow.ts_start = ts
            else:
                flow.ts_last = ts
            if flow.packets == 1 or gap < flow.iat_min:
                flow.iat_min = gap
            if gap > flow.iat_max:
                flow.iat_max = gap
            flow.iat_sq_sum += gap * gap
        flow.packets += 1
        if src == flow.src and sport == flow.sport:
            flow.fwd.add(ip_len, payload_len, flags)
        else:
            flow.bwd.add(ip_len, payload_len, flags)
        if flags & (_FIN | _RST) and flow.closed is None:
            if flags & _RST:
                flow.closed, flow.closed_at = "rst", ts
            elif flow.fwd.fin and flow.bwd.fin:
                flow.closed, flow.closed_at = "fin", ts
        self.stats.flow_packets += 1
        return ended

    def _sweep(self, final: bool = False) -> Iterator[Flow]:
        now = self._now
        for key, flow in list(self._table.items()):
            if flow.closed is not None:
                if final or now - flow.closed_at > self._linger:
                    yield self._finish(key, flow, flow.closed)
            elif now - flow.ts_last > self._idle(flow.proto):
                yield self._finish(key, flow, "idle")
            elif final:
                yield self._finish(key, flow, "eof")

    def _finish(self, key: _TableKey, flow: _OpenFlow, reason: str) -> Flow:
        del self._table[key]
        self.stats.flows += 1
        flow_key = FlowKey(
            src_ip=_ip_text(flow.src),
            src_port=flow.sport,
            dst_ip=_ip_text(flow.dst),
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
