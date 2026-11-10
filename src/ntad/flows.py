"""Packets to bidirectional flows.

A flow is the set of packets sharing a 5-tuple in either direction. It ends on an idle
timeout, on an active timeout, or for TCP shortly after the connection closes. Only
counters are kept per flow and finished flows are handed on at once, so memory grows
with concurrent flows, not with packets or with the length of the capture.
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
from ntad.contracts import NS_PER_S, DirectionStats, EvidenceFile, Flow, FlowKey, flow_id
from ntad.integrity import open_evidence

_FIN = 0x01
_SYN = 0x02
_RST = 0x04
_PSH = 0x08
_ACK = 0x10
_URG = 0x20
_SYN_ACK = _SYN | _ACK
_SWEEP_INTERVAL_NS = 60 * NS_PER_S

# Endpoints in sorted order, then protocol: the same for both directions of a flow.
_TableKey = tuple[bytes, int, bytes, int, int]


@lru_cache(maxsize=65536)
def _ip_text(packed: bytes) -> str:
    return str(ipaddress.ip_address(packed))


class FlowError(ValueError):
    pass


@dataclass(frozen=True, slots=True)
class FlowConfig:
    """Timeouts and tolerated disorder, in seconds of capture time."""

    tcp_idle_s: float = 300.0
    udp_idle_s: float = 60.0
    other_idle_s: float = 60.0
    active_s: float = 1800.0
    # How long a closed TCP connection still collects stray packets.
    tcp_close_linger_s: float = 5.0
    # How far behind the latest timestamp a packet may be. Flow assembly assumes time
    # order, so anything worse is refused instead of guessed at.
    max_disorder_s: float = 1.0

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
        "fins",
        "fwd",
        "iat_count",
        "iat_max",
        "iat_min",
        "iat_sq_sum",
        "iat_sum",
        "packets",
        "proto",
        "repeat",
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
        self.iat_count = self.iat_sum = self.iat_min = self.iat_max = self.iat_sq_sum = 0
        self.fins = 0  # bit 0: initiator sent FIN, bit 1: responder did
        self.closed: str | None = None  # "fin" or "rst" once the connection is over
        self.closed_at = 0
        self.repeat = 0  # earlier flows with the same key and start time


class FlowExtractor:
    """Reads one capture. `stats` is complete once `flows()` is exhausted."""

    def __init__(self, evidence: EvidenceFile, config: FlowConfig | None = None) -> None:
        self.evidence = evidence
        config = config or FlowConfig()
        self.stats = CaptureStats()
        self._table: dict[_TableKey, _OpenFlow] = {}
        self._now = 0  # latest packet timestamp seen
        self._tcp_idle = int(config.tcp_idle_s * NS_PER_S)
        self._udp_idle = int(config.udp_idle_s * NS_PER_S)
        self._other_idle = int(config.other_idle_s * NS_PER_S)
        self._active = int(config.active_s * NS_PER_S)
        self._linger = int(config.tcp_close_linger_s * NS_PER_S)
        self._max_disorder = int(config.max_disorder_s * NS_PER_S)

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
        now = self._now
        if ts > now:
            now = self._now = ts
        elif now - ts > self._max_disorder:
            raise FlowError(
                f"capture is not in time order: a packet is {(now - ts) / NS_PER_S:.3f} s older "
                "than one before it. Sort a copy first, for example with reordercap."
            )
        if (src, sport) <= (dst, dport):
            key = (src, sport, dst, dport, proto)
        else:
            key = (dst, dport, src, sport, proto)

        # Expiry is judged against the latest time seen, exactly as the periodic sweep
        # does, so the result cannot depend on when the sweep happens to run.
        ended = previous = None
        flow = self._table.get(key)
        if flow is not None:
            reason = None
            if flow.closed is not None:
                # A fresh SYN means the port pair is being reused for a new connection.
                if flags & _SYN_ACK == _SYN or now - flow.closed_at > self._linger:
                    reason = flow.closed
            elif now - flow.ts_last > self._idle(proto):
                reason = "idle"
            elif ts - flow.ts_start > self._active:
                reason = "active"
            if reason is not None:
                ended = self._finish(key, flow, reason)
                previous, flow = flow, None
                if reason == "active":
                    # The next record of the same conversation keeps its direction and
                    # remembers a FIN already seen.
                    flow = _OpenFlow(
                        previous.src, previous.sport, previous.dst, previous.dport, proto, ts
                    )
                    flow.fins = previous.fins
        if flow is None:
            # A capture that starts mid-handshake shows the SYN-ACK first: its sender is the server.
            if flags & _SYN_ACK == _SYN_ACK:
                flow = _OpenFlow(dst, dport, src, sport, proto, ts)
            else:
                flow = _OpenFlow(src, sport, dst, dport, proto, ts)
        if flow.packets == 0:
            if previous is not None and previous.ts_start == ts and previous.src == flow.src:
                flow.repeat = previous.repeat + 1
            self._table[key] = flow

        if flow.packets:
            gap = ts - flow.ts_last
            if gap < 0:
                # Counted, but left out of the gap statistics: its true gap is unknown.
                self.stats.out_of_order += 1
                if ts < flow.ts_start:
                    flow.ts_start = ts
            else:
                flow.ts_last = ts
                if flow.iat_count == 0 or gap < flow.iat_min:
                    flow.iat_min = gap
                if gap > flow.iat_max:
                    flow.iat_max = gap
                flow.iat_count += 1
                flow.iat_sum += gap
                flow.iat_sq_sum += gap * gap
        flow.packets += 1
        forward = src == flow.src and sport == flow.sport
        if forward:
            flow.fwd.add(ip_len, payload_len, flags)
        else:
            flow.bwd.add(ip_len, payload_len, flags)
        if flags & (_FIN | _RST) and flow.closed is None:
            if flags & _FIN:
                flow.fins |= 1 if forward else 2
            if flags & _RST:
                flow.closed, flow.closed_at = "rst", now
            elif flow.fins == 3:
                flow.closed, flow.closed_at = "fin", now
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
            flow_id=flow_id(flow_key, flow.ts_start, self.evidence.sha256, flow.repeat),
            evidence_sha256=self.evidence.sha256,
            key=flow_key,
            ts_start_ns=flow.ts_start,
            ts_end_ns=flow.ts_last,
            fwd=flow.fwd.freeze(),
            bwd=flow.bwd.freeze(),
            iat_count=flow.iat_count,
            iat_sum_ns=flow.iat_sum,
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
    "iat_count",
    "iat_sum_ns",
    "iat_min_ns",
    "iat_max_ns",
    "iat_sq_sum_ns2",
)


def write_flows_csv(flows: Iterable[Flow], out: TextIO) -> int:
    """Write one row per flow as it arrives and return the count.

    Rows are in the order flows end, which is fixed for a given capture and configuration,
    so the same input gives the same file without holding every flow in memory to sort.
    """
    writer = csv.writer(out, lineterminator="\n")
    writer.writerow(FLOW_COLUMNS)
    count = 0
    for flow in flows:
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
                flow.iat_count,
                flow.iat_sum_ns,
                flow.iat_min_ns,
                flow.iat_max_ns,
                flow.iat_sq_sum_ns2,
            ]
        )
        count += 1
    return count


def read_flows_csv(source: TextIO) -> Iterator[Flow]:
    """Read back what write_flows_csv wrote."""
    reader = csv.reader(source)
    if tuple(next(reader, ())) != FLOW_COLUMNS:
        raise FlowError("not a flow CSV: the header does not match")
    width = len(_DIRECTION_FIELDS)
    for row in reader:
        if len(row) != len(FLOW_COLUMNS):
            raise FlowError(f"flow CSV line {reader.line_num}: expected {len(FLOW_COLUMNS)} fields")
        try:
            numbers = [int(value) for value in row[10:]]
            yield Flow(
                flow_id=row[0],
                evidence_sha256=row[1],
                key=FlowKey(row[2], int(row[3]), row[4], int(row[5]), int(row[6])),
                ts_start_ns=int(row[7]),
                ts_end_ns=int(row[8]),
                end_reason=row[9],
                fwd=DirectionStats(*numbers[:width]),
                bwd=DirectionStats(*numbers[width : 2 * width]),
                iat_count=numbers[-5],
                iat_sum_ns=numbers[-4],
                iat_min_ns=numbers[-3],
                iat_max_ns=numbers[-2],
                iat_sq_sum_ns2=numbers[-1],
            )
        except ValueError as exc:
            raise FlowError(f"flow CSV line {reader.line_num}: {exc}") from exc


def evidence_hashes(flows: Iterable[Flow]) -> list[str]:
    """SHA-256 of every capture the flows came from, sorted."""
    return sorted({flow.evidence_sha256 for flow in flows})
