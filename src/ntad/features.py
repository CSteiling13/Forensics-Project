"""Flow records to the numeric matrix detectors take.

No column is an address or a port number. Nothing is fitted here. Counts, byte totals,
rates and times go through log(1 + x), which is fixed and needs no training data. Packet
lengths stay in bytes.
"""

from __future__ import annotations

import csv
import math
from collections import Counter, deque
from collections.abc import Callable, Hashable, Sequence
from dataclasses import dataclass
from typing import TextIO

import numpy as np

from ntad.capture import ICMP, ICMPV6, SCTP, TCP, UDP
from ntad.contracts import NS_PER_S, DirectionStats, Flow
from ntad.registry import FeatureMatrix

_NS_PER_MS = 10**6
_SYSTEM_PORTS = 1024  # System Ports are 0 to 1023 (RFC 6335, section 6)


class FeatureError(ValueError):
    pass


def _std(count: int, total: int, square_total: int) -> float:
    if count == 0:
        return 0.0
    # Exact in integers: the float form sum(x^2)/n - mean^2 cancels badly for large values.
    return math.sqrt(max(count * square_total - total * total, 0)) / count


def _len_mean(d: DirectionStats) -> float:
    return d.bytes / d.packets if d.packets else 0.0


def _share(part: int, whole: int) -> float:
    return part / whole if whole else 0.0


def _per_second(amount: int, flow: Flow) -> float:
    return amount * NS_PER_S / flow.duration_ns if flow.duration_ns else 0.0


def _has_ports(flow: Flow) -> bool:
    return flow.key.proto in (TCP, UDP, SCTP)


def _iat_mean_ms(flow: Flow) -> float:
    return _share(flow.iat_sum_ns, flow.iat_count) / _NS_PER_MS


def _iat_std_ms(flow: Flow) -> float:
    return _std(flow.iat_count, flow.iat_sum_ns, flow.iat_sq_sum_ns2) / _NS_PER_MS


@dataclass(frozen=True, slots=True)
class _FlowFeature:
    name: str
    about: str
    value: Callable[[Flow], float]


_LOG = math.log1p

_FLOW_FEATURES = (
    _FlowFeature(
        "log_duration_ms",
        "first to last packet, milliseconds",
        lambda f: _LOG(f.duration_ns / _NS_PER_MS),
    ),
    _FlowFeature("log_fwd_packets", "packets from the initiator", lambda f: _LOG(f.fwd.packets)),
    _FlowFeature("log_bwd_packets", "packets from the responder", lambda f: _LOG(f.bwd.packets)),
    _FlowFeature("log_fwd_bytes", "IP bytes from the initiator", lambda f: _LOG(f.fwd.bytes)),
    _FlowFeature("log_bwd_bytes", "IP bytes from the responder", lambda f: _LOG(f.bwd.bytes)),
    _FlowFeature(
        "log_fwd_payload_bytes",
        "transport payload bytes from the initiator",
        lambda f: _LOG(f.fwd.payload_bytes),
    ),
    _FlowFeature(
        "log_bwd_payload_bytes",
        "transport payload bytes from the responder",
        lambda f: _LOG(f.bwd.payload_bytes),
    ),
    _FlowFeature("fwd_len_mean", "mean IP packet length, initiator", lambda f: _len_mean(f.fwd)),
    _FlowFeature("bwd_len_mean", "mean IP packet length, responder", lambda f: _len_mean(f.bwd)),
    _FlowFeature(
        "fwd_len_std",
        "standard deviation of IP packet length, initiator",
        lambda f: _std(f.fwd.packets, f.fwd.bytes, f.fwd.len_sq_sum),
    ),
    _FlowFeature(
        "bwd_len_std",
        "standard deviation of IP packet length, responder",
        lambda f: _std(f.bwd.packets, f.bwd.bytes, f.bwd.len_sq_sum),
    ),
    _FlowFeature("fwd_len_max", "largest IP packet, initiator", lambda f: float(f.fwd.len_max)),
    _FlowFeature("bwd_len_max", "largest IP packet, responder", lambda f: float(f.bwd.len_max)),
    _FlowFeature(
        "fwd_byte_share",
        "initiator's share of all IP bytes",
        lambda f: _share(f.fwd.bytes, f.fwd.bytes + f.bwd.bytes),
    ),
    _FlowFeature(
        "log_packets_per_s",
        "packets per second, 0 for a flow with no duration",
        lambda f: _LOG(_per_second(f.packets, f)),
    ),
    _FlowFeature(
        "log_bytes_per_s",
        "IP bytes per second, 0 for a flow with no duration",
        lambda f: _LOG(_per_second(f.fwd.bytes + f.bwd.bytes, f)),
    ),
    _FlowFeature(
        "log_iat_mean_ms",
        "mean gap between consecutive packets, milliseconds",
        lambda f: _LOG(_iat_mean_ms(f)),
    ),
    _FlowFeature(
        "log_iat_std_ms",
        "standard deviation of the gap between packets, milliseconds",
        lambda f: _LOG(_iat_std_ms(f)),
    ),
    _FlowFeature(
        "log_iat_max_ms",
        "longest gap between packets, milliseconds",
        lambda f: _LOG(f.iat_max_ns / _NS_PER_MS),
    ),
    _FlowFeature("log_fwd_syn", "SYN flags from the initiator", lambda f: _LOG(f.fwd.syn)),
    _FlowFeature("log_bwd_syn", "SYN flags from the responder", lambda f: _LOG(f.bwd.syn)),
    _FlowFeature("log_fwd_fin", "FIN flags from the initiator", lambda f: _LOG(f.fwd.fin)),
    _FlowFeature("log_bwd_fin", "FIN flags from the responder", lambda f: _LOG(f.bwd.fin)),
    _FlowFeature("log_fwd_rst", "RST flags from the initiator", lambda f: _LOG(f.fwd.rst)),
    _FlowFeature("log_bwd_rst", "RST flags from the responder", lambda f: _LOG(f.bwd.rst)),
    _FlowFeature(
        "fwd_psh_share",
        "share of the initiator's packets with PSH set",
        lambda f: _share(f.fwd.psh, f.fwd.packets),
    ),
    _FlowFeature(
        "bwd_psh_share",
        "share of the responder's packets with PSH set",
        lambda f: _share(f.bwd.psh, f.bwd.packets),
    ),
    _FlowFeature("is_tcp", "1 for TCP", lambda f: float(f.key.proto == TCP)),
    _FlowFeature("is_udp", "1 for UDP", lambda f: float(f.key.proto == UDP)),
    _FlowFeature("is_icmp", "1 for ICMP or ICMPv6", lambda f: float(f.key.proto in (ICMP, ICMPV6))),
    _FlowFeature("no_reply", "1 if the responder sent nothing", lambda f: float(not f.bwd.packets)),
    _FlowFeature(
        "tcp_without_syn",
        "1 for a TCP flow whose initiator sent no SYN: a continuation or a late capture, "
        "so its direction is a guess",
        lambda f: float(f.key.proto == TCP and not f.fwd.syn),
    ),
    _FlowFeature(
        "dst_port_is_system",
        "1 if the responder's port is below 1024",
        lambda f: float(_has_ports(f) and f.key.dst_port < _SYSTEM_PORTS),
    ),
    _FlowFeature(
        "src_port_is_system",
        "1 if the initiator's port is below 1024",
        lambda f: float(_has_ports(f) and f.key.src_port < _SYSTEM_PORTS),
    ),
)

# What the flow's endpoints did in the window before it started, the flow itself included.
_CONTEXT_FEATURES = (
    ("log_src_flows", "flows the initiator started"),
    ("log_src_dst_ports", "distinct responder ports the initiator contacted"),
    ("log_src_dst_hosts", "distinct responders the initiator contacted"),
    ("log_dst_flows", "flows started towards the responder"),
    ("log_dst_src_hosts", "distinct initiators that contacted the responder"),
    ("log_service_flows", "flows started towards the same responder address, port and protocol"),
)

_FLOW_NAMES = tuple(feature.name for feature in _FLOW_FEATURES)
FEATURE_SETS: dict[str, tuple[str, ...]] = {
    "flow": _FLOW_NAMES,
    "flow_context": _FLOW_NAMES + tuple(name for name, _ in _CONTEXT_FEATURES),
}
DEFAULT_CONTEXT_WINDOW_S = 60


def describe_features(feature_set: str) -> tuple[tuple[str, str], ...]:
    """Name and definition of each column, in matrix order."""
    names = _names(feature_set)
    about = {f.name: f.about for f in _FLOW_FEATURES} | dict(_CONTEXT_FEATURES)
    return tuple((name, about[name]) for name in names)


def _names(feature_set: str) -> tuple[str, ...]:
    try:
        return FEATURE_SETS[feature_set]
    except KeyError:
        known = ", ".join(sorted(FEATURE_SETS))
        raise FeatureError(f"unknown feature set {feature_set!r}; known: {known}") from None


@dataclass(frozen=True, slots=True)
class FeatureTable:
    flow_ids: tuple[str, ...]
    names: tuple[str, ...]
    matrix: FeatureMatrix  # one row per flow ID, one column per name


class _Tally:
    """How often each member was seen with each group, with removal."""

    def __init__(self) -> None:
        self._members: dict[Hashable, Counter[Hashable]] = {}
        self._totals: Counter[Hashable] = Counter()

    def add(self, group: Hashable, member: Hashable) -> None:
        self._members.setdefault(group, Counter())[member] += 1
        self._totals[group] += 1

    def remove(self, group: Hashable, member: Hashable) -> None:
        members = self._members[group]
        members[member] -= 1
        if not members[member]:
            del members[member]
        self._totals[group] -= 1
        if not self._totals[group]:
            del self._totals[group]
            del self._members[group]

    def total(self, group: Hashable) -> int:
        return self._totals[group]

    def distinct(self, group: Hashable) -> int:
        return len(self._members[group])


def _context_rows(flows: Sequence[Flow], window_ns: int) -> list[list[float]]:
    rows: list[list[float]] = [[] for _ in flows]
    by_src_port, by_src_host, by_dst, by_service = _Tally(), _Tally(), _Tally(), _Tally()
    recent: deque[Flow] = deque()
    # Flows that start in the same instant are ordered by ID so the result is repeatable.
    order = sorted(range(len(flows)), key=lambda i: (flows[i].ts_start_ns, flows[i].flow_id))
    for index in order:
        flow = flows[index]
        key = flow.key
        service = (key.dst_ip, key.dst_port, key.proto)
        # The window is (start - window, start]: a flow exactly one window old is out.
        while recent and recent[0].ts_start_ns <= flow.ts_start_ns - window_ns:
            old = recent.popleft().key
            by_src_port.remove(old.src_ip, old.dst_port)
            by_src_host.remove(old.src_ip, old.dst_ip)
            by_dst.remove(old.dst_ip, old.src_ip)
            by_service.remove((old.dst_ip, old.dst_port, old.proto), None)
        recent.append(flow)
        by_src_port.add(key.src_ip, key.dst_port)
        by_src_host.add(key.src_ip, key.dst_ip)
        by_dst.add(key.dst_ip, key.src_ip)
        by_service.add(service, None)
        rows[index] = [
            _LOG(by_src_port.total(key.src_ip)),
            _LOG(by_src_port.distinct(key.src_ip)),
            _LOG(by_src_host.distinct(key.src_ip)),
            _LOG(by_dst.total(key.dst_ip)),
            _LOG(by_dst.distinct(key.dst_ip)),
            _LOG(by_service.total(service)),
        ]
    return rows


def _flow_row(flow: Flow) -> list[float]:
    try:
        return [feature.value(flow) for feature in _FLOW_FEATURES]
    except (ValueError, OverflowError) as exc:
        raise FeatureError(f"flow {flow.flow_id} has counters no capture produces: {exc}") from exc


def build_features(
    flows: Sequence[Flow],
    feature_set: str = "flow",
    context_window_s: float = DEFAULT_CONTEXT_WINDOW_S,
) -> FeatureTable:
    """Rows are in the order of `flows`. Context features need every flow of the capture."""
    names = _names(feature_set)
    if not math.isfinite(context_window_s) or context_window_s * NS_PER_S < 1:
        raise FeatureError(f"context_window_s must be at least 1 ns, got {context_window_s}")
    if len({flow.flow_id for flow in flows}) != len(flows):
        raise FeatureError("flows repeat a flow ID")
    rows = [_flow_row(flow) for flow in flows]
    if len(names) > len(_FLOW_FEATURES):
        context = _context_rows(flows, round(context_window_s * NS_PER_S))
        rows = [row + extra for row, extra in zip(rows, context, strict=True)]
    matrix = np.array(rows, dtype=np.float64).reshape(len(flows), len(names))
    return FeatureTable(tuple(flow.flow_id for flow in flows), names, matrix)


def write_features_csv(table: FeatureTable, out: TextIO) -> None:
    writer = csv.writer(out, lineterminator="\n")
    writer.writerow(("flow_id", *table.names))
    for flow_id, row in zip(table.flow_ids, table.matrix.tolist(), strict=True):
        writer.writerow((flow_id, *map(repr, row)))
