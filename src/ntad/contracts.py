"""Record types shared between pipeline stages."""

from __future__ import annotations

import hashlib
import ipaddress
from dataclasses import dataclass
from functools import lru_cache

# Part of every flow ID: changing it changes all of them.
SCHEMA_VERSION = 1
NS_PER_S = 10**9


class ContractError(ValueError):
    pass


def _require_sha256(value: str, field: str) -> None:
    if len(value) != 64 or value.strip("0123456789abcdef"):
        raise ContractError(f"{field} must be 64 lowercase hex characters, got {value!r}")


@dataclass(frozen=True, slots=True)
class EvidenceFile:
    name: str
    sha256: str
    size_bytes: int

    def __post_init__(self) -> None:
        _require_sha256(self.sha256, "sha256")
        if self.size_bytes < 0:
            raise ContractError(f"size_bytes must not be negative, got {self.size_bytes}")


# The same few hosts appear in most flows of a capture, so parsing each address once pays off.
@lru_cache(maxsize=65536)
def _canonical_ip(text: str) -> str:
    return str(ipaddress.ip_address(text))


@dataclass(frozen=True, slots=True)
class FlowKey:
    """Directional 5-tuple. Ports are 0 for protocols that have none."""

    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int
    proto: int  # IP protocol number: 6 TCP, 17 UDP

    def __post_init__(self) -> None:
        for field in ("src_ip", "dst_ip"):
            raw = getattr(self, field)
            try:
                canonical = _canonical_ip(raw)
            except ValueError as exc:
                raise ContractError(f"{field} is not an IP address: {raw!r}") from exc
            # Store the canonical form so 2001:db8::1 and 2001:0db8:0::1 compare equal.
            object.__setattr__(self, field, canonical)
        for field in ("src_port", "dst_port"):
            port = getattr(self, field)
            if not 0 <= port <= 65535:
                raise ContractError(f"{field} must be between 0 and 65535, got {port}")
        if not 0 <= self.proto <= 255:
            raise ContractError(f"proto must be between 0 and 255, got {self.proto}")


def flow_id(key: FlowKey, ts_start_ns: int, evidence_sha256: str, repeat: int = 0) -> str:
    """Stable 32-hex-character ID for a flow.

    The same capture, key and start time (nanoseconds since the epoch) always give the
    same ID, so an alert can be traced to its flow across runs. `repeat` numbers flows
    that share all three, as when a port pair is reused within one clock tick.
    """
    _require_sha256(evidence_sha256, "evidence_sha256")
    if ts_start_ns < 0:
        raise ContractError(f"ts_start_ns must not be negative, got {ts_start_ns}")
    if repeat < 0:
        raise ContractError(f"repeat must not be negative, got {repeat}")
    fields = (
        f"v{SCHEMA_VERSION}",
        evidence_sha256,
        key.src_ip,
        key.src_port,
        key.dst_ip,
        key.dst_port,
        key.proto,
        ts_start_ns,
        *((repeat,) if repeat else ()),
    )
    return hashlib.sha256("|".join(map(str, fields)).encode("ascii")).hexdigest()[:32]


@dataclass(frozen=True, slots=True)
class DirectionStats:
    """Counters for one direction of a flow. Lengths are IP datagram lengths in bytes."""

    packets: int = 0
    bytes: int = 0
    payload_bytes: int = 0  # transport payload only
    len_min: int = 0
    len_max: int = 0
    len_sq_sum: int = 0  # sum of squared lengths, for the variance
    syn: int = 0
    fin: int = 0
    rst: int = 0
    psh: int = 0
    ack: int = 0
    urg: int = 0


# Why a flow ended: timeout (idle, active), TCP close (fin, rst), or the capture ran out (eof).
END_REASONS = ("idle", "active", "fin", "rst", "eof")


@dataclass(frozen=True, slots=True)
class Flow:
    """A bidirectional flow. fwd is initiator to responder, bwd the reverse."""

    flow_id: str
    evidence_sha256: str
    key: FlowKey  # src is the initiator
    ts_start_ns: int
    ts_end_ns: int
    fwd: DirectionStats
    bwd: DirectionStats
    # Gaps between consecutive packets of the flow, either direction. A packet
    # timestamped before its predecessor contributes no gap.
    iat_count: int
    iat_sum_ns: int
    iat_min_ns: int
    iat_max_ns: int
    iat_sq_sum_ns2: int
    end_reason: str

    def __post_init__(self) -> None:
        _require_sha256(self.evidence_sha256, "evidence_sha256")
        if self.ts_end_ns < self.ts_start_ns:
            raise ContractError("ts_end_ns is before ts_start_ns")
        if self.end_reason not in END_REASONS:
            raise ContractError(f"end_reason must be one of {END_REASONS}, got {self.end_reason!r}")
        if self.packets < 1:
            raise ContractError("a flow has at least one packet")

    @property
    def duration_ns(self) -> int:
        return self.ts_end_ns - self.ts_start_ns

    @property
    def packets(self) -> int:
        return self.fwd.packets + self.bwd.packets


@dataclass(frozen=True, slots=True)
class Alert:
    flow_id: str
    evidence_sha256: str
    run_id: str
    method: str  # registered detector name
    score: float  # higher is more anomalous
    rank: int  # 1 is the most anomalous flow for this method in the run
    top_features: tuple[str, ...]  # furthest into the tails of the baseline flows first
    display_filter: str  # Wireshark filter selecting this flow's packets

    def __post_init__(self) -> None:
        _require_sha256(self.evidence_sha256, "evidence_sha256")
        if self.rank < 1:
            raise ContractError(f"rank starts at 1, got {self.rank}")
        if not self.display_filter:
            raise ContractError("display_filter must not be empty")
