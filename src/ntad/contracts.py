"""Record types shared between pipeline stages."""

from __future__ import annotations

import hashlib
import ipaddress
from dataclasses import dataclass

# Bump when a record changes in a way that breaks stored output.
SCHEMA_VERSION = 1


class ContractError(ValueError):
    pass


def _require_sha256(value: str, field: str) -> None:
    if len(value) != 64 or any(c not in "0123456789abcdef" for c in value):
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
                canonical = str(ipaddress.ip_address(raw))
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


def flow_id(key: FlowKey, ts_start_ns: int, evidence_sha256: str) -> str:
    """Stable 32-hex-character ID for a flow.

    The same capture, key and start time (nanoseconds since the epoch) always give the
    same ID, so an alert can be traced to its flow across runs.
    """
    _require_sha256(evidence_sha256, "evidence_sha256")
    if ts_start_ns < 0:
        raise ContractError(f"ts_start_ns must not be negative, got {ts_start_ns}")
    fields = (
        f"v{SCHEMA_VERSION}",
        evidence_sha256,
        key.src_ip,
        key.src_port,
        key.dst_ip,
        key.dst_port,
        key.proto,
        ts_start_ns,
    )
    return hashlib.sha256("|".join(map(str, fields)).encode("ascii")).hexdigest()[:32]


@dataclass(frozen=True, slots=True)
class Alert:
    flow_id: str
    evidence_sha256: str
    run_id: str
    method: str  # registered detector name
    score: float  # higher is more anomalous
    rank: int  # 1 is the most anomalous flow for this method in the run
    top_features: tuple[str, ...]  # most important first
    display_filter: str  # Wireshark filter selecting this flow's packets

    def __post_init__(self) -> None:
        _require_sha256(self.evidence_sha256, "evidence_sha256")
        if self.rank < 1:
            raise ContractError(f"rank starts at 1, got {self.rank}")
        if not self.display_filter:
            raise ContractError("display_filter must not be empty")
