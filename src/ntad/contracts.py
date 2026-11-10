"""Record shapes shared between pipeline stages, and their deterministic IDs.

Every stage depends on this module, so change it deliberately and on its own.
"""

from __future__ import annotations

import hashlib
import ipaddress
from dataclasses import dataclass

SCHEMA_VERSION = 1
"""Bump when a record shape changes in a way that breaks stored artifacts."""

_SHA256_HEX_LENGTH = 64
_MAX_PORT = 65535
_MAX_IP_PROTOCOL = 255


class ContractError(ValueError):
    """A record violates the shared contract."""


def _require_sha256(value: str, field: str) -> None:
    is_hex = all(c in "0123456789abcdef" for c in value)
    if len(value) != _SHA256_HEX_LENGTH or not is_hex:
        raise ContractError(f"{field} must be 64 lowercase hex characters, got {value!r}")


@dataclass(frozen=True, slots=True)
class EvidenceFile:
    """An original capture file identified by its content hash."""

    name: str
    sha256: str
    size_bytes: int

    def __post_init__(self) -> None:
        """Validate the hash format and size."""
        _require_sha256(self.sha256, "sha256")
        if self.size_bytes < 0:
            raise ContractError(f"size_bytes must not be negative, got {self.size_bytes}")


@dataclass(frozen=True, slots=True)
class FlowKey:
    """Directional 5-tuple identifying a flow, with addresses in canonical text form."""

    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int
    proto: int
    """IP protocol number (6 is TCP, 17 is UDP). Ports are 0 for protocols without ports."""

    def __post_init__(self) -> None:
        """Canonicalize addresses and validate ranges."""
        for field in ("src_ip", "dst_ip"):
            raw = getattr(self, field)
            try:
                canonical = str(ipaddress.ip_address(raw))
            except ValueError as exc:
                raise ContractError(f"{field} is not an IP address: {raw!r}") from exc
            object.__setattr__(self, field, canonical)
        for field in ("src_port", "dst_port"):
            port = getattr(self, field)
            if not 0 <= port <= _MAX_PORT:
                raise ContractError(f"{field} must be between 0 and {_MAX_PORT}, got {port}")
        if not 0 <= self.proto <= _MAX_IP_PROTOCOL:
            raise ContractError(f"proto must be between 0 and {_MAX_IP_PROTOCOL}, got {self.proto}")


def flow_id(key: FlowKey, ts_start_ns: int, evidence_sha256: str) -> str:
    """Return the stable ID of a flow: same capture, key and start time give the same ID.

    Args:
        key: The flow's directional 5-tuple.
        ts_start_ns: Timestamp of the flow's first packet, in nanoseconds since the Unix epoch.
        evidence_sha256: SHA-256 of the capture the flow was extracted from.

    Returns:
        A 32-character lowercase hex string.
    """
    _require_sha256(evidence_sha256, "evidence_sha256")
    if ts_start_ns < 0:
        raise ContractError(f"ts_start_ns must not be negative, got {ts_start_ns}")
    canonical = "|".join(
        (
            f"v{SCHEMA_VERSION}",
            evidence_sha256,
            key.src_ip,
            str(key.src_port),
            key.dst_ip,
            str(key.dst_port),
            str(key.proto),
            str(ts_start_ns),
        )
    )
    return hashlib.sha256(canonical.encode("ascii")).hexdigest()[:32]


@dataclass(frozen=True, slots=True)
class Alert:
    """One flow that a detector scored above the alert threshold."""

    flow_id: str
    evidence_sha256: str
    run_id: str
    method: str
    """Registered name of the detector that produced the score."""
    score: float
    """Higher means more anomalous."""
    rank: int
    """1 is the most anomalous flow in the run for this method."""
    top_features: tuple[str, ...]
    """Names of the features that contributed most, most important first."""
    display_filter: str
    """Wireshark display filter that selects this flow's packets in the original capture."""

    def __post_init__(self) -> None:
        """Validate identifiers and rank."""
        _require_sha256(self.evidence_sha256, "evidence_sha256")
        if self.rank < 1:
            raise ContractError(f"rank starts at 1, got {self.rank}")
        if not self.display_filter:
            raise ContractError("display_filter must not be empty: an alert must be traceable")
