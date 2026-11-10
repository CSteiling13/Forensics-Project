from __future__ import annotations

import dataclasses

import pytest

from ntad.contracts import (
    Alert,
    ContractError,
    DirectionStats,
    EvidenceFile,
    Flow,
    FlowKey,
    flow_id,
)

SHA_A = "a" * 64
SHA_B = "b" * 64


def _key(**overrides: object) -> FlowKey:
    fields: dict[str, object] = {
        "src_ip": "10.0.0.1",
        "src_port": 50000,
        "dst_ip": "10.0.0.2",
        "dst_port": 443,
        "proto": 6,
    }
    fields.update(overrides)
    return FlowKey(**fields)  # type: ignore[arg-type]


def _alert(**overrides: object) -> Alert:
    fields: dict[str, object] = {
        "flow_id": "f" * 32,
        "evidence_sha256": SHA_A,
        "run_id": "run-1",
        "method": "baseline",
        "score": 3.5,
        "rank": 1,
        "top_features": ("bytes_out",),
        "display_filter": "ip.addr==10.0.0.1 && tcp.port==443",
    }
    fields.update(overrides)
    return Alert(**fields)  # type: ignore[arg-type]


def test_flow_id_is_deterministic() -> None:
    assert flow_id(_key(), 1_700_000_000_000_000_000, SHA_A) == flow_id(
        _key(), 1_700_000_000_000_000_000, SHA_A
    )


def test_flow_id_is_32_lowercase_hex_characters() -> None:
    value = flow_id(_key(), 0, SHA_A)
    assert len(value) == 32
    assert set(value) <= set("0123456789abcdef")


@pytest.mark.parametrize(
    "other",
    [
        (_key(src_port=50001), 1, SHA_A),
        (_key(src_ip="10.0.0.2", dst_ip="10.0.0.1"), 1, SHA_A),
        (_key(src_port=443, dst_port=50000), 1, SHA_A),
        (_key(proto=17), 1, SHA_A),
        (_key(), 2, SHA_A),
        (_key(), 1, SHA_B),
    ],
)
def test_flow_id_changes_when_any_input_changes(other: tuple[FlowKey, int, str]) -> None:
    assert flow_id(*other) != flow_id(_key(), 1, SHA_A)


def test_flow_id_ignores_address_spelling() -> None:
    expanded = _key(src_ip="2001:0db8:0000:0000:0000:0000:0000:0001", dst_ip="2001:db8::2")
    compact = _key(src_ip="2001:db8::1", dst_ip="2001:DB8::2")
    assert expanded == compact
    assert flow_id(expanded, 1, SHA_A) == flow_id(compact, 1, SHA_A)


@pytest.mark.parametrize(
    "overrides",
    [
        {"src_ip": "not-an-ip"},
        {"dst_ip": "10.0.0.256"},
        {"src_port": -1},
        {"dst_port": 65536},
        {"proto": 256},
        {"proto": -1},
    ],
)
def test_flow_key_rejects_invalid_fields(overrides: dict[str, object]) -> None:
    with pytest.raises(ContractError):
        _key(**overrides)


def test_flow_key_accepts_boundary_ports() -> None:
    key = _key(src_port=0, dst_port=65535)
    assert (key.src_port, key.dst_port) == (0, 65535)


@pytest.mark.parametrize("sha", ["", "a" * 63, "a" * 65, "A" * 64, "g" * 64])
def test_flow_id_rejects_malformed_evidence_hash(sha: str) -> None:
    with pytest.raises(ContractError, match="evidence_sha256"):
        flow_id(_key(), 1, sha)


def test_flow_id_rejects_negative_timestamp() -> None:
    with pytest.raises(ContractError, match="ts_start_ns"):
        flow_id(_key(), -1, SHA_A)


def test_evidence_file_rejects_bad_hash_and_negative_size() -> None:
    with pytest.raises(ContractError):
        EvidenceFile(name="a.pcap", sha256="xyz", size_bytes=1)
    with pytest.raises(ContractError):
        EvidenceFile(name="a.pcap", sha256=SHA_A, size_bytes=-1)


def test_records_are_immutable() -> None:
    record = EvidenceFile(name="a.pcap", sha256=SHA_A, size_bytes=0)
    with pytest.raises(dataclasses.FrozenInstanceError):
        record.name = "b.pcap"  # type: ignore[misc]


def test_alert_accepts_a_valid_record() -> None:
    assert _alert().rank == 1


@pytest.mark.parametrize(
    "overrides",
    [{"rank": 0}, {"display_filter": ""}, {"evidence_sha256": "short"}],
)
def test_alert_rejects_untraceable_or_invalid_records(overrides: dict[str, object]) -> None:
    with pytest.raises(ContractError):
        _alert(**overrides)


def _flow(**overrides: object) -> Flow:
    fields: dict[str, object] = {
        "flow_id": "f" * 32,
        "evidence_sha256": SHA_A,
        "key": _key(),
        "ts_start_ns": 10,
        "ts_end_ns": 25,
        "fwd": DirectionStats(packets=2),
        "bwd": DirectionStats(packets=1),
        "iat_count": 2,
        "iat_sum_ns": 15,
        "iat_min_ns": 5,
        "iat_max_ns": 10,
        "iat_sq_sum_ns2": 125,
        "end_reason": "eof",
    }
    fields.update(overrides)
    return Flow(**fields)  # type: ignore[arg-type]


def test_flow_duration_and_packet_total() -> None:
    flow = _flow()
    assert (flow.duration_ns, flow.packets) == (15, 3)


@pytest.mark.parametrize(
    "overrides",
    [
        {"ts_end_ns": 9},
        {"end_reason": "finished"},
        {"evidence_sha256": "short"},
        {"fwd": DirectionStats(), "bwd": DirectionStats()},
    ],
)
def test_flow_rejects_inconsistent_records(overrides: dict[str, object]) -> None:
    with pytest.raises(ContractError):
        _flow(**overrides)


def test_flow_id_repeat_number_separates_otherwise_identical_flows() -> None:
    first = flow_id(_key(), 1, SHA_A)
    assert flow_id(_key(), 1, SHA_A, 0) == first
    assert len({first, flow_id(_key(), 1, SHA_A, 1), flow_id(_key(), 1, SHA_A, 2)}) == 3
    with pytest.raises(ContractError, match="repeat"):
        flow_id(_key(), 1, SHA_A, -1)
