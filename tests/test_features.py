from __future__ import annotations

import io
import math

import numpy as np
import pytest

from ntad.contracts import DirectionStats, Flow, FlowKey
from ntad.features import (
    FEATURE_SETS,
    FeatureError,
    build_features,
    describe_features,
    write_features_csv,
)

SHA = "a" * 64
MS = 10**6
SECOND = 10**9
A, B, C, WEB = "10.0.0.1", "10.0.0.2", "10.0.0.3", "192.0.2.80"


def make_flow(
    start_s: float = 0.0,
    src: str = A,
    sport: int = 40000,
    dst: str = WEB,
    dport: int = 443,
    proto: int = 6,
    duration_ns: int = 0,
    fwd: DirectionStats | None = None,
    bwd: DirectionStats | None = None,
    iat: tuple[int, int, int, int, int] = (0, 0, 0, 0, 0),
    name: int = 0,
) -> Flow:
    start_ns = round(start_s * SECOND)
    return Flow(
        flow_id=f"{name:032x}",
        evidence_sha256=SHA,
        key=FlowKey(src, sport, dst, dport, proto),
        ts_start_ns=start_ns,
        ts_end_ns=start_ns + duration_ns,
        fwd=fwd or DirectionStats(packets=1, bytes=40, len_min=40, len_max=40, len_sq_sum=1600),
        bwd=bwd or DirectionStats(),
        iat_count=iat[0],
        iat_sum_ns=iat[1],
        iat_min_ns=iat[2],
        iat_max_ns=iat[3],
        iat_sq_sum_ns2=iat[4],
        end_reason="eof",
    )


def features_of(flow: Flow) -> dict[str, float]:
    table = build_features([flow])
    return dict(zip(table.names, table.matrix[0].tolist(), strict=True))


def test_hand_computed_tcp_flow() -> None:
    # Initiator: packets of 60, 100 and 140 bytes. Responder: 40 and 1500.
    # Packet times 0, 10, 30, 60 and 100 ms, so the gaps are 10, 20, 30 and 40 ms.
    gaps = [10 * MS, 20 * MS, 30 * MS, 40 * MS]
    flow = make_flow(
        duration_ns=100 * MS,
        fwd=DirectionStats(
            packets=3,
            bytes=300,
            payload_bytes=180,
            len_min=60,
            len_max=140,
            len_sq_sum=60**2 + 100**2 + 140**2,
            syn=1,
            fin=1,
            psh=1,
            ack=2,
        ),
        bwd=DirectionStats(
            packets=2,
            bytes=1540,
            payload_bytes=1460,
            len_min=40,
            len_max=1500,
            len_sq_sum=40**2 + 1500**2,
            syn=3,
            rst=1,
            psh=1,
            ack=2,
        ),
        iat=(4, sum(gaps), min(gaps), max(gaps), sum(g * g for g in gaps)),
    )

    got = features_of(flow)

    expected = {
        "log_duration_ms": math.log1p(100),
        "log_fwd_packets": math.log1p(3),
        "log_bwd_packets": math.log1p(2),
        "log_fwd_bytes": math.log1p(300),
        "log_bwd_bytes": math.log1p(1540),
        "log_fwd_payload_bytes": math.log1p(180),
        "log_bwd_payload_bytes": math.log1p(1460),
        "fwd_len_mean": 100.0,
        "bwd_len_mean": 770.0,
        "fwd_len_std": math.sqrt(3200 / 3),  # deviations -40, 0, 40
        "bwd_len_std": 730.0,
        "fwd_len_max": 140.0,
        "bwd_len_max": 1500.0,
        "fwd_byte_share": 300 / 1840,
        "log_packets_per_s": math.log1p(50),
        "log_bytes_per_s": math.log1p(18400),
        "log_iat_mean_ms": math.log1p(25),
        "log_iat_std_ms": math.log1p(math.sqrt(125)),  # deviations -15, -5, 5, 15
        "log_iat_max_ms": math.log1p(40),
        "log_fwd_syn": math.log1p(1),
        "log_bwd_syn": math.log1p(3),
        "log_fwd_fin": math.log1p(1),
        "log_bwd_fin": 0.0,
        "log_fwd_rst": 0.0,
        "log_bwd_rst": math.log1p(1),
        "fwd_psh_share": 1 / 3,
        "bwd_psh_share": 0.5,
        "is_tcp": 1.0,
        "is_udp": 0.0,
        "is_icmp": 0.0,
        "no_reply": 0.0,
        "tcp_without_syn": 0.0,
        "dst_port_is_system": 1.0,
        "src_port_is_system": 0.0,
    }
    assert got.keys() == expected.keys()
    for name, value in expected.items():
        assert got[name] == pytest.approx(value, rel=1e-12, abs=1e-12), name


def test_single_packet_flow_has_zeros_not_nan() -> None:
    got = features_of(make_flow(proto=17, dport=5353))
    assert all(math.isfinite(v) for v in got.values())
    for name in (
        "log_duration_ms",
        "log_packets_per_s",
        "log_bytes_per_s",
        "log_iat_mean_ms",
        "log_iat_std_ms",
        "bwd_len_mean",
        "bwd_len_std",
        "bwd_psh_share",
        "fwd_len_std",
    ):
        assert got[name] == 0.0, name
    assert (got["no_reply"], got["fwd_byte_share"]) == (1.0, 1.0)
    assert (got["is_udp"], got["is_tcp"], got["tcp_without_syn"]) == (1.0, 0.0, 0.0)
    assert got["dst_port_is_system"] == 0.0


def test_protocol_and_port_flags() -> None:
    icmp = features_of(make_flow(proto=1, sport=0, dport=0))
    assert (icmp["is_icmp"], icmp["dst_port_is_system"], icmp["src_port_is_system"]) == (1, 0, 0)
    assert (icmp["is_udp"], icmp["is_tcp"]) == (0.0, 0.0)
    assert features_of(make_flow(proto=58, sport=0, dport=0))["is_icmp"] == 1.0
    dns = features_of(make_flow(proto=17, sport=53, dport=53))
    assert (dns["dst_port_is_system"], dns["src_port_is_system"]) == (1.0, 1.0)
    assert features_of(make_flow(proto=132, dport=22))["dst_port_is_system"] == 1.0
    assert features_of(make_flow(proto=47, sport=0, dport=0))["is_udp"] == 0.0
    answered = make_flow(sport=22, dport=50000, bwd=DirectionStats(packets=1, bytes=40, syn=1))
    assert features_of(answered)["tcp_without_syn"] == 1.0
    midstream = features_of(make_flow(sport=22, dport=50000))
    assert (midstream["tcp_without_syn"], midstream["src_port_is_system"]) == (1.0, 1.0)
    assert midstream["dst_port_is_system"] == 0.0
    assert features_of(make_flow(dport=1023))["dst_port_is_system"] == 1.0
    assert features_of(make_flow(dport=1024))["dst_port_is_system"] == 0.0


def test_spread_of_large_gaps_is_exact() -> None:
    # Two gaps of 1800 s and 1800 s + 2 ns: the float formula loses the 1 ns deviation.
    low, high = 1800 * SECOND, 1800 * SECOND + 2
    flow = make_flow(duration_ns=low + high, iat=(2, low + high, low, high, low**2 + high**2))
    assert features_of(flow)["log_iat_std_ms"] == pytest.approx(math.log1p(1e-6), rel=1e-9)


def context_of(flows: list[Flow], window_s: float = 60) -> list[dict[str, float]]:
    table = build_features(flows, "flow_context", context_window_s=window_s)
    first = len(FEATURE_SETS["flow"])
    return [
        {
            name.removeprefix("log_"): round(math.expm1(value))
            for name, value in zip(table.names[first:], row[first:], strict=True)
        }
        for row in table.matrix.tolist()
    ]


def test_context_counts_what_each_endpoint_did_in_the_window() -> None:
    flows = [
        make_flow(0, A, dst=WEB, dport=22, name=1),
        make_flow(10, A, dst=WEB, dport=23, name=2),
        make_flow(20, A, dst=B, dport=23, name=3),
        make_flow(30, C, dst=WEB, dport=23, name=4),
        make_flow(40, A, dst=WEB, dport=23, name=5),
    ]

    got = context_of(flows)

    assert got[0] == {
        "src_flows": 1,
        "src_dst_ports": 1,
        "src_dst_hosts": 1,
        "dst_flows": 1,
        "dst_src_hosts": 1,
        "service_flows": 1,
    }
    assert got[2] == {
        "src_flows": 3,
        "src_dst_ports": 2,
        "src_dst_hosts": 2,
        "dst_flows": 1,
        "dst_src_hosts": 1,
        "service_flows": 1,
    }
    assert got[3] == {
        "src_flows": 1,
        "src_dst_ports": 1,
        "src_dst_hosts": 1,
        "dst_flows": 3,
        "dst_src_hosts": 2,
        "service_flows": 2,
    }
    assert got[4] == {
        "src_flows": 4,
        "src_dst_ports": 2,
        "src_dst_hosts": 2,
        "dst_flows": 4,
        "dst_src_hosts": 2,
        "service_flows": 3,
    }


def test_context_window_drops_flows_exactly_one_window_old() -> None:
    flows = [make_flow(0, name=1), make_flow(59.999, dport=80, name=2), make_flow(60, name=3)]
    got = context_of(flows)
    assert got[1]["src_flows"] == 2
    assert (got[2]["src_flows"], got[2]["src_dst_ports"], got[2]["service_flows"]) == (2, 2, 1)
    assert context_of(flows, window_s=61)[2]["src_flows"] == 3


def test_ports_and_hosts_leave_the_window_with_their_flows() -> None:
    flows = [
        make_flow(0, A, dst=B, dport=1, name=1),
        make_flow(30, A, dst=WEB, dport=2, name=2),
        make_flow(70, A, dst=WEB, dport=2, name=3),
    ]
    last = context_of(flows)[2]
    assert (last["src_flows"], last["src_dst_ports"], last["src_dst_hosts"]) == (2, 1, 1)

    flows = [
        make_flow(0, B, dst=WEB, name=1),
        make_flow(30, A, dst=WEB, name=2),
        make_flow(70, A, dst=WEB, sport=40001, name=3),
    ]
    last = context_of(flows)[2]
    assert (last["dst_flows"], last["dst_src_hosts"], last["service_flows"]) == (2, 1, 2)


def test_default_window_is_sixty_seconds() -> None:
    flows = [make_flow(0, name=1), make_flow(45, name=2), make_flow(60, name=3)]
    table = build_features(flows, "flow_context")
    column = table.names.index("log_src_flows")
    assert [round(math.expm1(v)) for v in table.matrix[:, column]] == [1, 2, 2]


def test_context_follows_start_time_not_input_order() -> None:
    flows = [
        make_flow(20, dport=3, name=3),
        make_flow(0, dport=1, name=1),
        make_flow(10, dport=2, name=2),
    ]
    table = build_features(flows, "flow_context")
    assert table.flow_ids == tuple(f.flow_id for f in flows)
    assert [row["src_dst_ports"] for row in context_of(flows)] == [3, 1, 2]


def test_flows_starting_together_are_ordered_by_id() -> None:
    flows = [make_flow(5, dport=2, name=2), make_flow(5, dport=1, name=1)]
    assert [row["src_flows"] for row in context_of(flows)] == [2, 1]


def test_same_service_on_another_protocol_is_a_different_service() -> None:
    flows = [make_flow(0, dport=53, proto=6, name=1), make_flow(1, dport=53, proto=17, name=2)]
    assert context_of(flows)[1]["service_flows"] == 1


def test_feature_sets_and_descriptions() -> None:
    flow_set, context_set = FEATURE_SETS["flow"], FEATURE_SETS["flow_context"]
    assert context_set[: len(flow_set)] == flow_set
    assert len(context_set) == len(flow_set) + 6 == len(set(context_set))
    described = describe_features("flow_context")
    assert tuple(name for name, _ in described) == context_set
    assert all(about for _, about in described)
    identifying = ("ip", "addr", "port_number")
    assert not [n for n in context_set if any(word in n.split("_") for word in identifying)]


def test_empty_input_gives_an_empty_table() -> None:
    table = build_features([], "flow_context")
    assert table.flow_ids == ()
    assert table.matrix.shape == (0, len(FEATURE_SETS["flow_context"]))


def test_bad_arguments_are_rejected() -> None:
    with pytest.raises(
        FeatureError, match="unknown feature set 'payload'; known: flow, flow_context"
    ):
        build_features([], "payload")
    with pytest.raises(FeatureError, match="unknown feature set"):
        describe_features("payload")
    for window in (0, -1, 1e-10, math.nan, math.inf):
        with pytest.raises(FeatureError, match="context_window_s must be at least 1 ns"):
            build_features([], "flow_context", context_window_s=window)
    with pytest.raises(FeatureError, match="repeat a flow ID"):
        build_features([make_flow(name=7), make_flow(1, name=7)])


def test_impossible_counters_are_reported_with_the_flow() -> None:
    negative = make_flow(fwd=DirectionStats(packets=1, bytes=-784), name=9)
    with pytest.raises(FeatureError, match=f"flow {9:032x} has counters no capture produces"):
        build_features([negative])
    huge = make_flow(duration_ns=5, iat=(2, 5, 1, 4, 10**400), name=9)
    with pytest.raises(FeatureError, match="has counters no capture produces"):
        build_features([huge])


def test_features_csv_round_trips_every_value() -> None:
    flows = [make_flow(0, name=1), make_flow(0.25, dport=80, duration_ns=3, name=2)]
    table = build_features(flows, "flow_context")
    out = io.StringIO()

    write_features_csv(table, out)

    lines = out.getvalue().splitlines()
    assert lines[0].split(",") == ["flow_id", *table.names]
    assert [line.split(",")[0] for line in lines[1:]] == list(table.flow_ids)
    parsed = np.array([[float(v) for v in line.split(",")[1:]] for line in lines[1:]])
    assert np.array_equal(parsed, table.matrix)
