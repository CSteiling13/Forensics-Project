from __future__ import annotations

import io
import json
import math
import time

import numpy as np
import pytest

from ntad.alerts import (
    AlertError,
    display_filter,
    raise_alerts,
    score_threshold,
    unusual_features,
    write_alerts_jsonl,
)
from ntad.contracts import DirectionStats, Flow, FlowKey

SHA = "c" * 64
START = 1_499_170_672_000_000_042
END = 1_499_170_673_500_000_000


def make_flow(
    name: int = 1,
    src: str = "10.0.0.5",
    sport: int = 40000,
    dst: str = "192.0.2.80",
    dport: int = 443,
    proto: int = 6,
) -> Flow:
    return Flow(
        flow_id=f"{name:032x}",
        evidence_sha256=SHA,
        key=FlowKey(src, sport, dst, dport, proto),
        ts_start_ns=START,
        ts_end_ns=END,
        fwd=DirectionStats(packets=3, bytes=300),
        bwd=DirectionStats(packets=2, bytes=1540),
        iat_count=4,
        iat_sum_ns=END - START,
        iat_min_ns=1,
        iat_max_ns=END - START,
        iat_sq_sum_ns2=(END - START) ** 2,
        end_reason="fin",
    )


TIMES = " && frame.time_epoch >= 1499170672.000000042 && frame.time_epoch <= 1499170673.500000000"


def test_threshold_is_the_score_the_given_share_of_training_exceeds() -> None:
    # Sorted: 1 2 3 3 3 5 6 7 8 9. The three 3s cannot be split.
    train = np.array([5.0, 1.0, 3.0, 3.0, 9.0, 7.0, 3.0, 2.0, 8.0, 6.0])
    cases = ((0.01, 9.0), (0.1, 8.0), (0.2, 7.0), (0.25, 7.0), (0.5, 3.0), (0.75, 3.0), (0.8, 2.0))
    for share, expected in cases:
        assert score_threshold(train, share) == expected, share
        assert (train > expected).mean() <= share


def test_threshold_rejects_bad_input() -> None:
    for scores in (np.array([]), np.array([1.0, math.nan]), np.array([math.inf])):
        with pytest.raises(AlertError, match="finite and not empty"):
            score_threshold(scores, 0.1)
    for share in (0.0, 1.0, -0.1, math.nan):
        with pytest.raises(AlertError, match="between 0 and 1"):
            score_threshold(np.array([1.0, 2.0]), share)


def test_filter_for_tcp_over_ipv4() -> None:
    assert display_filter(make_flow()) == (
        "((ip.src == 10.0.0.5 && ip.dst == 192.0.2.80"
        " && tcp.srcport == 40000 && tcp.dstport == 443)"
        " || (ip.src == 192.0.2.80 && ip.dst == 10.0.0.5"
        " && tcp.srcport == 443 && tcp.dstport == 40000)) && !icmp" + TIMES
    )


def test_filter_for_udp_over_ipv6() -> None:
    flow = make_flow(src="2001:db8::1", sport=5353, dst="2001:db8::2", dport=53, proto=17)
    assert display_filter(flow) == (
        "((ipv6.src == 2001:db8::1 && ipv6.dst == 2001:db8::2"
        " && udp.srcport == 5353 && udp.dstport == 53)"
        " || (ipv6.src == 2001:db8::2 && ipv6.dst == 2001:db8::1"
        " && udp.srcport == 53 && udp.dstport == 5353)) && !icmpv6" + TIMES
    )


def test_filter_for_protocols_without_ports() -> None:
    icmp = make_flow(sport=0, dport=0, proto=1)
    assert display_filter(icmp) == (
        "((ip.src#1 == 10.0.0.5 && ip.dst#1 == 192.0.2.80)"
        " || (ip.src#1 == 192.0.2.80 && ip.dst#1 == 10.0.0.5)) && ip.proto#1 == 1" + TIMES
    )
    icmp6 = make_flow(src="2001:db8::1", sport=0, dst="2001:db8::2", dport=0, proto=58)
    assert display_filter(icmp6) == (
        "((ipv6.src#1 == 2001:db8::1 && ipv6.dst#1 == 2001:db8::2)"
        " || (ipv6.src#1 == 2001:db8::2 && ipv6.dst#1 == 2001:db8::1)) && icmpv6" + TIMES
    )
    gre6 = make_flow(src="2001:db8::1", sport=0, dst="2001:db8::2", dport=0, proto=47)
    assert (
        " && (ipv6.nxt == 47 || ipv6.hopopts.nxt == 47 || ipv6.dstopts.nxt == 47"
        " || ipv6.routing.nxt == 47 || ipv6.fraghdr.nxt == 47) && frame.time_epoch"
    ) in display_filter(gre6)
    sctp = display_filter(make_flow(proto=132))
    assert "sctp.srcport == 40000" in sctp
    assert ")) && !icmp && frame" in sctp


TRAIN = np.array([[float(n), float(n % 2), 5.0] for n in range(1, 10)])
NAMES = ("size", "flag", "constant")


def test_reasons_are_the_rarest_features_first() -> None:
    rows = np.array([[100.0, 1.0, 5.0], [5.0, 0.0, 6.0]])

    first, second = unusual_features(TRAIN, NAMES, rows, 2)

    # 100 is beyond all 9 training sizes: with itself, 1 of 10. Flag is 1 in 5 training
    # flows: with itself, 6 of 10. Size 5 has 5 flows on either side and flag 0 has 4.
    assert [r.feature for r in first] == ["size", "flag"]
    assert first[0].value == 100.0
    assert first[0].training_share == pytest.approx(1 / 10)
    assert first[1].training_share == pytest.approx(6 / 10)
    assert [r.feature for r in second] == ["constant", "flag"]
    assert second[0].training_share == pytest.approx(1 / 10)
    assert second[1].training_share == pytest.approx(5 / 10)


def test_equally_rare_features_keep_column_order() -> None:
    (reasons,) = unusual_features(TRAIN, NAMES, np.array([[100.0, 7.0, 9.0]]), 3)
    assert [r.feature for r in reasons] == ["size", "flag", "constant"]


def test_reasons_for_no_rows_and_bad_count() -> None:
    assert unusual_features(TRAIN, NAMES, np.empty((0, 3)), 2) == []
    with pytest.raises(AlertError, match="at least one reason"):
        unusual_features(TRAIN, NAMES, TRAIN, 0)


def raised_for(scores: list[float], threshold: float) -> list[tuple[int, str, float]]:
    flows = [make_flow(name) for name in (3, 1, 2, 4)]
    features = np.array([[2.0, 0.0, 5.0], [100.0, 1.0, 5.0], [3.0, 1.0, 5.0], [4.0, 0.0, 5.0]])
    raised = raise_alerts(
        flows,
        np.array(scores),
        threshold,
        train=TRAIN,
        names=NAMES,
        features=features,
        run_id="run1",
        method="ecdf_tail",
        reasons=1,
    )
    return [(item.alert.rank, item.alert.flow_id[-1], item.alert.score) for item in raised]


def test_alerts_are_above_the_threshold_and_ranked() -> None:
    assert raised_for([0.5, 0.9, 0.7, 0.2], 0.5) == [(1, "1", 0.9), (2, "2", 0.7)]
    assert raised_for([0.5, 0.9, 0.7, 0.2], 0.9) == []
    assert raised_for([0.9, 0.9, 0.9, 0.2], 0.5) == [(1, "1", 0.9), (2, "2", 0.9), (3, "3", 0.9)]


def test_alert_carries_the_flow_its_reasons_and_its_filter() -> None:
    flow = make_flow(7)
    (item,) = raise_alerts(
        [flow],
        np.array([4.2]),
        1.0,
        train=TRAIN,
        names=NAMES,
        features=np.array([[100.0, 1.0, 5.0]]),
        run_id="run1",
        method="isolation_forest",
    )
    assert item.flow is flow
    assert item.alert.flow_id == flow.flow_id
    assert item.alert.evidence_sha256 == SHA
    assert (item.alert.run_id, item.alert.method) == ("run1", "isolation_forest")
    assert item.alert.top_features == ("size", "flag", "constant")
    assert item.alert.display_filter == display_filter(flow)
    assert [r.feature for r in item.reasons] == ["size", "flag", "constant"]


def test_mismatched_inputs_are_rejected() -> None:
    with pytest.raises(AlertError, match="differ in number"):
        raise_alerts(
            [make_flow()],
            np.array([1.0, 2.0]),
            0.5,
            train=TRAIN,
            names=NAMES,
            features=np.array([[1.0, 1.0, 5.0]]),
            run_id="r",
            method="m",
        )
    with pytest.raises(AlertError, match="differ in number"):
        raise_alerts(
            [make_flow()],
            np.array([1.0]),
            0.5,
            train=TRAIN,
            names=NAMES,
            features=np.empty((0, 3)),
            run_id="r",
            method="m",
        )


def test_scores_that_are_not_numbers_are_rejected() -> None:
    for scores, threshold in (([math.nan], 0.5), ([math.inf], 0.5), ([1.0], math.nan)):
        with pytest.raises(AlertError, match="must be finite"):
            raise_alerts(
                [make_flow()],
                np.array(scores),
                threshold,
                train=TRAIN,
                names=NAMES,
                features=np.array([[1.0, 1.0, 5.0]]),
                run_id="r",
                method="m",
            )


def test_times_are_written_in_utc_whatever_the_local_zone(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("TZ", "Asia/Tokyo")
    time.tzset()
    try:
        test_alerts_file_has_one_json_object_per_alert()
    finally:
        monkeypatch.undo()
        time.tzset()


def test_alerts_file_has_one_json_object_per_alert() -> None:
    flows = [make_flow(1), make_flow(2, proto=17)]
    raised = raise_alerts(
        flows,
        np.array([0.9, 0.8]),
        0.5,
        train=TRAIN,
        names=NAMES,
        features=np.array([[100.0, 1.0, 5.0], [5.0, 0.0, 6.0]]),
        run_id="run1",
        method="ecdf_tail",
        reasons=1,
    )
    out = io.StringIO()

    write_alerts_jsonl(raised, out)

    first, second = (json.loads(line) for line in out.getvalue().splitlines())
    assert first == {
        "rank": 1,
        "score": 0.9,
        "method": "ecdf_tail",
        "run_id": "run1",
        "flow_id": f"{1:032x}",
        "evidence_sha256": SHA,
        "src_ip": "10.0.0.5",
        "src_port": 40000,
        "dst_ip": "192.0.2.80",
        "dst_port": 443,
        "proto": 6,
        "start_utc": "2017-07-04T12:17:52.000000042Z",
        "end_utc": "2017-07-04T12:17:53.500000000Z",
        "ts_start_ns": START,
        "ts_end_ns": END,
        "packets": 5,
        "bytes": 1840,
        "reasons": [{"feature": "size", "value": 100.0, "training_share": pytest.approx(0.1)}],
        "display_filter": display_filter(flows[0]),
    }
    assert (second["rank"], second["proto"]) == (2, 17)
    assert second["reasons"][0]["feature"] == "constant"
