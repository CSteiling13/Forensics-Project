from __future__ import annotations

import json

import pytest

from ntad.alerts import RaisedAlert, Reason, display_filter
from ntad.contracts import Alert, DirectionStats, Flow, FlowKey
from ntad.narrative import (
    HOST_SWEEP_HOSTS,
    LARGE_TRANSFER_BYTES,
    PORT_SCAN_PORTS,
    REPEATED_CONNECTIONS,
    Case,
    Incident,
    NarrativeError,
    group_incidents,
    incident_record,
    render_report,
)

SHA = "d" * 64
SECOND = 10**9
T0 = 1_499_449_905 * SECOND  # 2017-07-07 17:51:45 UTC
SCANNER, WEB, DESK = "172.16.0.1", "192.168.10.50", "192.168.10.25"


def alert(
    rank: int,
    at_s: float,
    src: str = SCANNER,
    dst: str = WEB,
    dport: int = 80,
    proto: int = 6,
    size: int = 100,
    lasted_s: float = 1.0,
    features: tuple[str, ...] = ("log_src_flows",),
) -> RaisedAlert:
    start = T0 + round(at_s * SECOND)
    flow = Flow(
        flow_id=f"{rank:032x}",
        evidence_sha256=SHA,
        key=FlowKey(src, 40000, dst, dport, proto),
        ts_start_ns=start,
        ts_end_ns=start + round(lasted_s * SECOND),
        fwd=DirectionStats(packets=2, bytes=size),
        bwd=DirectionStats(packets=1, bytes=size),
        iat_count=2,
        iat_sum_ns=1,
        iat_min_ns=0,
        iat_max_ns=1,
        iat_sq_sum_ns2=1,
        end_reason="fin",
    )
    record = Alert(
        flow.flow_id, SHA, "run1", "ecdf_tail", 10.0 / rank, rank, features, display_filter(flow)
    )
    return RaisedAlert(record, flow, tuple(Reason(name, 1.5, 0.001) for name in features))


def test_alerts_of_a_host_split_where_the_gap_is_too_long() -> None:
    alerts = [alert(1, 0), alert(2, 300), alert(3, 601), alert(4, 10, src=DESK)]

    incidents = group_incidents(alerts, "run1")

    assert [(i.actor, i.alerts) for i in incidents] == [(SCANNER, 2), (DESK, 1), (SCANNER, 1)]
    first, desk, later = incidents
    assert (first.ts_start_ns, first.ts_end_ns) == (T0, T0 + 301 * SECOND)
    assert later.ts_start_ns == T0 + 601 * SECOND
    assert len({first.incident_id, desk.incident_id, later.incident_id}) == 3
    assert len(first.incident_id) == 12
    assert [i.alerts for i in group_incidents(alerts, "run1", merge_gap_s=301)] == [3, 1]


def test_incident_ends_with_its_longest_flow_not_its_last() -> None:
    (incident,) = group_incidents([alert(1, 0, lasted_s=500), alert(2, 10)], "run1")
    assert incident.ts_end_ns == T0 + 500 * SECOND


def test_grouping_does_not_depend_on_the_order_alerts_arrive_in() -> None:
    alerts = [alert(n + 1, n * 7.0, dport=n % 3, src=(SCANNER, DESK)[n % 2]) for n in range(30)]
    forward = group_incidents(alerts, "run1")
    assert group_incidents(alerts[::-1], "run1") == forward
    assert group_incidents(alerts, "run2")[0].incident_id != forward[0].incident_id


def test_incident_totals_and_listings() -> None:
    alerts = [
        alert(5, 0, dport=22, size=1000, features=("a", "b")),
        alert(2, 1, dport=22, features=("b",)),
        alert(9, 2, dport=80, features=("b", "c")),
        alert(1, 3, dst="192.168.10.51", dport=80, proto=17, features=("a",)),
    ]

    (incident,) = group_incidents(alerts, "run1")

    assert (incident.alerts, incident.packets, incident.bytes) == (4, 12, 2600)
    assert (incident.responders, incident.ports) == (2, 2)
    assert incident.top_responders == ((WEB, 3), ("192.168.10.51", 1))
    assert incident.top_services == (
        (f"{WEB} tcp/22", 2),
        (f"{WEB} tcp/80", 1),
        ("192.168.10.51 udp/80", 1),
    )
    assert incident.top_features == (("b", 3), ("a", 2), ("c", 1))
    assert [item.alert.rank for item in incident.examples] == [1, 2, 5]
    assert incident.patterns == ()
    assert incident.display_filter == (
        f"ip.addr == {SCANNER} && frame.time_epoch >= 1499449905.000000000"
        " && frame.time_epoch <= 1499449909.000000000"
    )


def test_listings_name_at_most_five_and_break_ties_by_name() -> None:
    alerts = [alert(n + 1, n, dst=f"10.0.0.{9 - n}") for n in range(7)]
    (incident,) = group_incidents(alerts, "run1")
    assert [host for host, _ in incident.top_responders] == [f"10.0.0.{n}" for n in range(3, 8)]
    assert incident.responders == 7


def pattern_of(alerts: list[RaisedAlert]) -> tuple[str, ...]:
    (incident,) = group_incidents(alerts, "run1")
    return incident.patterns


def test_patterns_start_exactly_at_their_thresholds() -> None:
    scan = [alert(n + 1, 0, dport=n) for n in range(PORT_SCAN_PORTS)]
    assert pattern_of(scan) == ("many ports on one host",)
    assert pattern_of(scan[1:]) == ()
    spread = [alert(n + 1, 0, dst=f"10.0.{n}.1", dport=n) for n in range(PORT_SCAN_PORTS)]
    assert "many ports on one host" not in pattern_of(spread)

    sweep = [alert(n + 1, 0, dst=f"10.0.0.{n + 1}") for n in range(HOST_SWEEP_HOSTS)]
    assert pattern_of(sweep) == ("many hosts",)
    assert pattern_of(sweep[1:]) == ()

    repeat = [alert(n + 1, 0) for n in range(REPEATED_CONNECTIONS)]
    assert pattern_of(repeat) == ("many connections to one service",)
    assert pattern_of(repeat[1:]) == ()

    half = LARGE_TRANSFER_BYTES // 2
    assert pattern_of([alert(1, 0, size=half)]) == ("large transfer",)
    assert pattern_of([alert(1, 0, size=half - 1)]) == ()


def test_ipv6_incident_filter_and_other_protocol_names() -> None:
    alerts = [
        alert(1, 0, src="2001:db8::1", dst="2001:db8::2", dport=0, proto=58),
        alert(2, 1, src="2001:db8::1", dst="2001:db8::2", dport=0, proto=47),
    ]
    (incident,) = group_incidents(alerts, "run1")
    assert incident.display_filter.startswith("ipv6.addr == 2001:db8::1 && ")
    assert [name for name, _ in incident.top_services] == [
        "2001:db8::2 icmpv6/0",
        "2001:db8::2 ip-proto-47/0",
    ]


def test_no_alerts_no_incidents_and_bad_gap() -> None:
    assert group_incidents([], "run1") == []
    for gap in (0, -5):
        with pytest.raises(NarrativeError, match="merge_gap_s must be positive"):
            group_incidents([], "run1", merge_gap_s=gap)


def test_incident_record_is_plain_json() -> None:
    (incident,) = group_incidents([alert(2, 0), alert(1, 1, dport=22)], "run1")
    record = incident_record(incident)
    assert json.loads(json.dumps(record)) == record
    assert record["start_utc"] == "2017-07-07T17:51:45.000000000Z"
    assert record["end_utc"] == "2017-07-07T17:51:47.000000000Z"
    assert record["example_flow_ids"] == [f"{1:032x}", f"{2:032x}"]
    assert record["top_services"] == [[f"{WEB} tcp/22", 1], [f"{WEB} tcp/80", 1]]
    assert record["display_filter"] == incident.display_filter
    assert (record["alerts"], record["responders"], record["ports"]) == (2, 1, 2)


def case_of(incidents: list[Incident], alerts: int) -> Case:
    settings: dict[str, object] = {
        "detector": "ecdf_tail",
        "feature_set": "flow_context",
        "seed": 1,
        "alert_share": 0.01,
        "versions": {"ntad": "0.1.0"},
        "train": {"evidence_sha256": ["e" * 64], "flows": 900},
        "scored": {"evidence_sha256": [SHA], "flows": 1000},
    }
    return Case("run1", settings, 2.25, 1000, alerts, T0, T0 + 3700 * SECOND, 300, incidents)


def test_report_states_the_case_with_ids() -> None:
    scan = [alert(n + 1, n * 0.01, dport=n) for n in range(150)]
    download = [
        alert(200, 5000, src=DESK, dst="13.107.4.50", size=LARGE_TRANSFER_BYTES, lasted_s=700)
    ]
    incidents = group_incidents([*scan, *download], "run1")

    report = render_report(case_of(incidents, 151))

    assert report.startswith("# Case report, run `run1`\n")
    assert "- Flows examined: 1,000, from 2017-07-07 17:51:45 to 2017-07-07 18:53:25 UTC." in report
    assert SHA in report
    assert "e" * 64 in report
    assert "Detector `ecdf_tail` on feature set `flow_context`, seed 1" in report
    assert "above 2.25, the score that 1.00% of baseline flows exceed" in report
    assert "start no more than 300 s apart" in report
    assert "151 of 1,000 flows were alerted (15.1%), in 2 incidents." in report
    scan_id, download_id = (i.incident_id for i in incidents)
    assert (
        f"| 1 | `{scan_id}` | {SCANNER} | 2017-07-07 17:51:45 | 2.5 s | 150 | 1 | 150 |"
        " many ports on one host, many connections to one service |"
    ) not in report  # each port is its own service, so only the port pattern applies
    assert (
        f"| 1 | `{scan_id}` | {SCANNER} | 2017-07-07 17:51:45 | 2.5 s | 150 | 1 | 150 |"
        " many ports on one host |"
    ) in report
    assert (
        f"| 2 | `{download_id}` | {DESK} | 2017-07-07 19:15:05 | 11 min 40 s | 1 | 1 | 1 |"
        in report
    )
    assert f"### 1. Incident `{scan_id}`: {SCANNER}" in report
    assert "- **Reached:** 1 host on 150 distinct ports" in report
    assert "- **Volume:** 1 alerted flows, 3 packets, 200.0 MB" in report
    assert f"| 1 | 10.000 | `{1:032x}` | {WEB} tcp/0 | 2017-07-07 17:51:45 |" in report
    assert "log_src_flows (as extreme in 0.1000% of baseline)" in report
    assert incidents[0].examples[0].alert.display_filter in report
    assert incidents[1].display_filter in report
    assert "## 6. What this report cannot show" in report
    assert "Unusual is not malicious" in report
    assert report.endswith("```\n")
    assert render_report(case_of(incidents, 151)) == report


def test_report_details_only_the_largest_incidents() -> None:
    alerts = [alert(1, 0), alert(2, 1), alert(3, 2, src=DESK), alert(4, 3, src="192.168.10.9")]
    incidents = group_incidents(alerts, "run1")

    report = render_report(case_of(incidents, 4), detailed=1)

    assert report.count("\n### ") == 1
    assert "2 smaller incidents with 2 alerts are in the incidents file" in report
    assert "smaller incidents" not in render_report(case_of(incidents, 4), detailed=3)
    nothing = render_report(case_of([], 0))
    assert "0 of 1,000 flows were alerted (0.0%), in 0 incidents." in nothing
    with pytest.raises(NarrativeError, match="detailed must not be negative"):
        render_report(case_of(incidents, 4), detailed=-1)


def test_durations_and_sizes_read_naturally() -> None:
    long_one = [alert(1, 0, lasted_s=2 * 3600 + 5 * 60 + 9, size=700)]
    report = render_report(case_of(group_incidents(long_one, "run1"), 1))
    assert "(2 h 05 min)" in report
    assert ", 1.4 kB" in report
    tiny = render_report(case_of(group_incidents([alert(1, 0, size=10)], "run1"), 1))
    assert ", 20 B" in tiny
