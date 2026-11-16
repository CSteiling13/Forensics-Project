from __future__ import annotations

import html
import json
import re
from dataclasses import replace
from html.parser import HTMLParser

from ntad.alerts import RaisedAlert, Reason, display_filter
from ntad.contracts import Alert, DirectionStats, EvidenceFile, Flow, FlowKey
from ntad.narrative import (
    _LIMITS,
    HOST_SWEEP_HOSTS,
    LARGE_VOLUME_BYTES,
    MERGE_GAP_S,
    PORT_SCAN_PORTS,
    REPEATED_CONNECTIONS,
    Case,
    Incident,
    group_incidents,
    incident_record,
    render_html,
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
    syn: int = 1,
) -> RaisedAlert:
    start = T0 + round(at_s * SECOND)
    flow = Flow(
        flow_id=f"{rank:032x}",
        evidence_sha256=SHA,
        key=FlowKey(src, 40000, dst, dport, proto),
        ts_start_ns=start,
        ts_end_ns=start + round(lasted_s * SECOND),
        fwd=DirectionStats(packets=2, bytes=size, syn=syn),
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
    alerts = [alert(1, 0), alert(2, MERGE_GAP_S), alert(3, 2 * MERGE_GAP_S + 1)]
    alerts.append(alert(4, 10, src=DESK))

    incidents = group_incidents(alerts, "run1")

    assert [(i.actor, i.alerts) for i in incidents] == [(SCANNER, 2), (DESK, 1), (SCANNER, 1)]
    first, desk, later = incidents
    assert (first.ts_start_ns, first.last_start_ns) == (T0, T0 + 300 * SECOND)
    assert first.ts_end_ns == T0 + 301 * SECOND
    assert later.ts_start_ns == later.last_start_ns == T0 + 601 * SECOND
    assert len({first.incident_id, desk.incident_id, later.incident_id}) == 3
    assert len(first.incident_id) == 12
    assert {i.run_id for i in incidents} == {"run1"}
    assert first.evidence_sha256 == (SHA,)


def test_members_are_the_actors_alerts_between_first_and_last_start() -> None:
    # A long flow makes the first incident end after the second one starts.
    alerts = [alert(1, 0, lasted_s=1000), alert(2, 10), alert(3, 400), alert(4, 405)]
    early, late = sorted(group_incidents(alerts, "run1"), key=lambda i: i.ts_start_ns)
    assert early.ts_end_ns > late.ts_start_ns

    for incident, expected in ((early, {1, 2}), (late, {3, 4})):
        members = {
            a.alert.rank
            for a in alerts
            if a.flow.key.src_ip == incident.actor
            and incident.ts_start_ns <= a.flow.ts_start_ns <= incident.last_start_ns
        }
        assert members == expected


def test_grouping_does_not_depend_on_the_order_alerts_arrive_in() -> None:
    alerts = [alert(n + 1, n * 7.0, dport=n % 3, src=(SCANNER, DESK)[n % 2]) for n in range(30)]
    alerts += [alert(40, 0, src="10.0.0.2"), alert(41, 0, src="10.0.0.1")]
    forward = group_incidents(alerts, "run1")
    assert group_incidents(alerts[::-1], "run1") == forward
    assert [i.actor for i in forward[-2:]] == ["10.0.0.1", "10.0.0.2"]
    other_run = group_incidents(alerts, "run2")
    assert {i.incident_id for i in other_run}.isdisjoint(i.incident_id for i in forward)
    same_start = group_incidents([alert(1, 0), alert(2, 0, src=DESK)], "run1")
    assert same_start[0].incident_id != same_start[1].incident_id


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
    assert (incident.patterns, incident.direction_uncertain) == ((), 0)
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

    half = LARGE_VOLUME_BYTES // 2
    assert pattern_of([alert(1, 0, size=half)]) == ("large total volume",)
    assert pattern_of([alert(1, 0, size=half - 1)]) == ()


def test_replies_without_a_syn_do_not_make_a_pattern() -> None:
    # A scanned host's resets, recorded as flows of its own towards the scanner.
    replies = [alert(n + 1, 0, src=WEB, dst=SCANNER, dport=n, syn=0) for n in range(200)]
    (incident,) = group_incidents(replies, "run1")
    assert (incident.patterns, incident.direction_uncertain, incident.alerts) == ((), 200, 200)

    mixed = [*replies, *(alert(300 + n, 0, src=WEB, dport=n) for n in range(PORT_SCAN_PORTS))]
    (incident,) = group_incidents(mixed, "run1")
    assert incident.patterns == ("many ports on one host",)
    assert incident.direction_uncertain == 200

    udp = [alert(n + 1, 0, dport=n, proto=17, syn=0) for n in range(PORT_SCAN_PORTS)]
    (incident,) = group_incidents(udp, "run1")
    assert (incident.patterns, incident.direction_uncertain) == (("many ports on one host",), 0)


def test_ipv6_incident_filter_and_other_protocol_names() -> None:
    alerts = [
        alert(1, 0, src="2001:db8::1", dst="2001:db8::2", dport=0, proto=58),
        alert(2, 1, src="2001:db8::1", dst="2001:db8::2", dport=0, proto=47),
        alert(3, 2, src="2001:db8::1", dst="2001:db8::2", dport=9, proto=132),
        alert(4, 3, src="2001:db8::1", dst="2001:db8::2", dport=0, proto=1),
    ]
    (incident,) = group_incidents(alerts, "run1")
    assert incident.display_filter.startswith("ipv6.addr == 2001:db8::1 && ")
    assert [name for name, _ in incident.top_services] == [
        "2001:db8::2 icmp",
        "2001:db8::2 icmpv6",
        "2001:db8::2 ip-proto-47",
        "2001:db8::2 sctp/9",
    ]
    assert (incident.ports, incident.responders) == (1, 1)


def test_no_alerts_no_incidents() -> None:
    assert group_incidents([], "run1") == []


def test_incident_record_is_plain_json() -> None:
    (incident,) = group_incidents([alert(2, 0, syn=0), alert(1, 1, dport=22, size=7)], "run1")
    record = incident_record(incident)
    assert json.loads(json.dumps(record)) == record
    assert record == {
        "incident_id": incident.incident_id,
        "run_id": "run1",
        "evidence_sha256": [SHA],
        "actor": SCANNER,
        "start_utc": "2017-07-07T17:51:45.000000000Z",
        "end_utc": "2017-07-07T17:51:47.000000000Z",
        "ts_start_ns": T0,
        "last_start_ns": T0 + SECOND,
        "ts_end_ns": T0 + 2 * SECOND,
        "alerts": 2,
        "direction_uncertain": 1,
        "packets": 6,
        "bytes": 214,
        "responders": 1,
        "ports": 2,
        "top_responders": [[WEB, 2]],
        "top_services": [[f"{WEB} tcp/22", 1], [f"{WEB} tcp/80", 1]],
        "top_features": [["log_src_flows", 2]],
        "patterns": [],
        "example_flow_ids": [f"{1:032x}", f"{2:032x}"],
        "display_filter": incident.display_filter,
    }


SETTINGS: dict[str, object] = {
    "detector": "ecdf_tail",
    "feature_set": "flow_context",
    "seed": 0,
    "alert_share": 0.01,
    "versions": {"ntad": "0.1.0"},
    "baseline": {"evidence_sha256": ["e" * 64], "flows": 900},
    "examined": {"evidence_sha256": [SHA], "flows": 1000},
}


def case_of(incidents: list[Incident], alerts: int, skipped: dict[str, int] | None = None) -> Case:
    return Case(
        run_id="run1",
        settings=SETTINGS,
        threshold=2.25,
        evidence=EvidenceFile("suspect.pcap", SHA, 123456),
        packets=5000,
        skipped={"non_ip": 12, "fragment": 3} if skipped is None else skipped,
        flows=1000,
        alerts=alerts,
        ts_first_ns=T0,
        ts_last_ns=T0 + 3700 * SECOND,
        incidents=incidents,
    )


def test_report_states_the_case_with_ids() -> None:
    scan = [alert(n + 1, n * 0.01, dport=n) for n in range(150)]
    scan.append(alert(160, 1.0, dport=7, syn=0))
    download = [
        alert(200, 5000, src=DESK, dst="13.107.4.50", size=LARGE_VOLUME_BYTES, lasted_s=700)
    ]
    incidents = group_incidents([*scan, *download], "run1")
    scan_incident, download_incident = incidents

    report = render_report(case_of(incidents, 152))

    for expected in (
        "# Case report, run `run1`\n",
        f"- Capture examined: `suspect.pcap`, 123,456 bytes, SHA-256 `{SHA}`.",
        "- 5,000 packets, 1,000 flows, from 2017-07-07 17:51:45 to 2017-07-07 18:53:25 UTC.",
        "- Packets not placed in a flow and so not examined: 3 fragment, 12 non_ip.",
        "- Detector `ecdf_tail` on feature set `flow_context`, fitted on the baseline",
        "above 2.25, the score that 1.00% of baseline flows exceed",
        "start no more than 300 s apart",
        "a large total volume is 100.0 MiB or more, both directions",
        "152 of 1,000 flows were alerted (15.2%), in 2 incidents.",
        f"| 1 | `{scan_incident.incident_id}` | {SCANNER} | 2017-07-07 17:51:45 | 2.5 s | 151 |"
        " 1 | 150 | many ports on one host |",
        f"| 2 | `{download_incident.incident_id}` | {DESK} | 2017-07-07 19:15:05 |"
        " 11 min 40 s | 1 | 1 | 1 | large total volume |",
        f"### 1. Incident `{scan_incident.incident_id}`: {SCANNER}",
        "- **Contacted:** 1 host on 150 distinct ports",
        "- **Volume:** 1 alerted flow, 3 packets, 200.0 MiB",
        "- **Direction uncertain:** 1 alerted flow began without a SYN from this host",
        f"- **Its alerts:** lines of `alerts.jsonl` with `src_ip` {SCANNER} and `ts_start_ns`"
        f" from {T0} to {T0 + 1_490_000_000}",
        f"- **All packets of this host in the time span, alerted or not:**"
        f" `{download_incident.display_filter}`",
        f"| 1 | 10.000 | `{1:032x}` | {WEB} tcp/0 | 2017-07-07 17:51:45 |"
        " log_src_flows (as extreme in 0.1000% of baseline) |",
        scan_incident.examples[0].alert.display_filter,
        "## 6. What this report cannot show",
        json.dumps(SETTINGS, indent=2, sort_keys=True),
    ):
        assert expected in report, expected
    assert report.count("**Direction uncertain:**") == 1
    assert all(f"- {limit}" in report for limit in _LIMITS)
    assert len(_LIMITS) == 9
    assert report.endswith("```\n")
    assert render_report(case_of(incidents, 152)) == report


def test_report_details_only_the_ten_largest_incidents() -> None:
    alerts = [alert(n + 1, 0, src=f"10.0.0.{n + 1}") for n in range(12)]
    alerts.append(alert(50, 1, src="10.0.0.1"))
    incidents = group_incidents(alerts, "run1")

    report = render_report(case_of(incidents, 13))

    assert report.count("\n### ") == 10
    assert "2 smaller incidents with 2 alerts are in `incidents.json`" in report
    assert "smaller incident" not in render_report(case_of(incidents[:10], 11))
    eleven = render_report(case_of(incidents[:11], 12))
    assert "1 smaller incident with 1 alert are in" in eleven


def test_report_without_incidents_says_none() -> None:
    report = render_report(case_of([], 0, skipped={}))
    assert "0 of 1,000 flows were alerted (0.0%), in 0 incidents." in report
    assert "not examined: none." in report
    assert "## 4. Incidents\n\nNone.\n\n## 5. Incident detail\n\nNone.\n\n## 6." in report
    assert "| # | Incident |" not in report
    assert "## 6. What this report cannot show" in report


def test_durations_and_sizes_read_naturally() -> None:
    def lasted(seconds: float, size: int = 700) -> str:
        incidents = group_incidents([alert(1, 0, lasted_s=seconds, size=size)], "run1")
        return render_report(case_of(incidents, 1))

    assert "(2 h 05 min)" in lasted(2 * 3600 + 5 * 60 + 9)
    assert "(59.9 s)" in lasted(59.94)
    assert "(1 min 00 s)" in lasted(59.96)
    assert ", 1.4 KiB" in lasted(1)
    assert ", 20 B" in lasted(1, size=10)
    assert ", 1.5 GiB" in lasted(1, size=3 * 1024**3 // 4)


class _Tags(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.opened: set[str] = set()
        self.ids: list[str] = []
        self.links: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.opened.add(tag)
        for name, value in attrs:
            if name == "id" and value:
                self.ids.append(value)
            if name == "href" and value:
                self.links.append(value)


def tags_of(page: str) -> _Tags:
    parser = _Tags()
    parser.feed(page)
    return parser


def test_html_report_says_what_the_markdown_says() -> None:
    scan = [alert(n + 1, n * 0.01, dport=n) for n in range(150)]
    scan.append(alert(160, 1.0, dport=7, syn=0))
    download = [
        alert(200, 5000, src=DESK, dst="13.107.4.50", size=LARGE_VOLUME_BYTES, lasted_s=700)
    ]
    incidents = group_incidents([*scan, *download], "run1")
    case = case_of(incidents, 152)

    page = render_html(case)

    for expected in (
        f"SHA-256 <code>{SHA}</code>",
        "152 of 1,000 flows were alerted (15.2%), in 2 incidents.",
        "<li><b>Direction uncertain:</b> 1 alerted flow began without a SYN",
        "<li><b>Contacted:</b> 1 host on 150 distinct ports</li>",
        "<li><b>Pattern:</b> large total volume</li>",
        html.escape(incidents[0].examples[0].alert.display_filter),
        "<h2>6. What this report cannot show</h2>",
    ):
        assert expected in page, expected
    assert all(f"<li>{html.escape(limit)}</li>" in page for limit in _LIMITS)
    assert page.count('fill="#2a78d6"') == 1  # the scan's bar: many ports on one host
    assert page.count('fill="#eda100"') == 1  # the download's bar: large total volume
    found = tags_of(page)
    assert {f"#{name}" for name in found.ids} == set(found.links)
    assert found.ids == [f"incident-{incident.incident_id}" for incident in incidents]
    assert render_html(case) == page


def test_html_report_without_incidents_has_no_timeline() -> None:
    page = render_html(case_of([], 0, skipped={}))
    assert "<h2>4. Incidents</h2>\n<p>None.</p>" in page
    assert "<svg" not in page


def test_text_from_the_capture_cannot_add_html() -> None:
    hostile = "<script>alert(1)</script><img src=x onerror=alert(2)>"
    alerts = [alert(1, 0, features=(hostile,))]
    incidents = group_incidents(alerts, "run1")
    case = Case(
        run_id="run1",
        settings={**SETTINGS, "detector": hostile},
        threshold=2.25,
        evidence=EvidenceFile(f"{hostile}.pcap", SHA, 1),
        packets=1,
        skipped={hostile: 1},
        flows=1,
        alerts=1,
        ts_first_ns=T0,
        ts_last_ns=T0 + SECOND,
        incidents=incidents,
    )

    page = render_html(case)

    assert "<script" not in page and "<img" not in page
    assert "&lt;script&gt;" in page
    assert tags_of(page).opened <= {
        "html",
        "head",
        "meta",
        "title",
        "style",
        "body",
        "h1",
        "h2",
        "h3",
        "p",
        "ul",
        "li",
        "b",
        "code",
        "pre",
        "table",
        "tr",
        "th",
        "td",
        "div",
        "span",
        "svg",
        "text",
        "rect",
        "a",
        "line",
    }


def visible_text(page: str) -> str:
    body = page.split("<body>", 1)[1]
    return html.unescape(re.sub(r"<[^>]+>", "", body))


def test_html_report_has_every_line_of_the_markdown() -> None:
    alerts = [alert(n + 1, n * 0.01, dport=n) for n in range(150)]
    alerts += [alert(300 + n, 1000 * n, src=f"10.0.0.{n + 1}") for n in range(12)]
    case = case_of(group_incidents(alerts, "run1"), 162)
    text = visible_text(render_html(case))
    for line in render_report(case).splitlines():
        if line.startswith("|") or line.startswith("```"):
            continue
        plain = re.sub(r"^(#+|-) ", "", line).replace("`", "").replace("**", "")
        assert plain in text, plain


def test_timeline_comes_under_the_incidents_heading_and_before_the_table() -> None:
    page = render_html(case_of(group_incidents([alert(1, 0)], "run1"), 1))
    heading = page.index("<h2>4. Incidents</h2>")
    assert heading < page.index("<svg") < page.index("<table>", heading)
    assert "<svg" not in page[:heading]


def test_timeline_labels_fit_long_ipv6_hosts() -> None:
    host = "fd12:3456:789a:1:abcd:ef01:2345:6789"
    page = render_html(case_of(group_incidents([alert(1, 0, src=host)], "run1"), 1))
    first_bar = float(re.findall(r'<rect x="([0-9.]+)"', page)[0])
    assert first_bar >= len(host) * 7


def test_timeline_ticks_keep_the_date_past_a_day() -> None:
    incidents = group_incidents([alert(1, 0)], "run1")
    long_case = replace(case_of(incidents, 1), ts_last_ns=T0 + 2 * 86_400 * SECOND)
    assert 'text-anchor="end">2017-07-09 17:51:45</text>' in render_html(long_case)
    assert 'text-anchor="end">18:53:25</text>' in render_html(case_of(incidents, 1))


def test_a_file_name_cannot_add_structure_to_either_report() -> None:
    name = 'x.pcap\n### `" onmouseover="alert(1)` y\n```'
    case = replace(
        case_of(group_incidents([alert(1, 0)], "run1"), 1), evidence=EvidenceFile(name, SHA, 1)
    )

    report = render_report(case)
    page = render_html(case)

    assert "x.pcap\\u000a### \\u0060" in report
    assert '" onmouseover' not in page
    assert page.count("<h2>") == 7
    assert page.count("<h3 ") == 1


def test_a_file_name_is_shown_exactly_and_unambiguously() -> None:
    def shown(name: str) -> str:
        case = case_of(group_incidents([alert(1, 0)], "run1"), 1)
        page = render_html(replace(case, evidence=EvidenceFile(name, SHA, 1)))
        return page.split("Capture examined: <code>", 1)[1].split("</code>", 1)[0]

    assert shown("a**b**c.pcap") == "a**b**c.pcap"
    assert shown("x\ny") != shown("x\\u000ay")
    assert shown("x\\u000ay") == "x\\u005cu000ay"
    assert shown("\U000e0001z") == "\\U000e0001z"
