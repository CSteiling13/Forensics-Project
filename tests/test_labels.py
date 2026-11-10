from __future__ import annotations

import io

import pytest

from ntad.contracts import DirectionStats, Flow, FlowKey
from ntad.evaluation.labels import (
    BENIGN,
    LabelError,
    LabelRule,
    dataset_label_rules,
    label_flow,
    parse_label_rules,
    read_labels_csv,
    write_labels_csv,
)

ATTACKER = "172.16.0.1"
WEB = "192.168.10.50"
SHA = "a" * 64
SECOND = 10**9


def flow(
    start_ns: int = 100,
    src: str = ATTACKER,
    sport: int = 40000,
    dst: str = WEB,
    dport: int = 80,
    fwd_packets: int = 3,
    bwd_packets: int = 2,
    fwd_payload: int = 50,
    bwd_payload: int = 70,
    duration_ns: int = SECOND,
) -> Flow:
    return Flow(
        flow_id=f"{start_ns:032x}",
        evidence_sha256=SHA,
        key=FlowKey(src, sport, dst, dport, 6),
        ts_start_ns=start_ns,
        ts_end_ns=start_ns + duration_ns,
        fwd=DirectionStats(packets=fwd_packets, payload_bytes=fwd_payload),
        bwd=DirectionStats(packets=bwd_packets, payload_bytes=bwd_payload),
        iat_count=0,
        iat_sum_ns=0,
        iat_min_ns=0,
        iat_max_ns=0,
        iat_sq_sum_ns2=0,
        end_reason="eof",
    )


def rules(body: str) -> tuple[LabelRule, ...]:
    return parse_label_rules(body)


WINDOW = 'label = "Scan"\nstart_ns = 100\nend_ns = 200\n'


def test_window_bounds_the_first_packet_inclusively() -> None:
    scan = rules(f"[[rule]]\n{WINDOW}")
    assert [label_flow(flow(start_ns=t), scan)[0] for t in (99, 100, 200, 201)] == [
        BENIGN,
        "Scan",
        "Scan",
        BENIGN,
    ]


def test_addresses_are_matched_in_the_flow_direction() -> None:
    scan = rules(f'[[rule]]\n{WINDOW}src = ["{ATTACKER}"]\ndst = ["{WEB}"]\n')
    assert label_flow(flow(), scan) == ("Scan", None)
    assert label_flow(flow(src=WEB, dst=ATTACKER), scan) == (BENIGN, None)
    assert label_flow(flow(dst="192.168.10.51"), scan) == (BENIGN, None)


def test_port_lists_and_exclusions() -> None:
    scan = rules(
        f"[[rule]]\n{WINDOW}src_ports = [40000, 40001]\ndst_ports = [80]\n"
        "not_src_ports = [40001]\nnot_dst_ports = [8080]\n"
    )
    assert label_flow(flow(), scan)[0] == "Scan"
    assert label_flow(flow(sport=40001), scan)[0] == BENIGN
    assert label_flow(flow(sport=40002), scan)[0] == BENIGN
    assert label_flow(flow(dport=81), scan)[0] == BENIGN
    only_excluded = rules(f"[[rule]]\n{WINDOW}not_dst_ports = [8080]\n")
    assert label_flow(flow(dport=8080), only_excluded)[0] == BENIGN
    assert label_flow(flow(dport=80), only_excluded)[0] == "Scan"


@pytest.mark.parametrize(
    ("condition", "matching", "failing"),
    [
        ("fwd_packets = { min = 21 }", flow(fwd_packets=21), flow(fwd_packets=20)),
        ("bwd_packets = { max = 0 }", flow(bwd_packets=0), flow(bwd_packets=1)),
        (
            "fwd_payload_bytes = { min = 1, max = 281 }",
            flow(fwd_payload=281),
            flow(fwd_payload=282),
        ),
        ("fwd_payload_bytes = { min = 1, max = 281 }", flow(fwd_payload=1), flow(fwd_payload=0)),
        ("bwd_payload_bytes = { max = 0 }", flow(bwd_payload=0), flow(bwd_payload=1)),
        (
            "duration_us = { min = 199800 }",
            flow(duration_ns=199_800_000),
            flow(duration_ns=199_799_999),
        ),
    ],
)
def test_bounds_on_flow_counters(condition: str, matching: Flow, failing: Flow) -> None:
    scan = rules(f"[[rule]]\n{WINDOW}{condition}\n")
    assert label_flow(matching, scan)[0] == "Scan"
    assert label_flow(failing, scan)[0] == BENIGN


def test_last_matching_rule_wins() -> None:
    both = rules(
        f"[[rule]]\n{WINDOW}"
        f"[[rule]]\n{WINDOW}attempted = 0\nfwd_payload_bytes = {{ max = 0 }}\n"
        f'[[rule]]\nlabel = "{BENIGN}"\nstart_ns = 100\nend_ns = 200\nsrc_ports = [5]\n'
    )
    assert label_flow(flow(), both) == ("Scan", None)
    assert label_flow(flow(fwd_payload=0), both) == ("Scan", 0)
    assert label_flow(flow(fwd_payload=0, sport=5), both) == (BENIGN, None)


def test_addresses_are_compared_in_canonical_form() -> None:
    scan = rules(f'[[rule]]\n{WINDOW}src = ["2001:0db8:0::1"]\n')
    assert label_flow(flow(src="2001:db8::1", dst="2001:db8::2"), scan)[0] == "Scan"


def test_labels_csv_and_counts() -> None:
    scan = rules(
        f"[[rule]]\n{WINDOW}[[rule]]\n{WINDOW}attempted = 3\nbwd_packets = {{ max = 0 }}\n"
    )
    flows = [flow(start_ns=50), flow(), flow(start_ns=150, bwd_packets=0)]
    out = io.StringIO()

    counts = write_labels_csv(flows, scan, out)

    assert counts == {BENIGN: 1, "Scan": 1, "Scan (attempted)": 1}
    assert out.getvalue().splitlines() == [
        "flow_id,label,attempted",
        f"{50:032x},BENIGN,",
        f"{100:032x},Scan,",
        f"{150:032x},Scan,3",
    ]


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("[[rule", "not valid TOML"),
        ("", "list of"),
        ("rule = 3", "list of"),
        (f"extra = 1\n[[rule]]\n{WINDOW}", "nothing else"),
        ("rule = [3]", "rule 1 is not a table"),
        ('[[rule]]\nlabel = "x"\nstart_ns = 1', "missing keys ['end_ns']"),
        (f"[[rule]]\n{WINDOW}sport = 1", "unknown keys ['sport']"),
        ('[[rule]]\nlabel = ""\nstart_ns = 1\nend_ns = 2', "label must be"),
        ('[[rule]]\nlabel = "x"\nstart_ns = 1.5\nend_ns = 2', "start_ns must be an integer"),
        ('[[rule]]\nlabel = "x"\nstart_ns = true\nend_ns = 2', "start_ns must be an integer"),
        ('[[rule]]\nlabel = "x"\nstart_ns = 3\nend_ns = 2', "end_ns is before start_ns"),
        (f'[[rule]]\nlabel = "{BENIGN}"\nstart_ns = 1\nend_ns = 2\nattempted = 0', "cannot be"),
        (f"[[rule]]\n{WINDOW}src = []", "non-empty list of IP addresses"),
        (f'[[rule]]\n{WINDOW}src = "10.0.0.1"', "non-empty list of IP addresses"),
        (f'[[rule]]\n{WINDOW}dst = ["web"]', "rule 1: dst"),
        (f"[[rule]]\n{WINDOW}dst_ports = []", "non-empty list of ports"),
        (f'[[rule]]\n{WINDOW}dst_ports = ["80"]', "must be an integer"),
        (f"[[rule]]\n{WINDOW}dst_ports = [65536]", "outside 0 to 65535"),
        (f"[[rule]]\n{WINDOW}fwd_packets = 5", "min, max or both"),
        (f"[[rule]]\n{WINDOW}fwd_packets = {{ }}", "min, max or both"),
        (f"[[rule]]\n{WINDOW}fwd_packets = {{ exactly = 5 }}", "min, max or both"),
        (f"[[rule]]\n{WINDOW}fwd_packets = {{ min = 2, max = 1 }}", "min above max"),
    ],
)
def test_bad_rules_are_rejected(text: str, message: str) -> None:
    with pytest.raises(LabelError, match=message.replace("[", r"\[").replace("]", r"\]")):
        parse_label_rules(text)


def test_unknown_dataset_is_rejected() -> None:
    with pytest.raises(LabelError, match="no labelling rules for 'kdd99'"):
        dataset_label_rules("kdd99")


# Windows below are from the published labelling logic for CIC-IDS2017.
FTP = 1499170672838272000
HULK_EARLY = 1499262203194704000
HULK = 1499262300000000000
BRUTE = 1499343567660566000
SCAN3 = 1499364314425162000
BOTNET = 1499432653990571000
BOTNET_LATE = 1499436180000000000
INSIDER = "192.168.10.8"
COMMAND_SERVER = "205.174.165.73"


@pytest.mark.parametrize(
    ("case", "expected"),
    [
        (flow(FTP, dport=21), ("FTP-Patator", None)),
        (flow(FTP, dport=21, fwd_payload=0), ("FTP-Patator", 0)),
        (flow(FTP, dport=21, sport=52108), ("FTP-Patator", 2)),
        (flow(FTP, dport=22), (BENIGN, None)),
        (flow(FTP - 1, dport=21), (BENIGN, None)),
        (flow(FTP, src=WEB, sport=21, dst=ATTACKER, dport=40000), (BENIGN, None)),
        (flow(HULK_EARLY, sport=48678), ("DoS Hulk", 4)),
        (flow(HULK, sport=48678), ("DoS Hulk", None)),
        (flow(HULK, fwd_payload=282), ("DoS Hulk", None)),
        (flow(HULK, fwd_payload=281), ("DoS Hulk", 3)),
        (flow(HULK, fwd_payload=0), ("DoS Hulk", 0)),
        (flow(BRUTE, fwd_packets=21), ("Web Attack - Brute Force", None)),
        (flow(BRUTE, fwd_packets=4, sport=44464), ("Web Attack - Brute Force", None)),
        (flow(BRUTE, fwd_packets=5, bwd_packets=5), ("Web Attack - Brute Force", 4)),
        (flow(BRUTE, fwd_packets=4, fwd_payload=0), ("Web Attack - Brute Force", 0)),
        (flow(BRUTE, fwd_packets=6), (BENIGN, None)),
        (
            flow(SCAN3, src=INSIDER, dst="192.168.10.17", dport=445),
            ("Infiltration - Portscan", None),
        ),
        (flow(SCAN3, src=INSIDER, dst=WEB, fwd_payload=176), (BENIGN, None)),
        (
            flow(SCAN3, src=INSIDER, dst="192.168.10.17", fwd_payload=176),
            ("Infiltration - Portscan", None),
        ),
        (flow(BOTNET, src=INSIDER, dst=COMMAND_SERVER, dport=8080), ("Botnet", None)),
        (flow(BOTNET, src=INSIDER, dst=COMMAND_SERVER, fwd_payload=0), ("Botnet", 0)),
        (flow(BOTNET_LATE, src=INSIDER, dst=COMMAND_SERVER), ("Botnet", 1)),
        (flow(BOTNET, src="192.168.10.3", dst=COMMAND_SERVER), (BENIGN, None)),
    ],
)
def test_cicids2017_rules(case: Flow, expected: tuple[str, int | None]) -> None:
    assert label_flow(case, dataset_label_rules("cicids2017")) == expected


def test_cicids2017_rules_cover_the_published_attacks() -> None:
    bundled = dataset_label_rules("cicids2017")
    assert {rule.label for rule in bundled} == {
        BENIGN,
        "FTP-Patator",
        "SSH-Patator",
        "DoS Slowloris",
        "DoS Slowhttptest",
        "DoS Hulk",
        "DoS GoldenEye",
        "Heartbleed",
        "Web Attack - Brute Force",
        "Web Attack - XSS",
        "Web Attack - SQL Injection",
        "Infiltration",
        "Infiltration - Portscan",
        "Portscan",
        "Botnet",
        "DDoS",
    }
    # Monday is attack-free: no rule may start before Tuesday 4 July 2017 00:00 UTC.
    assert min(rule.start_ns for rule in bundled) >= 1499126400 * SECOND


DAY = 86400 * SECOND
VICTIM2 = "192.168.10.51"
FTP_END = 1499174416931403000
SSH = (1499188141049616000, 1499195059018486000)
LORIS_EARLY = (1499258926211817000, 1499258927000000000)
LORIS = (1499258934539220000, 1499260278500956000)
SLOWHTTP = (1499260537936810000, 1499261869331517000)
HULK_FIRST = (HULK_EARLY, 1499262299999999999)
HULK_MAIN = (HULK, 1499263641326171000)
HULK_ALL = (HULK_EARLY, 1499263641326171000)
GOLDENEYE = (1499263803231753000, 1499264408915718000)
HEARTBLEED = (1499278335650811000, 1499279563294455000)
BRUTE_EARLY = (1499343354880049000, 1499343531179279000)
BRUTE_MAIN = (BRUTE, 1499346011622209000)
XSS = (1499346935283859000, 1499348121341704000)
SQLI_EARLY = (1499348127852814000, 1499348145720612000)
SQLI = (1499348145732950000, 1499348575320284000)
DROPBOX = (1499361542547210000, 1499366769364731000)
DROPBOX_EARLY = (1499361228830533000, 1499361301251276000)
COOLDISK = (1499363616453990000, 1499371339347892000)
SCAN1 = (1499360431706755000, 1499360445728887000)
SCAN2 = (1499362410884008000, 1499362444285175000)
SCAN3_ALL = (SCAN3, 1499366764331875000)
FRIDAY_SCAN1 = (1499446532117090000, 1499447948582083000)
FRIDAY_SCAN2 = (1499449905450532000, 1499451841699238000)
BOTNET_ALL = (BOTNET, 1499436122903736000)
BOTNET_AFTER = (BOTNET_LATE, 1499457684606663000)
DDOS = (1499453791796937000, 1499454972216560000)
HEART: dict[str, object] = {"dst": VICTIM2, "dport": 444, "sport": 45022}
REPLY: dict[str, object] = {"src": WEB, "sport": 80, "dst": ATTACKER, "dport": 40000}
BOT: dict[str, object] = {"src": INSIDER, "dst": COMMAND_SERVER}
MAC: dict[str, object] = {"src": "192.168.10.25", "dst": COMMAND_SERVER}

# One flow per bundled rule: (window, flow fields, label, attempted, sides where the flow
# just outside the window must get a different label).
RULE_CASES: list[tuple[tuple[int, int], dict[str, object], str, int | None, str]] = [
    ((FTP, FTP_END), {"dport": 21}, "FTP-Patator", None, "both"),
    ((FTP, FTP_END), {"dport": 21, "fwd_payload": 0}, "FTP-Patator", 0, "both"),
    ((FTP, FTP_END), {"dport": 21, "sport": 52108}, "FTP-Patator", 2, "both"),
    (SSH, {"dport": 22}, "SSH-Patator", None, "both"),
    (SSH, {"dport": 22, "fwd_payload": 0}, "SSH-Patator", 0, "both"),
    (SSH, {"dport": 22, "fwd_payload": 32, "bwd_payload": 0}, "SSH-Patator", 3, "both"),
    (LORIS_EARLY, {}, "DoS Slowloris", 5, "both"),
    (LORIS, {}, "DoS Slowloris", None, "both"),
    (LORIS, {"sport": 33362}, "DoS Slowloris", 2, "both"),
    (LORIS, {"fwd_payload": 0}, "DoS Slowloris", 0, "both"),
    (LORIS, {**REPLY, "bwd_payload": 0, "duration_ns": 199_800_000}, "DoS Slowloris", 6, "both"),
    (LORIS, {"sport": 54114}, "DoS Slowloris", 4, "both"),
    (SLOWHTTP, {}, "DoS Slowhttptest", None, "both"),
    (SLOWHTTP, {"sport": 33372}, "DoS Slowhttptest", 2, "both"),
    (SLOWHTTP, {"fwd_payload": 0}, "DoS Slowhttptest", 0, "both"),
    (
        SLOWHTTP,
        {"fwd_payload": 0, "bwd_packets": 0, "duration_ns": 199_984_000},
        "DoS Slowhttptest",
        6,
        "both",
    ),
    (SLOWHTTP, {"sport": 37670}, "DoS Slowhttptest", 4, "both"),
    (HULK_FIRST, {"fwd_payload": 282}, "DoS Hulk", None, "before"),
    (HULK_FIRST, {"sport": 43664}, "DoS Hulk", 4, "both"),
    (HULK_MAIN, {"fwd_payload": 282}, "DoS Hulk", None, "after"),
    (HULK_ALL, {"fwd_payload": 0}, "DoS Hulk", 0, "both"),
    (HULK_ALL, {"fwd_payload": 281}, "DoS Hulk", 3, "both"),
    (GOLDENEYE, {}, "DoS GoldenEye", None, "both"),
    (GOLDENEYE, {"fwd_payload": 0}, "DoS GoldenEye", 0, "both"),
    (HEARTBLEED, HEART, "Heartbleed", None, "both"),
    (HEARTBLEED, {**HEART, "fwd_payload": 0}, "Heartbleed", 0, "both"),
    (BRUTE_EARLY, {}, "Web Attack - Brute Force", 2, "both"),
    (BRUTE_MAIN, {"fwd_packets": 21}, "Web Attack - Brute Force", None, "both"),
    (BRUTE_MAIN, {"sport": 44464}, "Web Attack - Brute Force", None, "both"),
    (BRUTE_MAIN, {"fwd_payload": 0, "fwd_packets": 20}, "Web Attack - Brute Force", 0, "both"),
    (BRUTE_MAIN, {"fwd_packets": 5, "bwd_packets": 5}, "Web Attack - Brute Force", 4, "both"),
    (XSS, {"fwd_packets": 150}, "Web Attack - XSS", None, "both"),
    (XSS, {"fwd_payload": 0}, "Web Attack - XSS", 0, "both"),
    (XSS, {"fwd_packets": 149}, "Web Attack - XSS", 2, "both"),
    (SQLI_EARLY, {"sport": 36188}, "Web Attack - SQL Injection", 2, "both"),
    (SQLI, {}, "Web Attack - SQL Injection", None, "both"),
    (SQLI_EARLY, {"fwd_payload": 0}, "Web Attack - SQL Injection", 0, "both"),
    (DROPBOX, BOT, "Infiltration", None, "both"),
    (DROPBOX, {**BOT, "fwd_payload": 0}, "Infiltration", 0, "both"),
    (DROPBOX_EARLY, {"src": "192.168.10.9", "dst": COMMAND_SERVER}, "Infiltration", 2, "both"),
    (COOLDISK, MAC, "Infiltration", None, "both"),
    (COOLDISK, {**MAC, "fwd_payload": 0}, "Infiltration", 0, "both"),
    (SCAN1, {"dst": VICTIM2, "sport": 50133, "dport": 9}, "Infiltration - Portscan", None, "both"),
    (SCAN2, {"src": INSIDER, "dst": "192.168.10.5"}, "Infiltration - Portscan", None, "both"),
    (SCAN3_ALL, {"src": INSIDER, "dst": "192.168.10.19"}, "Infiltration - Portscan", None, "both"),
    (
        SCAN3_ALL,
        {"src": INSIDER, "dst": WEB, "fwd_payload": 175},
        "Infiltration - Portscan",
        None,
        "both",
    ),
    (SCAN3_ALL, {"src": INSIDER, "dst": WEB, "fwd_payload": 176}, BENIGN, None, "none"),
    (SCAN3_ALL, {"src": INSIDER, "dst": WEB, "fwd_payload": 20514}, BENIGN, None, "none"),
    (FRIDAY_SCAN1, {"dport": 9}, "Portscan", None, "both"),
    (FRIDAY_SCAN2, {"dport": 9}, "Portscan", None, "both"),
    (BOTNET_ALL, BOT, "Botnet", None, "both"),
    (BOTNET_ALL, {**BOT, "fwd_payload": 0}, "Botnet", 0, "both"),
    (BOTNET_AFTER, BOT, "Botnet", 1, "both"),
    (DDOS, {}, "DDoS", None, "both"),
    (DDOS, {"fwd_payload": 0}, "DDoS", 0, "both"),
]


@pytest.mark.parametrize(("window", "fields", "label", "attempted", "outside"), RULE_CASES)
def test_every_cicids2017_rule_decides_its_window(
    window: tuple[int, int],
    fields: dict[str, object],
    label: str,
    attempted: int | None,
    outside: str,
) -> None:
    bundled = dataset_label_rules("cicids2017")
    start, end = window

    def at(time_ns: int) -> tuple[str, int | None]:
        return label_flow(flow(time_ns, **fields), bundled)  # type: ignore[arg-type]

    assert at(start) == at(end) == (label, attempted)
    if outside in ("both", "before"):
        assert at(start - 1) != (label, attempted)
    if outside in ("both", "after"):
        assert at(end + 1) != (label, attempted)


def test_cicids2017_has_no_rule_without_a_case() -> None:
    assert len(dataset_label_rules("cicids2017")) == len(RULE_CASES) - 1


def test_labels_read_back_from_csv() -> None:
    scan = rules(
        f"[[rule]]\n{WINDOW}[[rule]]\n{WINDOW}attempted = 3\nbwd_packets = {{ max = 0 }}\n"
    )
    out = io.StringIO()
    write_labels_csv([flow(start_ns=50), flow(), flow(start_ns=150, bwd_packets=0)], scan, out)

    assert list(read_labels_csv(io.StringIO(out.getvalue()))) == [
        (f"{50:032x}", BENIGN, None),
        (f"{100:032x}", "Scan", None),
        (f"{150:032x}", "Scan", 3),
    ]


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("", "not a label CSV"),
        ("flow_id,label\n", "not a label CSV"),
        ("flow_id,label,attempted\nabc,Scan\n", "line 2: expected"),
        ("flow_id,label,attempted\n,Scan,\n", "line 2: expected"),
        ("flow_id,label,attempted\nabc,,\n", "line 2: expected"),
        ("flow_id,label,attempted\nabc,Scan,yes\n", "line 2: attempted is not a number: 'yes'"),
        ("flow_id,label,attempted\nabc,Scan,\nabc,BENIGN,\n", "line 3: flow abc is labelled twice"),
    ],
)
def test_damaged_label_csv_is_rejected(text: str, message: str) -> None:
    with pytest.raises(LabelError, match=message):
        list(read_labels_csv(io.StringIO(text)))
