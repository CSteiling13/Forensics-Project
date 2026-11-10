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
