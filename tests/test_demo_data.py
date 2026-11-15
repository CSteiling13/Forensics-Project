"""The captures in data/ are what the script builds, and the tool finds what was planted."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest

from ntad.cli import main

DATA = Path(__file__).resolve().parents[1] / "data"
INTRUDER, UPLOADER, SERVER = "10.20.0.66", "10.20.0.27", "10.20.0.10"


def test_committed_captures_match_the_script(tmp_path: Path) -> None:
    spec = importlib.util.spec_from_file_location("make_demo", DATA / "make_demo_captures.py")
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    module.main(tmp_path)

    for name in ("demo-baseline.pcap", "demo-suspect.pcap"):
        assert (tmp_path / name).read_bytes() == (DATA / name).read_bytes(), name


def test_demo_run_puts_the_planted_activity_first(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    baseline = tmp_path / "baseline-flows.csv"
    case = tmp_path / "case"
    assert main(["flows", str(DATA / "demo-baseline.pcap"), "-o", str(baseline)]) == 0
    args = ["investigate", str(DATA / "demo-suspect.pcap"), "--baseline", str(baseline)]
    capsys.readouterr()
    assert main([*args, "-o", str(case)]) == 0

    # The numbers the README quotes.
    summary = json.loads(capsys.readouterr().out)
    assert (summary["flows"], summary["alerts"], summary["incidents"]) == (3749, 1299, 20)

    incidents = json.loads((case / "incidents.json").read_text(encoding="utf-8"))
    first = incidents[0]
    assert (first["actor"], first["alerts"], first["packets"]) == (INTRUDER, 1274, 7552)
    # The rows the README shows: host, alerts, hosts contacted, ports.
    assert [(i["actor"], i["alerts"], i["responders"], i["ports"]) for i in incidents[:5]] == [
        (INTRUDER, 1274, 1, 1024),
        ("10.20.0.33", 3, 3, 1),
        ("10.20.0.35", 2, 2, 1),
        ("10.20.0.29", 2, 2, 1),
        (UPLOADER, 2, 2, 1),
    ]
    assert first["patterns"] == ["many ports on one host", "many connections to one service"]
    # 1024 scanned ports, and the SSH logins that followed on port 22.
    assert (first["responders"], first["ports"]) == (1, 1024)
    assert first["top_services"][0] == [f"{SERVER} tcp/22", 251]
    assert first["alerts"] > 20 * incidents[1]["alerts"]

    upload = next(i for i in incidents if i["actor"] == UPLOADER)
    assert upload["patterns"] == ["large total volume"]
    assert upload["bytes"] > 120 * 1024 * 1024
    assert f"### 1. Incident `{first['incident_id']}`: {INTRUDER}" in (
        case / "report.md"
    ).read_text(encoding="utf-8")
