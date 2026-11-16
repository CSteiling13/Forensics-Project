from __future__ import annotations

import json
from pathlib import Path

import pytest

from ntad import __version__
from ntad.cli import main
from ntad.integrity import sha256_file
from pcap_fixture import CLIENT, SERVER, T0, tcp, udp, write_pcap

SHA256_ABC = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"


def test_hash_prints_one_json_record_per_file(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    first = tmp_path / "a.pcap"
    second = tmp_path / "b.pcap"
    first.write_bytes(b"abc")
    second.write_bytes(b"")

    assert main(["hash", str(first), str(second)]) == 0

    records = json.loads(capsys.readouterr().out)
    assert [r["name"] for r in records] == ["a.pcap", "b.pcap"]
    assert records[0] == {"name": "a.pcap", "sha256": SHA256_ABC, "size_bytes": 3}


def test_hash_reports_missing_file_on_stderr_and_fails(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(["hash", str(tmp_path / "absent.pcap")]) == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "error: evidence file not found" in captured.err


def test_detectors_lists_registered_names(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["detectors"]) == 0
    assert capsys.readouterr().out.splitlines() == ["ecdf_tail", "isolation_forest"]


def test_version_flag(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exit_info:
        main(["--version"])
    assert exit_info.value.code == 0
    assert capsys.readouterr().out.strip() == f"ntad {__version__}"


def test_command_is_required() -> None:
    with pytest.raises(SystemExit) as exit_info:
        main([])
    assert exit_info.value.code == 2


def test_flows_writes_csv_and_prints_a_summary(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    capture = write_pcap(
        tmp_path / "c.pcap",
        [(0, udp(CLIENT, 1, SERVER, 2)), (5, b"\x00" * 14)],
    )
    output = tmp_path / "flows.csv"

    assert main(["flows", str(capture), "-o", str(output)]) == 0

    summary = json.loads(capsys.readouterr().out)
    assert summary["evidence"]["sha256"] == sha256_file(capture)
    assert (summary["packets"], summary["flow_packets"], summary["flows"]) == (2, 1, 1)
    assert summary["skipped"] == {"non_ip": 1}
    assert summary["output"] == str(output)
    lines = output.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 2
    assert lines[0].startswith("flow_id,evidence_sha256,src_ip")


def test_flows_reports_a_bad_capture_and_fails(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    bad = tmp_path / "bad.pcap"
    bad.write_bytes(b"not a capture")
    assert main(["flows", str(bad), "-o", str(tmp_path / "out.csv")]) == 1
    assert "error: not a pcap or pcapng capture" in capsys.readouterr().err
    assert main(["flows", str(tmp_path / "absent.pcap"), "-o", str(tmp_path / "o.csv")]) == 1
    assert "error: evidence file not found" in capsys.readouterr().err


@pytest.mark.parametrize("folder", [".", ".."])
def test_folder_as_the_output_file_is_a_one_line_error(
    folder: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    work = tmp_path / "work"
    work.mkdir()
    capture = write_pcap(tmp_path / "c.pcap", [(0, udp(CLIENT, 1, SERVER, 2))])
    monkeypatch.chdir(work)

    assert main(["flows", str(capture), "-o", folder]) == 1

    assert (
        capsys.readouterr().err
        == f"error: {folder}: is a folder, and a file has to be written here\n"
    )
    assert not list(work.iterdir())
    assert sorted(p.name for p in tmp_path.iterdir()) == ["c.pcap", "work"]


def test_capture_given_as_flows_or_labels_is_named_in_the_error(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    capture = write_pcap(tmp_path / "c.pcap", [(0, udp(CLIENT, 1, SERVER, 2))])
    flows = tmp_path / "flows.csv"
    assert main(["flows", str(capture), "-o", str(flows)]) == 0
    out = tmp_path / "out"
    capsys.readouterr()

    assert main(["label", str(capture), "--dataset", "cicids2017", "-o", str(out)]) == 1
    assert capsys.readouterr().err == f"error: {capture}: not a flow CSV: it is not text\n"
    evaluate = ["evaluate", "--train-flows", str(flows), "--test-flows", str(flows)]
    evaluate += ["--test-labels", str(capture), "--detector", "ecdf_tail", "--set", "flow"]
    assert main([*evaluate, "-o", str(out)]) == 1
    assert capsys.readouterr().err == f"error: {capture}: not a label CSV: it is not text\n"
    assert not out.exists()
    assert not list(tmp_path.glob("*.partial"))


def test_capture_given_as_the_baseline_is_named_in_the_error(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    capture = write_pcap(tmp_path / "c.pcap", [(0, udp(CLIENT, 1, SERVER, 2))])
    case = tmp_path / "case"

    assert main(["investigate", str(capture), "--baseline", str(capture), "-o", str(case)]) == 1

    assert capsys.readouterr().err == f"error: {capture}: not a flow CSV: it is not text\n"
    assert not case.exists()


def test_flows_refuses_to_write_over_the_capture(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    capture = write_pcap(tmp_path / "c.pcap", [(0, udp(CLIENT, 1, SERVER, 2))])
    before = capture.read_bytes()
    link = tmp_path / "alias.pcap"
    link.symlink_to(capture)

    for output in (capture, link):
        assert main(["flows", str(capture), "-o", str(output)]) == 1
        assert "refusing to write the output over the capture" in capsys.readouterr().err
        assert capture.read_bytes() == before


def test_failed_extraction_leaves_no_output_file(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    wifi = write_pcap(tmp_path / "wifi.pcap", [(0, b"\x00" * 40)], link_type=105)
    unsorted = write_pcap(
        tmp_path / "unsorted.pcap",
        [(5_000_000, udp(CLIENT, 1, SERVER, 2)), (0, udp(CLIENT, 1, SERVER, 2))],
    )
    output = tmp_path / "flows.csv"
    output.write_text("previous run\n", encoding="utf-8")

    assert main(["flows", str(wifi), "-o", str(output)]) == 1
    assert "unsupported link type 105" in capsys.readouterr().err
    assert main(["flows", str(unsorted), "-o", str(output)]) == 1
    assert "not in time order" in capsys.readouterr().err

    assert output.read_text(encoding="utf-8") == "previous run\n"
    assert sorted(p.name for p in tmp_path.iterdir()) == ["flows.csv", "unsorted.pcap", "wifi.pcap"]


def test_label_writes_one_label_per_flow(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # 172.16.0.1 to 192.168.10.50 port 21 at the start of the FTP brute force.
    start_us = 1499170672838272 - T0
    capture = write_pcap(
        tmp_path / "c.pcap",
        [
            (start_us, tcp("172.16.0.1", 50000, "192.168.10.50", 21, 0x18, b"USER a")),
            (start_us + 10, udp(CLIENT, 1, SERVER, 2)),
        ],
    )
    flows = tmp_path / "flows.csv"
    labels = tmp_path / "labels.csv"
    assert main(["flows", str(capture), "-o", str(flows)]) == 0
    capsys.readouterr()

    assert main(["label", str(flows), "--dataset", "cicids2017", "-o", str(labels)]) == 0

    summary = json.loads(capsys.readouterr().out)
    assert summary == {
        "output": str(labels),
        "flows": 2,
        "labels": {"BENIGN": 1, "FTP-Patator": 1},
    }
    rows = labels.read_text(encoding="utf-8").splitlines()
    assert rows[0] == "flow_id,label,attempted"
    assert sorted(row.split(",", 1)[1] for row in rows[1:]) == ["BENIGN,", "FTP-Patator,"]


def test_label_failures_leave_no_output(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    not_flows = tmp_path / "notes.csv"
    not_flows.write_text("a,b\n", encoding="utf-8")
    labels = tmp_path / "labels.csv"

    assert main(["label", str(not_flows), "--dataset", "cicids2017", "-o", str(labels)]) == 1
    assert "error: not a flow CSV" in capsys.readouterr().err
    assert (
        main(["label", str(tmp_path / "absent"), "--dataset", "cicids2017", "-o", str(labels)]) == 1
    )
    assert "error:" in capsys.readouterr().err
    assert main(["label", str(not_flows), "--dataset", "cicids2017", "-o", str(not_flows)]) == 1
    assert "refusing to write the labels over the flows" in capsys.readouterr().err

    assert not_flows.read_text(encoding="utf-8") == "a,b\n"
    assert [p.name for p in tmp_path.iterdir()] == ["notes.csv"]


def test_an_input_named_like_the_temporary_file_survives(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    capture = write_pcap(tmp_path / "c.pcap.partial", [(0, udp(CLIENT, 1, SERVER, 2))])
    flows = tmp_path / "flows.csv.partial"
    flows.write_text("a,b\n", encoding="utf-8")
    before = capture.read_bytes()

    assert main(["flows", str(capture), "-o", str(tmp_path / "c.pcap")]) == 1
    assert "File exists" in capsys.readouterr().err
    args = ["label", str(flows), "--dataset", "cicids2017", "-o", str(tmp_path / "flows.csv")]
    assert main(args) == 1
    assert "File exists" in capsys.readouterr().err

    assert capture.read_bytes() == before
    assert flows.read_text(encoding="utf-8") == "a,b\n"
    assert sorted(p.name for p in tmp_path.iterdir()) == ["c.pcap.partial", "flows.csv.partial"]


def test_flows_reports_a_missing_output_directory(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    capture = write_pcap(tmp_path / "c.pcap", [(0, udp(CLIENT, 1, SERVER, 2))])
    assert main(["flows", str(capture), "-o", str(tmp_path / "absent" / "flows.csv")]) == 1
    assert "error:" in capsys.readouterr().err


def test_features_writes_one_row_per_flow(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    capture = write_pcap(
        tmp_path / "c.pcap", [(0, udp(CLIENT, 1, SERVER, 2)), (5, udp(CLIENT, 3, SERVER, 4))]
    )
    flows = tmp_path / "flows.csv"
    features = tmp_path / "features.csv"
    assert main(["flows", str(capture), "-o", str(flows)]) == 0
    capsys.readouterr()

    assert main(["features", str(flows), "--set", "flow_context", "-o", str(features)]) == 0

    summary = json.loads(capsys.readouterr().out)
    assert (summary["output"], summary["flows"]) == (str(features), 2)
    names = [name for name, _ in summary["features"]]
    assert (names[0], names[-1]) == ("log_duration_ms", "log_service_flows")
    assert summary["features"][0][1] == "first to last packet, milliseconds"
    rows = features.read_text(encoding="utf-8").splitlines()
    assert rows[0].split(",") == ["flow_id", *names]
    flow_ids = [line.split(",")[0] for line in flows.read_text(encoding="utf-8").splitlines()]
    assert [row.split(",")[0] for row in rows] == flow_ids
    first = features.read_bytes()
    assert main(["features", str(flows), "--set", "flow_context", "-o", str(features)]) == 0
    assert features.read_bytes() == first


def test_features_failures_leave_no_output(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    not_flows = tmp_path / "notes.csv"
    not_flows.write_text("a,b\n", encoding="utf-8")

    assert main(["features", str(not_flows), "--set", "flow", "-o", str(tmp_path / "f.csv")]) == 1
    assert f"error: {not_flows}: not a flow CSV" in capsys.readouterr().err
    assert main(["features", str(not_flows), "--set", "flow", "-o", str(not_flows)]) == 1
    assert "refusing to write the features over the flows" in capsys.readouterr().err

    assert not_flows.read_text(encoding="utf-8") == "a,b\n"
    assert [p.name for p in tmp_path.iterdir()] == ["notes.csv"]


def test_evaluate_writes_a_repeatable_report(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    start_us = 1499170672838272 - T0  # start of the FTP brute force in CIC-IDS2017
    attack = (start_us, tcp("172.16.0.1", 50000, "192.168.10.50", 21, 0x18, b"USER a" * 200))
    later = start_us + 1_000_000
    benign = [
        (later + n * 1000, udp(CLIENT, 1000 + n, SERVER, 53, b"q" * (20 + n % 5)))
        for n in range(40)
    ]
    capture = write_pcap(tmp_path / "c.pcap", [attack, *benign])
    flows, labels, report = (tmp_path / n for n in ("flows.csv", "labels.csv", "report.json"))
    assert main(["flows", str(capture), "-o", str(flows)]) == 0
    assert main(["label", str(flows), "--dataset", "cicids2017", "-o", str(labels)]) == 0
    capsys.readouterr()
    args = [
        "evaluate",
        "--train-flows",
        str(flows),
        "--test-flows",
        str(flows),
        "--test-labels",
        str(labels),
        "--detector",
        "isolation_forest",
        "--set",
        "flow",
        "--seeds",
        "1",
        "2",
        "--share",
        "0.05",
        "-o",
        str(report),
    ]

    assert main(args) == 0

    printed = json.loads(capsys.readouterr().out)
    written = json.loads(report.read_text(encoding="utf-8"))
    assert printed == written["metrics"]
    assert written["seeds"] == [1, 2]
    assert written["test"]["by_label"]["FTP-Patator"] == {"flows": 1, "attempted": 0}
    assert written["test"]["evidence_sha256"] == [sha256_file(capture)]
    assert written["metrics"]["roc_auc"]["mean"] == 1.0
    assert list(written["metrics"]["at_alert_share"]) == ["0.05"]
    first = report.read_bytes()
    assert main(args) == 0
    assert report.read_bytes() == first


def test_evaluate_failures_leave_no_report(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    capture = write_pcap(tmp_path / "c.pcap", [(0, udp(CLIENT, 1, SERVER, 2))])
    other = write_pcap(tmp_path / "d.pcap", [(0, udp(CLIENT, 3, SERVER, 4))])
    flows, other_flows, labels = (tmp_path / n for n in ("flows.csv", "other.csv", "labels.csv"))
    assert main(["flows", str(capture), "-o", str(flows)]) == 0
    assert main(["flows", str(other), "-o", str(other_flows)]) == 0
    assert main(["label", str(other_flows), "--dataset", "cicids2017", "-o", str(labels)]) == 0
    capsys.readouterr()
    before = sorted(p.name for p in tmp_path.iterdir())

    def evaluate(test_labels: Path, output: Path) -> int:
        return main(
            [
                "evaluate",
                "--train-flows",
                str(flows),
                "--test-flows",
                str(flows),
                "--test-labels",
                str(test_labels),
                "--detector",
                "ecdf_tail",
                "--set",
                "flow",
                "-o",
                str(output),
            ]
        )

    assert evaluate(labels, tmp_path / "report.json") == 1
    assert "error: 1 test flows have no label" in capsys.readouterr().err
    assert evaluate(flows, tmp_path / "report.json") == 1
    assert f"error: {flows}: not a label CSV" in capsys.readouterr().err
    for taken in (labels, flows):
        assert evaluate(labels, taken) == 1
        assert "refusing to write the report over an input" in capsys.readouterr().err
    assert evaluate(capture, tmp_path / "report.json") == 1
    assert "error:" in capsys.readouterr().err
    huge = tmp_path / "huge.csv"
    huge.write_text("flow_id,label,attempted\n" + "x" * 200_000 + ",BENIGN,\n", encoding="utf-8")
    assert evaluate(huge, tmp_path / "report.json") == 1
    assert "error: field larger than field limit" in capsys.readouterr().err
    huge.unlink()
    folder = tmp_path / "folder"
    folder.mkdir()
    own = tmp_path / "own.csv"
    assert main(["label", str(flows), "--dataset", "cicids2017", "-o", str(own)]) == 0
    capsys.readouterr()
    assert evaluate(own, folder) == 1
    assert "error:" in capsys.readouterr().err
    folder.rmdir()
    own.unlink()
    assert sorted(p.name for p in tmp_path.iterdir()) == before


def test_alerts_writes_ranked_json_lines(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    benign = [
        (n * 1000, udp(CLIENT, 1000 + n, SERVER, 53, b"q" * (20 + n % 5))) for n in range(200)
    ]
    train = write_pcap(tmp_path / "train.pcap", benign)
    odd = (50_000, tcp(CLIENT, 50000, SERVER, 21, 0x18, b"USER a" * 200))
    capture = write_pcap(tmp_path / "c.pcap", [*benign[:50], odd])
    train_flows, flows, alerts = (tmp_path / n for n in ("train.csv", "flows.csv", "alerts.jsonl"))
    assert main(["flows", str(train), "-o", str(train_flows)]) == 0
    assert main(["flows", str(capture), "-o", str(flows)]) == 0
    capsys.readouterr()
    args = ["alerts", str(flows), "--baseline", str(train_flows), "--detector", "ecdf_tail"]
    args += ["--set", "flow", "-o", str(alerts)]

    assert main(args) == 0

    summary = json.loads(capsys.readouterr().out)
    lines = [json.loads(line) for line in alerts.read_text(encoding="utf-8").splitlines()]
    assert summary["flows"] == 51
    assert summary["alerts"] == summary["written"] == len(lines) >= 1
    assert summary["settings"]["examined"]["evidence_sha256"] == [sha256_file(capture)]
    assert summary["settings"]["baseline"]["evidence_sha256"] == [sha256_file(train)]
    top = lines[0]
    assert (top["rank"], top["dst_port"], top["proto"]) == (1, 21, 6)
    assert top["run_id"] == summary["run_id"]
    assert top["score"] > summary["threshold"]
    assert "tcp.dstport == 21" in top["display_filter"]
    assert len(top["reasons"]) == 3
    first = alerts.read_bytes()
    assert main(args) == 0
    assert alerts.read_bytes() == first
    capsys.readouterr()

    assert main([*args, "--limit", "1", "--share", "0.2"]) == 0
    limited = json.loads(capsys.readouterr().out)
    assert limited["written"] == 1 < limited["alerts"]
    assert limited["run_id"] != summary["run_id"]
    assert len(alerts.read_text(encoding="utf-8").splitlines()) == 1


def test_alerts_failures_leave_inputs_alone(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    capture = write_pcap(tmp_path / "c.pcap", [(0, udp(CLIENT, 1, SERVER, 2))])
    flows = tmp_path / "flows.csv"
    assert main(["flows", str(capture), "-o", str(flows)]) == 0
    capsys.readouterr()
    before = flows.read_bytes()

    def alerts(*extra: str, output: Path = tmp_path / "alerts.jsonl") -> int:
        base = ["alerts", str(flows), "--baseline", str(flows), "--detector", "ecdf_tail"]
        return main([*base, "--set", "flow", "-o", str(output), *extra])

    other = tmp_path / "train.csv"
    other.write_bytes(before)
    base = ["alerts", str(flows), "--baseline", str(other), "--detector", "ecdf_tail"]
    for taken in (flows, other):
        assert main([*base, "--set", "flow", "-o", str(taken)]) == 1
        assert "refusing to write the alerts over an input" in capsys.readouterr().err
    assert other.read_bytes() == before
    other.unlink()
    assert alerts("--limit", "0") == 1
    assert "--limit must be at least 1" in capsys.readouterr().err
    assert alerts("--share", "1.5") == 1
    assert "between 0 and 1" in capsys.readouterr().err
    assert alerts("--seed", "-1") == 1
    assert "seed must be between" in capsys.readouterr().err
    assert flows.read_bytes() == before
    assert sorted(p.name for p in tmp_path.iterdir()) == ["c.pcap", "flows.csv"]


def test_investigate_writes_a_case_folder(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    benign = [
        (n * 1000, udp(CLIENT, 1000 + n, SERVER, 53, b"q" * (20 + n % 5))) for n in range(200)
    ]
    baseline_capture = write_pcap(tmp_path / "normal.pcap", benign)
    scan = [(300_000 + n, tcp("10.9.9.9", 50000, SERVER, 1 + n, 0x02)) for n in range(120)]
    capture = write_pcap(tmp_path / "c.pcap", [*benign[:30], *scan])
    baseline = tmp_path / "normal.csv"
    assert main(["flows", str(baseline_capture), "-o", str(baseline)]) == 0
    capsys.readouterr()
    case = tmp_path / "cases" / "one"
    args = ["investigate", str(capture), "--baseline", str(baseline), "-o", str(case)]

    assert main(args) == 0

    summary = json.loads(capsys.readouterr().out)
    assert summary["evidence"]["sha256"] == sha256_file(capture)
    assert (summary["packets"], summary["flows"]) == (150, 150)
    assert summary["report"] == str(case / "report.md")
    assert sorted(p.name for p in case.iterdir()) == [
        "alerts.jsonl",
        "custody.jsonl",
        "flows.csv",
        "incidents.json",
        "manifest.json",
        "report.html",
        "report.md",
    ]
    alerts = (case / "alerts.jsonl").read_text(encoding="utf-8").splitlines()
    incidents = json.loads((case / "incidents.json").read_text(encoding="utf-8"))
    report = (case / "report.md").read_text(encoding="utf-8")
    assert len(alerts) == summary["alerts"] >= 120
    assert len(incidents) == summary["incidents"]
    assert incidents[0]["actor"] == "10.9.9.9"
    assert incidents[0]["patterns"] == ["many ports on one host"]
    assert f"run `{summary['run_id']}`" in report
    assert incidents[0]["incident_id"] in report
    assert sha256_file(capture) in report
    page = (case / "report.html").read_text(encoding="utf-8")
    assert f'id="incident-{incidents[0]["incident_id"]}"' in page
    assert len((case / "flows.csv").read_text(encoding="utf-8").splitlines()) == 151

    manifest = json.loads((case / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["files"] == {
        p.name: sha256_file(p) for p in case.iterdir() if p.name != "manifest.json"
    }
    assert manifest["run_id"] == summary["run_id"]
    assert manifest["evidence"]["sha256"] == sha256_file(capture)
    custody = (case / "custody.jsonl").read_text(encoding="utf-8").splitlines()
    assert [json.loads(line)["action"] for line in custody] == ["hashed", "read", "verified"]

    # Only the manifest and custody log carry times, so only they differ between runs.
    first = {p.name: p.read_bytes() for p in case.iterdir()}
    assert main(args) == 0
    again = {p.name: p.read_bytes() for p in case.iterdir()}
    timed = {"manifest.json", "custody.jsonl"}
    assert {k: v for k, v in again.items() if k not in timed} == {
        k: v for k, v in first.items() if k not in timed
    }


def test_investigate_failures_write_nothing(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    capture = write_pcap(tmp_path / "c.pcap", [(0, udp(CLIENT, 1, SERVER, 2))])
    baseline = tmp_path / "normal.csv"
    assert main(["flows", str(capture), "-o", str(baseline)]) == 0
    capsys.readouterr()
    case = tmp_path / "case"

    def run(capture_path: Path, baseline_path: Path, folder: Path = case) -> str:
        args = ["investigate", str(capture_path), "--baseline", str(baseline_path)]
        assert main([*args, "-o", str(folder)]) == 1
        return capsys.readouterr().err

    assert "error: not a pcap or pcapng capture" in run(baseline, baseline)
    assert "error:" in run(capture, capture)
    assert "error: evidence file not found" in run(tmp_path / "absent.pcap", baseline)
    assert "the case folder is an existing file" in run(capture, baseline, folder=baseline)
    assert not case.exists()


def test_investigate_never_writes_over_its_inputs_or_half_a_case(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    case = tmp_path / "case"
    case.mkdir()
    capture = write_pcap(tmp_path / "c.pcap", [(0, udp(CLIENT, 1, SERVER, 2))])
    baseline = case / "flows.csv"
    assert main(["flows", str(capture), "-o", str(baseline)]) == 0
    before = baseline.read_bytes()
    args = ["investigate", str(capture), "--baseline", str(baseline), "-o", str(case)]

    assert main(args) == 1
    assert "refusing to write the case over an input" in capsys.readouterr().err
    assert baseline.read_bytes() == before

    elsewhere = tmp_path / "normal.csv"
    elsewhere.write_bytes(before)
    args[3] = str(elsewhere)
    assert main(args) == 0
    whole = {p.name: p.read_bytes() for p in case.iterdir()}
    # A leftover from a killed run blocks the last file opened: none of the case files may change.
    (case / "custody.jsonl.partial").write_text("stale", encoding="utf-8")
    capsys.readouterr()
    assert main(args) == 1
    assert "File exists" in capsys.readouterr().err
    (case / "custody.jsonl.partial").unlink()
    assert {p.name: p.read_bytes() for p in case.iterdir()} == whole


def test_a_failed_rename_leaves_no_manifest_vouching_for_the_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    capture = write_pcap(tmp_path / "c.pcap", [(0, udp(CLIENT, 1, SERVER, 2))])
    baseline = tmp_path / "normal.csv"
    assert main(["flows", str(capture), "-o", str(baseline)]) == 0
    case = tmp_path / "case"
    replace = Path.replace

    def failing_for_flows(self: Path, target: Path) -> Path:
        if self.name == "flows.csv.partial":  # the last case file renamed before the manifest
            raise OSError("rename failed")
        return replace(self, target)

    monkeypatch.setattr(Path, "replace", failing_for_flows)
    capsys.readouterr()

    assert main(["investigate", str(capture), "--baseline", str(baseline), "-o", str(case)]) == 1

    assert capsys.readouterr().err == "error: rename failed\n"
    assert (case / "custody.jsonl").exists()  # renamed before the failure
    assert not (case / "manifest.json").exists()
    assert not list(case.glob("*.partial"))
