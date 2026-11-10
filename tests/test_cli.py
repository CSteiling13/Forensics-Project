from __future__ import annotations

import json
from pathlib import Path

import pytest

from ntad import __version__
from ntad.cli import main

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
    assert capsys.readouterr().out.splitlines() == ["isolation_forest"]


def test_version_flag(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exit_info:
        main(["--version"])
    assert exit_info.value.code == 0
    assert capsys.readouterr().out.strip() == f"ntad {__version__}"


def test_command_is_required() -> None:
    with pytest.raises(SystemExit) as exit_info:
        main([])
    assert exit_info.value.code == 2
