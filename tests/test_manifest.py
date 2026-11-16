from __future__ import annotations

from pathlib import Path

import pytest

from ntad.contracts import EvidenceFile
from ntad.integrity import sha256_bytes
from ntad.manifest import ManifestError, custody_record, manifest_record

EVIDENCE = EvidenceFile("suspect.pcap", "e" * 64, 4096)
WHEN = "2026-11-15T20:00:00.000000000Z"


def test_custody_record_names_the_action_evidence_and_tool() -> None:
    assert custody_record("read", EVIDENCE, WHEN, "ntad 0.1.0") == {
        "time_utc": WHEN,
        "action": "read",
        "evidence": "suspect.pcap",
        "evidence_sha256": "e" * 64,
        "tool": "ntad 0.1.0",
    }


def test_custody_record_refuses_an_unknown_action() -> None:
    with pytest.raises(ManifestError, match="unknown custody action 'copied'"):
        custody_record("copied", EVIDENCE, WHEN, "ntad 0.1.0")


def test_manifest_hashes_each_file_from_where_it_is_now(tmp_path: Path) -> None:
    (tmp_path / "b.partial").write_bytes(b"second")
    (tmp_path / "a.partial").write_bytes(b"first")
    settings = {"seed": 0, "baseline": {"flows": 3}}

    record = manifest_record(
        "run1",
        EVIDENCE,
        settings,
        WHEN,
        "2026-11-15T20:00:05.000000000Z",
        {"b.csv": tmp_path / "b.partial", "a.json": tmp_path / "a.partial"},
    )

    assert record == {
        "run_id": "run1",
        "evidence": {"name": "suspect.pcap", "size_bytes": 4096, "sha256": "e" * 64},
        "settings": settings,
        "started_utc": WHEN,
        "finished_utc": "2026-11-15T20:00:05.000000000Z",
        "files": {"a.json": sha256_bytes(b"first"), "b.csv": sha256_bytes(b"second")},
    }
    assert list(record["files"]) == ["a.json", "b.csv"]  # type: ignore[call-overload]
