"""What a run did to its evidence: the custody log and the run manifest.

Both carry wall-clock times, so they differ between runs of the same input. Nothing
the run ID is derived from comes from here.
"""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path
from typing import Literal

from ntad.contracts import EvidenceFile
from ntad.integrity import sha256_file


def custody_record(
    action: Literal["hashed", "read", "verified"], evidence: EvidenceFile, time_utc: str, tool: str
) -> dict[str, object]:
    """One line of the custody log: an action on the evidence and when it happened."""
    return {
        "time_utc": time_utc,
        "action": action,
        "evidence": evidence.name,
        "evidence_sha256": evidence.sha256,
        "tool": tool,
    }


def manifest_record(
    run_id: str,
    evidence: EvidenceFile,
    settings: Mapping[str, object],
    started_utc: str,
    finished_utc: str,
    files: Mapping[str, Path],
) -> dict[str, object]:
    """The run's inputs, settings and times, and the SHA-256 of each file, read from its path."""
    return {
        "run_id": run_id,
        "evidence": {
            "name": evidence.name,
            "size_bytes": evidence.size_bytes,
            "sha256": evidence.sha256,
        },
        "settings": settings,  # holds the baseline's identity and the versions used
        "started_utc": started_utc,
        "finished_utc": finished_utc,
        "files": {name: sha256_file(path) for name, path in sorted(files.items())},
    }
