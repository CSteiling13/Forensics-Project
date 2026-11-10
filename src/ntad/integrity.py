"""Hashing, read-only access to evidence, and integrity verification.

The only module that hashes files or opens original captures.
"""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import BinaryIO

from ntad.contracts import EvidenceFile

_CHUNK_BYTES = 1024 * 1024


class IntegrityError(RuntimeError):
    """Evidence is missing, unreadable, or no longer matches its recorded hash."""


def open_evidence(path: Path) -> BinaryIO:
    """Open an evidence file for reading only. Callers must close the returned handle.

    Raises:
        IntegrityError: If the path is not an existing regular file.
    """
    if not path.is_file():
        raise IntegrityError(f"evidence file not found or not a regular file: {path}")
    return path.open("rb")


def sha256_file(path: Path) -> str:
    """Return the SHA-256 of a file as lowercase hex, reading it in chunks."""
    digest = hashlib.sha256()
    with open_evidence(path) as handle:
        while chunk := handle.read(_CHUNK_BYTES):
            digest.update(chunk)
    return digest.hexdigest()


def register_evidence(path: Path) -> EvidenceFile:
    """Record an evidence file's name, size and SHA-256 before any processing."""
    digest = sha256_file(path)
    return EvidenceFile(name=path.name, sha256=digest, size_bytes=path.stat().st_size)


def verify_evidence(path: Path, expected: EvidenceFile) -> None:
    """Check that an evidence file still matches the record taken at intake.

    Raises:
        IntegrityError: If the size or hash differs from the record.
    """
    actual = register_evidence(path)
    if actual.sha256 != expected.sha256 or actual.size_bytes != expected.size_bytes:
        raise IntegrityError(
            f"evidence changed since intake: {path} "
            f"expected sha256 {expected.sha256} ({expected.size_bytes} bytes), "
            f"found {actual.sha256} ({actual.size_bytes} bytes). "
            "Stop, do not use results from this run, and record the event in the custody log."
        )
