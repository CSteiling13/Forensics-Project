"""Hashing and read-only access to capture files."""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import BinaryIO

from ntad.contracts import EvidenceFile

_CHUNK_BYTES = 1024 * 1024


class IntegrityError(RuntimeError):
    pass


def open_evidence(path: Path) -> BinaryIO:
    if not path.is_file():
        raise IntegrityError(f"evidence file not found or not a regular file: {path}")
    return path.open("rb")


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open_evidence(path) as handle:
        while chunk := handle.read(_CHUNK_BYTES):
            digest.update(chunk)
    return digest.hexdigest()


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def register_evidence(path: Path) -> EvidenceFile:
    """Record a file's name, size and SHA-256. Call before any processing."""
    return EvidenceFile(name=path.name, sha256=sha256_file(path), size_bytes=path.stat().st_size)


def verify_evidence(path: Path, expected: EvidenceFile) -> None:
    """Raise IntegrityError if the file no longer matches the record taken at intake."""
    actual = register_evidence(path)
    if (actual.sha256, actual.size_bytes) != (expected.sha256, expected.size_bytes):
        raise IntegrityError(
            f"evidence changed since intake: {path} "
            f"expected sha256 {expected.sha256} ({expected.size_bytes} bytes), "
            f"found {actual.sha256} ({actual.size_bytes} bytes)"
        )
