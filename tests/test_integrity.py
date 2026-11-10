from __future__ import annotations

from pathlib import Path

import pytest

from ntad.integrity import (
    IntegrityError,
    open_evidence,
    register_evidence,
    sha256_file,
    verify_evidence,
)

# Published SHA-256 test vectors (FIPS 180-2 examples).
SHA256_EMPTY = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
SHA256_ABC = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"


def _write(tmp_path: Path, data: bytes, name: str = "capture.pcap") -> Path:
    path = tmp_path / name
    path.write_bytes(data)
    return path


def test_sha256_matches_published_vectors(tmp_path: Path) -> None:
    assert sha256_file(_write(tmp_path, b"abc")) == SHA256_ABC
    assert sha256_file(_write(tmp_path, b"", "empty.pcap")) == SHA256_EMPTY


def test_sha256_handles_files_larger_than_one_chunk(tmp_path: Path) -> None:
    import hashlib

    data = bytes(range(256)) * 5000  # 1.28 MB, more than one 1 MiB chunk
    assert sha256_file(_write(tmp_path, data)) == hashlib.sha256(data).hexdigest()


def test_register_evidence_records_name_size_and_hash(tmp_path: Path) -> None:
    record = register_evidence(_write(tmp_path, b"abc"))
    assert (record.name, record.size_bytes, record.sha256) == ("capture.pcap", 3, SHA256_ABC)


def test_register_evidence_does_not_modify_the_file(tmp_path: Path) -> None:
    path = _write(tmp_path, b"abc")
    before = path.stat()
    register_evidence(path)
    after = path.stat()
    assert path.read_bytes() == b"abc"
    assert (before.st_size, before.st_mtime_ns) == (after.st_size, after.st_mtime_ns)


def test_open_evidence_handle_is_read_only(tmp_path: Path) -> None:
    with open_evidence(_write(tmp_path, b"abc")) as handle:
        assert handle.readable()
        assert not handle.writable()


@pytest.mark.parametrize("make_dir", [False, True])
def test_missing_file_or_directory_is_rejected(tmp_path: Path, make_dir: bool) -> None:
    path = tmp_path / "absent.pcap"
    if make_dir:
        path.mkdir()
    with pytest.raises(IntegrityError, match="not found or not a regular file"):
        sha256_file(path)


def test_verify_passes_for_unchanged_evidence(tmp_path: Path) -> None:
    path = _write(tmp_path, b"abc")
    verify_evidence(path, register_evidence(path))


def test_verify_detects_same_size_modification(tmp_path: Path) -> None:
    path = _write(tmp_path, b"abc")
    record = register_evidence(path)
    path.write_bytes(b"abd")
    with pytest.raises(IntegrityError, match="evidence changed since intake"):
        verify_evidence(path, record)


def test_verify_detects_appended_data(tmp_path: Path) -> None:
    path = _write(tmp_path, b"abc")
    record = register_evidence(path)
    path.write_bytes(b"abcd")
    with pytest.raises(IntegrityError, match="4 bytes"):
        verify_evidence(path, record)
