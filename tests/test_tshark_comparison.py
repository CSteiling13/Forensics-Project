from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from tshark_comparison import compare

DATA = Path(__file__).resolve().parents[1] / "data"


@pytest.mark.skipif(shutil.which("tshark") is None, reason="tshark is not installed")
def test_demo_capture_agrees_with_tshark() -> None:
    result = compare(DATA / "demo-suspect.pcap", "tshark")
    assert result["conversations_in_both"] == result["identical_packets_and_bytes"] == 3684
    assert (result["differing_total"], result["only_tshark_total"], result["only_ntad_total"]) == (
        0,
        0,
        0,
    )
