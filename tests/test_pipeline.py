from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import numpy as np
import pytest

import ntad.pipeline
from ntad import __version__
from ntad.contracts import EvidenceFile, Flow
from ntad.detectors.base import DetectorError
from ntad.flows import FlowExtractor
from ntad.integrity import IntegrityError, sha256_file
from ntad.pipeline import DetectionRun, PipelineError, detect, investigate
from ntad.registry import DETECTORS, FeatureMatrix, RegistryError, Scores
from pcap_fixture import CLIENT, SERVER, tcp, udp, write_pcap
from test_experiment import dataset


def run(detector: str = "ecdf_tail", **changes: object) -> DetectionRun:
    train, test, _ = dataset()
    options: dict[str, object] = {"detector": detector, "feature_set": "flow", "seed": 1}
    return detect(train, test, **{**options, **changes})  # type: ignore[arg-type]


@pytest.mark.parametrize("detector", ["ecdf_tail", "isolation_forest"])
def test_obvious_floods_are_alerted_with_reasons(detector: str) -> None:
    train, test, labels = dataset()

    found = detect(train, test, detector=detector, feature_set="flow", seed=1)

    floods = {flow_id for flow_id, (label, _) in labels.items() if label == "Flood"}
    alerted = [item.alert.flow_id for item in found.alerts]
    assert floods <= set(alerted)
    assert set(alerted[: len(floods)]) == floods
    assert found.flows == len(test) == 60
    assert [item.alert.rank for item in found.alerts] == list(range(1, len(alerted) + 1))
    scores = [item.alert.score for item in found.alerts]
    assert scores == sorted(scores, reverse=True)
    assert all(score > found.threshold for score in scores)
    top = found.alerts[0]
    assert (top.alert.run_id, top.alert.method) == (found.run_id, detector)
    assert len(top.reasons) == 3
    assert top.reasons[0].baseline_share == pytest.approx(1 / 201)


def test_run_id_is_fixed_by_settings_and_evidence() -> None:
    first = run()
    assert run().run_id == first.run_id
    assert len(first.run_id) == 16
    train_input, scored_input = first.settings["baseline"], first.settings["examined"]
    assert isinstance(train_input, dict)
    assert isinstance(scored_input, dict)
    assert (train_input["evidence_sha256"], train_input["flows"]) == (["a" * 64], 200)
    assert (scored_input["evidence_sha256"], scored_input["flows"]) == (["b" * 64], 60)
    versions = first.settings["versions"]
    assert isinstance(versions, dict)
    assert versions["ntad"] == __version__
    assert set(versions) == {"ntad", "python", "numpy", "scikit-learn"}
    others = [
        run(seed=2),
        run(alert_share=0.02),
        run(feature_set="flow_context"),
        run("isolation_forest"),
    ]
    ids = {other.run_id for other in others}
    assert len(ids) == 4
    assert first.run_id not in ids


def test_run_id_follows_the_flows_not_only_their_capture() -> None:
    train, test, _ = dataset()
    whole = detect(train, test, detector="ecdf_tail", feature_set="flow", seed=1)
    fewer_train = detect(train[:100], test, detector="ecdf_tail", feature_set="flow", seed=1)
    fewer_scored = detect(train, test[:-1], detector="ecdf_tail", feature_set="flow", seed=1)
    reordered = detect(train, test[::-1], detector="ecdf_tail", feature_set="flow", seed=1)
    assert len({whole.run_id, fewer_train.run_id, fewer_scored.run_id, reordered.run_id}) == 4
    assert [a.alert.flow_id for a in reordered.alerts] == [a.alert.flow_id for a in whole.alerts]


def test_seed_reaches_the_detector(monkeypatch: pytest.MonkeyPatch) -> None:
    built_with: list[int] = []

    class Spy:
        def __init__(self, *, seed: int) -> None:
            built_with.append(seed)

        def fit(self, features: FeatureMatrix, feature_names: object) -> None:
            self.rows = features.shape[0]

        def score(self, features: FeatureMatrix) -> Scores:
            return np.asarray(features[:, 1], dtype=np.float64)

    monkeypatch.setattr(DETECTORS, "get", lambda name: Spy)
    run("spy", seed=77)
    assert built_with == [77]


def test_alert_share_sets_how_many_training_flows_would_alert() -> None:
    train, _, _ = dataset()
    loose = detect(train, train, detector="ecdf_tail", feature_set="flow", seed=1, alert_share=0.1)
    strict = detect(train, train, detector="ecdf_tail", feature_set="flow", seed=1)
    assert len(strict.alerts) <= 2 < len(loose.alerts) <= 20
    assert strict.threshold > loose.threshold


def test_bad_requests_are_rejected() -> None:
    train, test, _ = dataset()
    with pytest.raises(PipelineError, match="must not be empty"):
        detect([], test, detector="ecdf_tail", feature_set="flow", seed=1)
    with pytest.raises(PipelineError, match="must not be empty"):
        detect(train, [], detector="ecdf_tail", feature_set="flow", seed=1)
    for seed in (-1, 2**32):
        with pytest.raises(DetectorError, match="seed must be between"):
            run(seed=seed)
    with pytest.raises(RegistryError, match="unknown detector"):
        run("oracle")


def demo_capture(tmp_path: Path) -> Path:
    quiet = [(n * 1000, udp(CLIENT, 1000 + n, SERVER, 53, b"q" * 30)) for n in range(20)]
    scan = [(50_000 + n, tcp("10.9.9.9", 50000, SERVER, 1 + n, 0x02)) for n in range(120)]
    return write_pcap(tmp_path / "c.pcap", [*quiet, *scan, (60_000_000, b"\x00" * 14)])


def test_investigate_goes_from_a_capture_to_incidents(tmp_path: Path) -> None:
    train, _, _ = dataset()
    capture = demo_capture(tmp_path)
    before = sha256_file(capture)

    found = investigate(capture, train)

    case = found.case
    assert case.evidence == EvidenceFile("c.pcap", before, capture.stat().st_size)
    assert sha256_file(capture) == before
    assert (case.packets, case.skipped) == (141, {"non_ip": 1})
    assert len(found.flows) == found.run.flows == case.flows == 140
    assert case.alerts == len(found.run.alerts)
    assert (case.run_id, case.settings, case.threshold) == (
        found.run.run_id,
        found.run.settings,
        found.run.threshold,
    )
    assert (case.settings["detector"], case.settings["feature_set"]) == (
        "ecdf_tail",
        "flow_context",
    )
    assert case.ts_first_ns == min(flow.ts_start_ns for flow in found.flows)
    assert case.ts_last_ns == max(flow.ts_end_ns for flow in found.flows)
    top = case.incidents[0]
    assert (top.actor, top.alerts, top.ports, top.run_id) == ("10.9.9.9", 120, 120, case.run_id)
    assert top.patterns == ("many ports on one host",)
    assert sum(incident.alerts for incident in case.incidents) == case.alerts


def test_investigate_notices_a_capture_that_changed_while_it_was_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    train, _, _ = dataset()
    capture = demo_capture(tmp_path)

    class Tampering(FlowExtractor):
        def flows(self, path: Path) -> Iterator[Flow]:
            yield from super().flows(path)
            with path.open("ab") as handle:
                handle.write(b"\x00")

    monkeypatch.setattr(ntad.pipeline, "FlowExtractor", Tampering)
    with pytest.raises(IntegrityError):
        investigate(capture, train)


def test_investigate_refuses_a_capture_without_flows(tmp_path: Path) -> None:
    train, _, _ = dataset()
    empty = write_pcap(tmp_path / "arp.pcap", [(0, b"\x00" * 14)])
    with pytest.raises(PipelineError, match="no flows in arp"):
        investigate(empty, train)


def test_investigate_logs_each_step_on_the_evidence_with_its_time(tmp_path: Path) -> None:
    train, _, _ = dataset()
    capture = demo_capture(tmp_path)
    ticks = iter(range(1_700_000_000 * 10**9, 1_800_000_000 * 10**9, 10**9))

    found = investigate(capture, train, clock=lambda: next(ticks))

    assert found.started_utc == "2023-11-14T22:13:20.000000000Z"
    assert [(r["action"], r["time_utc"]) for r in found.custody] == [
        ("hashed", "2023-11-14T22:13:21.000000000Z"),
        ("read", "2023-11-14T22:13:22.000000000Z"),
        ("verified", "2023-11-14T22:13:23.000000000Z"),
    ]
    assert {r["evidence_sha256"] for r in found.custody} == {found.case.evidence.sha256}
    assert {r["tool"] for r in found.custody} == {f"ntad {__version__}"}
    # Times stay out of everything the run ID is derived from.
    assert investigate(capture, train).run.run_id == found.run.run_id
