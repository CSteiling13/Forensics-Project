from __future__ import annotations

from pathlib import Path

import numpy as np
import pytest

from ntad import __version__
from ntad.detectors.base import DetectorError
from ntad.integrity import sha256_file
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
    assert top.reasons[0].training_share == pytest.approx(1 / 201)


def test_run_id_is_fixed_by_settings_and_evidence() -> None:
    first = run()
    assert run().run_id == first.run_id
    assert len(first.run_id) == 16
    train_input, scored_input = first.settings["train"], first.settings["scored"]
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
        run(reasons=2),
        run(feature_set="flow_context"),
        run("isolation_forest"),
    ]
    ids = {other.run_id for other in others}
    assert len(ids) == 5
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


def test_investigate_goes_from_a_capture_to_incidents(tmp_path: Path) -> None:
    train, _, _ = dataset()
    quiet = [(n * 1000, udp(CLIENT, 1000 + n, SERVER, 53, b"q" * 30)) for n in range(20)]
    scan = [(50_000 + n, tcp("10.9.9.9", 50000, SERVER, 1 + n, 0x02)) for n in range(120)]
    capture = write_pcap(tmp_path / "c.pcap", [*quiet, *scan])
    before = sha256_file(capture)

    found = investigate(capture, train, detector="ecdf_tail", feature_set="flow_context", seed=1)

    assert found.evidence.sha256 == before == sha256_file(capture)
    assert found.capture.packets == 140
    assert len(found.flows) == found.run.flows == found.case.flows == 140
    assert found.case.alerts == len(found.run.alerts)
    assert found.case.run_id == found.run.run_id
    assert found.case.merge_gap_s == 300
    assert found.case.ts_first_ns == min(flow.ts_start_ns for flow in found.flows)
    assert found.case.ts_last_ns == max(flow.ts_end_ns for flow in found.flows)
    top = found.case.incidents[0]
    assert (top.actor, top.alerts, top.ports) == ("10.9.9.9", 120, 120)
    assert top.patterns == ("many ports on one host",)
    assert sum(incident.alerts for incident in found.case.incidents) == found.case.alerts

    split = investigate(
        capture, train, detector="ecdf_tail", feature_set="flow_context", seed=1, merge_gap_s=1e-5
    )
    assert len(split.case.incidents) > len(found.case.incidents)


def test_investigate_refuses_a_capture_without_flows(tmp_path: Path) -> None:
    train, _, _ = dataset()
    empty = write_pcap(tmp_path / "arp.pcap", [(0, b"\x00" * 14)])
    with pytest.raises(PipelineError, match="no flows in arp"):
        investigate(empty, train, detector="ecdf_tail", feature_set="flow", seed=1)
