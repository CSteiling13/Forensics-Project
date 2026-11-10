from __future__ import annotations

import pytest

from ntad.pipeline import DetectionRun, PipelineError, detect
from ntad.registry import RegistryError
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
    assert first.settings["train_evidence_sha256"] == ["a" * 64]
    assert first.settings["evidence_sha256"] == ["b" * 64]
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
        with pytest.raises(PipelineError, match="seed must be between"):
            run(seed=seed)
    with pytest.raises(RegistryError, match="unknown detector"):
        run("oracle")
