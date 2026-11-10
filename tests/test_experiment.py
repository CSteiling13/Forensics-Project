from __future__ import annotations

import numpy as np
import pytest

from ntad.alerts import AlertError
from ntad.contracts import DirectionStats, Flow, FlowKey
from ntad.detectors.base import DetectorError
from ntad.evaluation.experiment import (
    EvaluationError,
    _across_seeds,
    evaluate_flows,
    score_metrics,
)
from ntad.evaluation.labels import BENIGN
from ntad.features import FEATURE_SETS
from ntad.registry import DETECTORS, FeatureMatrix, RegistryError, Scores

SHA_TRAIN = "a" * 64
SHA_TEST = "b" * 64

TRAIN_SCORES = np.arange(10.0)
#                       benign benign Scan  Scan  DoS  benign Scan* benign   (* attempted)
TEST_SCORES = np.array([1.0, 9.5, 3.0, 10.0, 9.0, 2.0, 12.0, 0.5])
LABELS = [BENIGN, BENIGN, "Scan", "Scan", "DoS", BENIGN, "Scan", BENIGN]
ATTEMPTED = [False, False, False, False, False, False, True, False]


def test_metrics_match_hand_computation() -> None:
    got = score_metrics(TRAIN_SCORES, TEST_SCORES, LABELS, ATTEMPTED, [0.2])

    # Attack scores 3, 10, 9 against benign 1, 9.5, 2, 0.5: 10 of 12 pairs are in order.
    assert got["roc_auc"] == pytest.approx(10 / 12)
    assert got["roc_auc_by_label"] == {"DoS": pytest.approx(3 / 4), "Scan": pytest.approx(7 / 8)}
    # Ranked 10 A, 9.5 B, 9 A, 3 A: precision 1, 2/3 and 3/4 at the three attacks.
    assert got["average_precision"] == pytest.approx((1 + 2 / 3 + 3 / 4) / 3)
    # Two of the ten training scores, 8 and 9, may exceed the threshold, so it is 7.
    at = got["at_false_positive_rate"]["0.2"]
    assert at == {
        "threshold": 7.0,
        "benign_alert_rate": 1 / 4,
        "recall": pytest.approx(2 / 3),
        "precision": pytest.approx(2 / 3),
        "attempted_alert_rate": 1.0,
        "recall_by_label": {"DoS": 1.0, "Scan": 0.5},
    }


def test_threshold_lets_at_most_the_target_share_of_training_through() -> None:
    train = np.array([5.0, 1.0, 3.0, 3.0, 9.0, 7.0, 3.0, 2.0, 8.0, 6.0])
    # Sorted: 1 2 3 3 3 5 6 7 8 9. Ties at 3 cannot be split.
    for target, above in ((0.1, 1), (0.25, 2), (0.5, 5), (0.01, 0), (0.75, 5), (0.8, 8)):
        at = score_metrics(train, train, [BENIGN] * 10, [False] * 10, [target])
        rate = at["at_false_positive_rate"][repr(target)]["benign_alert_rate"]
        assert round(rate * 10) == above, target


def test_a_score_equal_to_the_threshold_is_not_an_alert() -> None:
    got = score_metrics(TRAIN_SCORES, np.array([7.0, 7.0001]), [BENIGN, "Scan"], [False] * 2, [0.2])
    at = got["at_false_positive_rate"]["0.2"]
    assert (at["benign_alert_rate"], at["recall"]) == (0.0, 1.0)


def test_undefined_values_are_none() -> None:
    benign_only = score_metrics(
        TRAIN_SCORES, np.array([1.0, 2.0]), [BENIGN] * 2, [False] * 2, [0.2]
    )
    assert benign_only["average_precision"] is None
    assert benign_only["roc_auc"] is None
    assert benign_only["roc_auc_by_label"] == {}
    at = benign_only["at_false_positive_rate"]["0.2"]
    assert (at["recall"], at["precision"], at["attempted_alert_rate"]) == (None, None, None)
    assert at["benign_alert_rate"] == 0.0

    attacks_only = score_metrics(
        TRAIN_SCORES, np.array([9.0, 2.0]), ["Scan"] * 2, [False] * 2, [0.2]
    )
    assert attacks_only["roc_auc"] is None
    assert attacks_only["average_precision"] is None
    at = attacks_only["at_false_positive_rate"]["0.2"]
    assert (at["benign_alert_rate"], at["recall"], at["precision"]) == (None, 0.5, 1.0)


def test_attempted_flows_change_nothing_but_their_own_rate() -> None:
    without = score_metrics(
        TRAIN_SCORES,
        np.delete(TEST_SCORES, 6),
        LABELS[:6] + LABELS[7:],
        [False] * 7,
        [0.2],
    )
    with_attempted = score_metrics(TRAIN_SCORES, TEST_SCORES, LABELS, ATTEMPTED, [0.2])
    without["at_false_positive_rate"]["0.2"]["attempted_alert_rate"] = 1.0
    assert with_attempted == without


def make_flow(number: int, sha: str, packets: int = 4, size: int = 80) -> Flow:
    return Flow(
        flow_id=f"{sha[0]}{number:031x}",
        evidence_sha256=sha,
        key=FlowKey("10.0.0.5", 40000 + number % 20000, "192.0.2.80", 443, 6),
        ts_start_ns=number * 10**9,
        ts_end_ns=number * 10**9 + packets * 10**6,
        fwd=DirectionStats(packets=packets, bytes=packets * size, len_max=size, syn=1),
        bwd=DirectionStats(packets=packets, bytes=packets * 2 * size, len_max=2 * size, syn=1),
        iat_count=2 * packets - 1,
        iat_sum_ns=packets * 10**6,
        iat_min_ns=1,
        iat_max_ns=10**6,
        iat_sq_sum_ns2=10**12,
        end_reason="fin",
    )


def dataset() -> tuple[list[Flow], list[Flow], dict[str, tuple[str, int | None]]]:
    rng = np.random.default_rng(0)
    train = [
        make_flow(n, SHA_TRAIN, int(rng.integers(3, 9)), int(rng.integers(60, 120)))
        for n in range(200)
    ]
    test = [
        make_flow(n, SHA_TEST, int(rng.integers(3, 9)), int(rng.integers(60, 120)))
        for n in range(50)
    ]
    labels: dict[str, tuple[str, int | None]] = {flow.flow_id: (BENIGN, None) for flow in test}
    for n in range(50, 60):
        flood = make_flow(n, SHA_TEST, packets=5000, size=1400)
        test.append(flood)
        labels[flood.flow_id] = ("Flood", 0 if n == 59 else None)
    return train, test, labels


@pytest.mark.parametrize("detector", ["ecdf_tail", "isolation_forest"])
def test_report_for_an_obvious_attack(detector: str) -> None:
    train, test, labels = dataset()

    report = evaluate_flows(
        train, test, labels, detector=detector, feature_set="flow", seeds=[1, 2, 3]
    )

    assert report["detector"] == detector
    assert report["feature_set"] == "flow"
    assert report["features"] == list(FEATURE_SETS["flow"])
    assert report["seeds"] == [1, 2, 3]
    assert report["train"] == {"flows": 200, "evidence_sha256": [SHA_TRAIN]}
    assert report["test"] == {
        "flows": 60,
        "evidence_sha256": [SHA_TEST],
        "by_label": {
            BENIGN: {"flows": 50, "attempted": 0},
            "Flood": {"flows": 9, "attempted": 1},
        },
    }
    metrics = report["metrics"]
    assert metrics["roc_auc"]["mean"] == 1.0
    assert metrics["average_precision"]["mean"] == 1.0
    assert metrics["roc_auc_by_label"]["Flood"]["mean"] == 1.0
    at = metrics["at_false_positive_rate"]["0.01"]
    assert at["recall"] == {"mean": 1.0, "std": 0.0}
    assert at["benign_alert_rate"]["mean"] < 0.1
    assert at["recall_by_label"]["Flood"]["mean"] == 1.0
    assert at["attempted_alert_rate"]["mean"] == 1.0
    assert set(metrics["at_false_positive_rate"]) == {"0.01", "0.001"}
    if detector == "ecdf_tail":
        assert at["threshold"]["std"] == 0.0
    else:
        assert at["threshold"]["std"] > 0.0

    again = evaluate_flows(
        train, test, labels, detector=detector, feature_set="flow", seeds=[1, 2, 3]
    )
    assert again == report


def test_a_metric_undefined_for_any_seed_is_none() -> None:
    train, test, _ = dataset()
    benign = {flow.flow_id: (BENIGN, None) for flow in test}
    report = evaluate_flows(
        train, test, benign, detector="ecdf_tail", feature_set="flow", seeds=[1, 2]
    )
    assert report["metrics"]["roc_auc"] is None
    assert report["metrics"]["at_false_positive_rate"]["0.01"]["recall"] is None
    assert report["metrics"]["at_false_positive_rate"]["0.01"]["benign_alert_rate"]["std"] == 0.0


def test_mean_and_sample_spread_over_seeds() -> None:
    runs = [{"a": 0.1, "b": {"c": 1.0}}, {"a": 0.2, "b": {"c": None}}, {"a": 0.6, "b": {"c": 1.0}}]
    got = _across_seeds(runs)
    # Mean 0.3, deviations -0.2, -0.1 and 0.3, so the sample variance is 0.14 / 2.
    assert got["a"] == {"mean": pytest.approx(0.3), "std": pytest.approx(0.07**0.5)}
    assert got["b"] == {"c": None}
    assert _across_seeds([{"a": 0.25}]) == {"a": {"mean": 0.25, "std": None}}
    repeated = 0.9459277758187166
    assert _across_seeds([{"a": repeated}] * 5) == {"a": {"mean": repeated, "std": 0.0}}


def test_detector_is_fitted_on_the_training_flows_only(monkeypatch: pytest.MonkeyPatch) -> None:
    train, test, labels = dataset()
    fitted_on: list[FeatureMatrix] = []
    built_with: list[int] = []

    class Spy:
        def __init__(self, *, seed: int) -> None:
            built_with.append(seed)

        def fit(self, features: FeatureMatrix, feature_names: object) -> None:
            fitted_on.append(features.copy())

        def score(self, features: FeatureMatrix) -> Scores:
            return np.asarray(features[:, 1], dtype=np.float64)

    monkeypatch.setattr(DETECTORS, "get", lambda name: Spy)
    evaluate_flows(train, test, labels, detector="spy", feature_set="flow", seeds=[4, 9])

    assert built_with == [4, 9]
    expected = np.array([[np.log1p(f.fwd.packets)] for f in train])
    for matrix in fitted_on:
        assert matrix.shape == (len(train), len(FEATURE_SETS["flow"]))
        assert np.array_equal(matrix[:, [1]], expected)


def test_evidence_hashes_are_listed_in_order() -> None:
    train, test, labels = dataset()
    extra = make_flow(999, "0" * 64)
    report = evaluate_flows(
        [*train, extra], test, labels, detector="ecdf_tail", feature_set="flow", seeds=[1]
    )
    assert report["train"]["evidence_sha256"] == ["0" * 64, SHA_TRAIN]


def test_score_metrics_rejects_inconsistent_input() -> None:
    with pytest.raises(AlertError, match="finite and not empty"):
        score_metrics(np.array([]), TEST_SCORES, LABELS, ATTEMPTED)
    with pytest.raises(AlertError, match="finite and not empty"):
        score_metrics(np.array([1.0, np.nan]), TEST_SCORES, LABELS, ATTEMPTED)
    with pytest.raises(EvaluationError, match="differ in length"):
        score_metrics(TRAIN_SCORES, TEST_SCORES, LABELS[:-1], ATTEMPTED)
    with pytest.raises(EvaluationError, match="differ in length"):
        score_metrics(TRAIN_SCORES, TEST_SCORES[:-1], LABELS, ATTEMPTED)


def test_bad_requests_are_rejected() -> None:
    train, test, labels = dataset()

    def run(**changes: object) -> None:
        options: dict[str, object] = {
            "detector": "ecdf_tail",
            "feature_set": "flow",
            "seeds": [1],
            "false_positive_rates": [0.01],
        }
        evaluate_flows(train, test, labels, **{**options, **changes})  # type: ignore[arg-type]

    for seeds in ([], [1, 1]):
        with pytest.raises(EvaluationError, match="seeds must be"):
            run(seeds=seeds)
    for seeds in ([-1], [2**32]):
        with pytest.raises(DetectorError, match="between 0 and 4294967295"):
            run(seeds=seeds)
    for rates in ([0.0], [1.0], [float("nan")]):
        with pytest.raises(EvaluationError, match="between 0 and 1"):
            run(false_positive_rates=rates)
    with pytest.raises(EvaluationError, match="must not repeat"):
        run(false_positive_rates=[0.01, 0.01])
    with pytest.raises(RegistryError, match="unknown detector 'oracle'"):
        run(detector="oracle")
    with pytest.raises(EvaluationError, match="must not be empty"):
        evaluate_flows([], test, labels, detector="ecdf_tail", feature_set="flow", seeds=[1])
    with pytest.raises(EvaluationError, match="must not be empty"):
        evaluate_flows(train, [], labels, detector="ecdf_tail", feature_set="flow", seeds=[1])
    del labels[test[0].flow_id]
    del labels[test[1].flow_id]
    with pytest.raises(EvaluationError, match="2 test flows have no label"):
        run()
