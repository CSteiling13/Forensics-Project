from __future__ import annotations

import numpy as np
import pytest

from ntad.detectors.base import DetectorError
from ntad.detectors.isolation_forest import IsolationForestDetector
from ntad.registry import DETECTORS, Detector, FeatureMatrix

NAMES = ("duration", "bytes_out")


def _normal_flows(rows: int = 300, seed: int = 0) -> FeatureMatrix:
    rng = np.random.default_rng(seed)
    return rng.normal(loc=[1.0, 500.0], scale=[0.1, 20.0], size=(rows, 2))


def _fitted(seed: int = 7, **params: int) -> IsolationForestDetector:
    detector = IsolationForestDetector(seed=seed, **params)
    detector.fit(_normal_flows(), NAMES)
    return detector


def test_is_registered_and_satisfies_the_detector_interface() -> None:
    factory = DETECTORS.get("isolation_forest")
    assert factory is IsolationForestDetector
    assert isinstance(factory(seed=1), Detector)


def test_far_outlier_scores_higher_than_every_normal_flow() -> None:
    detector = _fitted()
    outlier = np.array([[30.0, 90_000.0]])
    assert detector.score(outlier)[0] > detector.score(_normal_flows()).max()


def test_outlier_in_a_single_feature_is_detected() -> None:
    detector = _fitted()
    typical = np.array([[1.0, 500.0]])
    odd_bytes_only = np.array([[1.0, 90_000.0]])
    assert detector.score(odd_bytes_only)[0] > detector.score(typical)[0]


def test_scores_are_one_per_row_and_within_zero_to_one() -> None:
    detector = _fitted()
    flows = np.vstack([_normal_flows(50, seed=3), [[30.0, 90_000.0]]])
    scores = detector.score(flows)
    assert scores.shape == (51,)
    assert scores.dtype == np.float64
    assert ((scores > 0.0) & (scores <= 1.0)).all()


def test_same_seed_gives_identical_scores() -> None:
    flows = _normal_flows(40, seed=5)
    assert np.array_equal(_fitted(seed=11).score(flows), _fitted(seed=11).score(flows))


def test_different_seed_gives_different_scores() -> None:
    flows = _normal_flows(40, seed=5)
    assert not np.array_equal(_fitted(seed=11).score(flows), _fitted(seed=12).score(flows))


def test_scoring_does_not_refit() -> None:
    detector = _fitted()
    flows = _normal_flows(40, seed=5)
    before = detector.score(flows)
    detector.score(np.array([[30.0, 90_000.0]] * 500))
    assert np.array_equal(detector.score(flows), before)


def test_fit_again_replaces_the_earlier_model() -> None:
    detector = _fitted()
    shifted = _normal_flows() + np.array([100.0, 100_000.0])
    probe = np.array([[1.0, 500.0]])
    score_when_typical = detector.score(probe)[0]
    detector.fit(shifted, NAMES)
    assert detector.score(probe)[0] > score_when_typical


def test_hyperparameters_are_applied() -> None:
    detector = _fitted(n_estimators=5, max_samples=32)
    assert (detector.n_estimators, detector.max_samples) == (5, 32)
    assert detector.score(_normal_flows(3)).shape == (3,)


def test_feature_names_are_recorded_at_fit() -> None:
    assert IsolationForestDetector(seed=1).feature_names == ()
    assert _fitted().feature_names == NAMES


def test_score_before_fit_is_rejected() -> None:
    with pytest.raises(DetectorError, match="before fit"):
        IsolationForestDetector(seed=1).score(_normal_flows(3))


def test_scoring_with_a_different_column_count_is_rejected() -> None:
    with pytest.raises(DetectorError, match="3 column"):
        _fitted().score(np.ones((4, 3)))


@pytest.mark.parametrize("n_estimators", [0, -1])
def test_invalid_tree_count_is_rejected(n_estimators: int) -> None:
    with pytest.raises(DetectorError, match="n_estimators"):
        IsolationForestDetector(seed=1, n_estimators=n_estimators)


def test_fit_rejects_non_finite_values_and_wrong_names() -> None:
    detector = IsolationForestDetector(seed=1)
    flows = _normal_flows(10)
    flows[4, 1] = np.nan
    with pytest.raises(DetectorError, match="row 4"):
        detector.fit(flows, NAMES)
    with pytest.raises(DetectorError, match="feature name"):
        detector.fit(_normal_flows(10), ("only_one",))
    with pytest.raises(DetectorError, match="before fit"):
        detector.score(_normal_flows(3))
