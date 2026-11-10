from __future__ import annotations

import math

import numpy as np
import pytest

from ntad.detectors.base import DetectorError
from ntad.detectors.ecdf_tail import EcdfTailDetector
from ntad.registry import DETECTORS, Detector

# One feature with distinct values, one binary feature that is 1 in a single flow.
TRAIN = np.array([[1.0, 0.0], [2.0, 0.0], [3.0, 0.0], [4.0, 1.0]])
NAMES = ("size", "flag")


def fitted() -> EcdfTailDetector:
    detector = EcdfTailDetector()
    detector.fit(TRAIN, NAMES)
    return detector


def test_is_registered_and_satisfies_the_detector_interface() -> None:
    factory = DETECTORS.get("ecdf_tail")
    assert factory is EcdfTailDetector
    assert isinstance(factory(seed=1), Detector)


def test_surprise_matches_hand_counts() -> None:
    probes = np.array([[2.0, 0.0], [4.0, 1.0], [9.0, 0.5], [0.0, 2.0], [2.5, 0.0]])

    got = fitted().surprise(probes)

    # Smaller tail, counting the probe, over the 4 training flows plus the probe.
    tails = [
        [3 / 5, 4 / 5],  # 2 at or below 2; 3 at or below flag 0
        [2 / 5, 2 / 5],  # 1 at or above 4; 1 at or above flag 1
        [1 / 5, 2 / 5],  # nothing at or above 9; 1 at or above 0.5
        [1 / 5, 1 / 5],  # nothing at or below 0; nothing at or above 2
        [3 / 5, 4 / 5],  # 2 on either side of 2.5
    ]
    assert got == pytest.approx(-np.log(np.array(tails)), rel=1e-12)


def test_score_is_the_mean_surprise() -> None:
    probes = np.array([[2.0, 0.0], [9.0, 2.0]])
    scores = fitted().score(probes)
    assert scores.dtype == np.float64
    assert scores.tolist() == pytest.approx(
        [-(math.log(3 / 5) + math.log(4 / 5)) / 2, math.log(5)], rel=1e-12
    )


def test_constant_feature_costs_nothing_until_it_changes() -> None:
    detector = EcdfTailDetector()
    detector.fit(np.array([[7.0], [7.0], [7.0]]), ("always",))
    assert detector.score(np.array([[7.0], [8.0], [6.0]])).tolist() == pytest.approx(
        [0.0, math.log(4), math.log(4)]
    )


def test_unusual_in_one_feature_outranks_typical() -> None:
    rng = np.random.default_rng(0)
    detector = EcdfTailDetector()
    detector.fit(rng.normal([1.0, 500.0], [0.1, 20.0], size=(500, 2)), NAMES)
    typical, odd_one, odd_both = detector.score(
        np.array([[1.0, 500.0], [1.0, 9000.0], [30.0, 9000.0]])
    )
    assert typical < odd_one < odd_both


def test_same_training_data_in_another_order_gives_the_same_scores() -> None:
    probes = np.array([[2.5, 1.0], [0.0, 0.0]])
    shuffled = EcdfTailDetector(seed=99)
    shuffled.fit(TRAIN[::-1].copy(), NAMES)
    assert np.array_equal(shuffled.score(probes), fitted().score(probes))


def test_misuse_is_rejected() -> None:
    with pytest.raises(DetectorError, match="score called before fit"):
        EcdfTailDetector().score(TRAIN)
    with pytest.raises(DetectorError, match="fitted with 2"):
        fitted().score(np.array([[1.0]]))
    with pytest.raises(DetectorError, match="NaN or infinite"):
        fitted().score(np.array([[math.nan, 0.0]]))
    with pytest.raises(DetectorError, match="feature names"):
        EcdfTailDetector().fit(TRAIN, ("only_one",))
