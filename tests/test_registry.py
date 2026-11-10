from __future__ import annotations

from collections.abc import Sequence

import numpy as np
import pytest

from ntad.registry import DETECTORS, Detector, FeatureMatrix, Registry, RegistryError, Scores


class _RowSum:
    """Minimal detector used to check the protocol."""

    def fit(self, features: FeatureMatrix, feature_names: Sequence[str]) -> None:
        self.names = tuple(feature_names)

    def score(self, features: FeatureMatrix) -> Scores:
        return np.asarray(features.sum(axis=1), dtype=np.float64)


def test_register_and_get_round_trip() -> None:
    registry: Registry[int] = Registry("thing")
    registry.register("one")(1)
    assert registry.get("one") == 1


def test_register_works_as_a_class_decorator() -> None:
    registry: Registry[type] = Registry("thing")

    @registry.register("row_sum")
    class Local:
        pass

    assert registry.get("row_sum") is Local


def test_duplicate_name_is_rejected_and_original_kept() -> None:
    registry: Registry[int] = Registry("thing")
    registry.register("one")(1)
    with pytest.raises(RegistryError, match="already registered"):
        registry.register("one")(2)
    assert registry.get("one") == 1


@pytest.mark.parametrize("name", ["", "Upper", "has space", "dash-ed", "dot.ted"])
def test_malformed_names_are_rejected(name: str) -> None:
    with pytest.raises(RegistryError, match="lowercase"):
        Registry[int]("thing").register(name)


def test_unknown_name_lists_what_is_available() -> None:
    registry: Registry[int] = Registry("thing")
    registry.register("b_two")(2)
    registry.register("a_one")(1)
    with pytest.raises(RegistryError, match=r"unknown thing 'c'. Available: a_one, b_two"):
        registry.get("c")


def test_unknown_name_in_empty_registry_says_none() -> None:
    with pytest.raises(RegistryError, match="Available: none"):
        Registry[int]("thing").get("x")


def test_names_are_sorted() -> None:
    registry: Registry[int] = Registry("thing")
    registry.register("b")(2)
    registry.register("a")(1)
    assert registry.names() == ("a", "b")


def test_detector_protocol_is_satisfied_by_fit_and_score() -> None:
    detector = _RowSum()
    assert isinstance(detector, Detector)
    features = np.array([[1.0, 2.0], [3.0, 4.0]])
    detector.fit(features, ["a", "b"])
    assert detector.score(features).tolist() == [3.0, 7.0]


def test_object_without_score_is_not_a_detector() -> None:
    class FitOnly:
        def fit(self, features: FeatureMatrix, feature_names: Sequence[str]) -> None: ...

    assert not isinstance(FitOnly(), Detector)


def test_no_detectors_are_registered_yet() -> None:
    # Update this when the first detector lands in ntad.detectors.
    assert DETECTORS.names() == ()
