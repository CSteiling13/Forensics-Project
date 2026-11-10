from __future__ import annotations

import numpy as np
import pytest

from ntad.detectors.base import DetectorError, check_feature_matrix, check_feature_names


def test_valid_matrix_passes() -> None:
    check_feature_matrix(np.ones((3, 2)))
    check_feature_matrix(np.ones((3, 2)), expected_columns=2)
    check_feature_matrix(np.ones((1, 1)))


def test_integer_matrix_passes() -> None:
    check_feature_matrix(np.ones((3, 2), dtype=np.int64))


@pytest.mark.parametrize("shape", [(4,), (2, 2, 2)])
def test_matrix_must_be_two_dimensional(shape: tuple[int, ...]) -> None:
    with pytest.raises(DetectorError, match="2-D"):
        check_feature_matrix(np.ones(shape))


@pytest.mark.parametrize("shape", [(0, 3), (3, 0)])
def test_matrix_must_not_be_empty(shape: tuple[int, int]) -> None:
    with pytest.raises(DetectorError, match="must not be empty"):
        check_feature_matrix(np.ones(shape))


def test_column_count_must_match_the_fit() -> None:
    with pytest.raises(DetectorError, match="2 columns but the detector was fitted with 5"):
        check_feature_matrix(np.ones((3, 2)), expected_columns=5)


@pytest.mark.parametrize("bad", [np.nan, np.inf, -np.inf])
def test_non_finite_values_are_rejected_with_the_first_bad_row(bad: float) -> None:
    features = np.ones((5, 2))
    features[2, 0] = bad
    features[4, 1] = bad
    with pytest.raises(DetectorError, match="2 rows, first at row 2"):
        check_feature_matrix(features)


def test_names_must_match_columns() -> None:
    check_feature_names(np.ones((3, 2)), ["a", "b"])
    with pytest.raises(DetectorError, match="3 feature names for 2 columns"):
        check_feature_names(np.ones((3, 2)), ["a", "b", "c"])


def test_names_must_be_unique() -> None:
    with pytest.raises(DetectorError, match="unique"):
        check_feature_names(np.ones((3, 2)), ["a", "a"])
