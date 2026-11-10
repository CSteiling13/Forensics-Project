"""Input checks shared by all detectors."""

from __future__ import annotations

from collections.abc import Sequence

import numpy as np

from ntad.registry import FeatureMatrix


class DetectorError(ValueError):
    pass


def check_feature_matrix(features: FeatureMatrix, expected_columns: int | None = None) -> None:
    if features.ndim != 2:
        raise DetectorError(f"features must be 2-D (flows x features), got {features.ndim}-D")
    rows, columns = features.shape
    if rows == 0 or columns == 0:
        raise DetectorError(f"features must not be empty, got shape {rows}x{columns}")
    if expected_columns is not None and columns != expected_columns:
        raise DetectorError(
            f"features have {columns} columns but the detector was fitted with {expected_columns}"
        )
    finite_rows = np.isfinite(features).all(axis=1)
    if not finite_rows.all():
        bad = np.flatnonzero(~finite_rows)
        raise DetectorError(
            f"features contain NaN or infinite values in {bad.size} rows, first at row {bad[0]}"
        )


def check_seed(seed: int) -> None:
    # The range NumPy and scikit-learn accept for an integer seed.
    if not 0 <= seed < 2**32:
        raise DetectorError(f"seed must be between 0 and 4294967295, got {seed}")


def check_feature_names(features: FeatureMatrix, feature_names: Sequence[str]) -> None:
    if len(feature_names) != features.shape[1]:
        raise DetectorError(
            f"got {len(feature_names)} feature names for {features.shape[1]} columns"
        )
    if len(set(feature_names)) != len(feature_names):
        raise DetectorError("feature names must be unique")
