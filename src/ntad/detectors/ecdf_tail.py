"""Baseline detector: how far into the tails of the training data a flow lies.

Each feature is judged on its own against the empirical distribution of the training
flows, and the per-feature results are averaged. ECOD (Li et al., 2022) also scores by
per-feature empirical tail probabilities; it sums them and chooses the tail differently.

Features are treated as independent, so a group of correlated features counts several
times, and one extreme feature among many ordinary ones is diluted by the average.
"""

from __future__ import annotations

from collections.abc import Sequence

import numpy as np
from numpy.typing import NDArray

from ntad.detectors.base import DetectorError, check_feature_matrix, check_feature_names
from ntad.registry import DETECTORS, FeatureMatrix, Scores


@DETECTORS.register("ecdf_tail")
class EcdfTailDetector:
    def __init__(self, *, seed: int = 0) -> None:
        # Nothing here is random. The seed is accepted so every detector is built the same way.
        self.seed = seed
        self.feature_names: tuple[str, ...] = ()
        self._sorted_columns: NDArray[np.float64] | None = None

    def fit(self, features: FeatureMatrix, feature_names: Sequence[str]) -> None:
        check_feature_matrix(features)
        check_feature_names(features, feature_names)
        self._sorted_columns = np.sort(features, axis=0)
        self.feature_names = tuple(feature_names)

    def surprise(self, features: FeatureMatrix) -> FeatureMatrix:
        """Per flow and feature, -ln of the share of training flows at least as extreme.

        The share is the smaller of the two tails, counting the flow itself, so a value
        never seen in training gets ln(n + 1) and not infinity.
        """
        if self._sorted_columns is None:
            raise DetectorError("score called before fit")
        check_feature_matrix(features, expected_columns=len(self.feature_names))
        train = self._sorted_columns
        rows = train.shape[0]
        out = np.empty(features.shape, dtype=np.float64)
        for column in range(features.shape[1]):
            values = features[:, column]
            at_or_below = np.searchsorted(train[:, column], values, side="right")
            at_or_above = rows - np.searchsorted(train[:, column], values, side="left")
            tail = (np.minimum(at_or_below, at_or_above) + 1) / (rows + 1)
            out[:, column] = -np.log(tail)
        return out

    def score(self, features: FeatureMatrix) -> Scores:
        """Mean surprise over features. Higher is rarer."""
        return np.asarray(self.surprise(features).mean(axis=1), dtype=np.float64)
