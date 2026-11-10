"""Isolation Forest detector (Liu, Ting and Zhou, 2008)."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Literal

import numpy as np
from sklearn.ensemble import IsolationForest

from ntad.detectors.base import DetectorError, check_feature_matrix, check_feature_names
from ntad.registry import DETECTORS, FeatureMatrix, Scores


@DETECTORS.register("isolation_forest")
class IsolationForestDetector:
    def __init__(
        self,
        *,
        seed: int,
        n_estimators: int = 100,
        max_samples: int | float | Literal["auto"] = "auto",
    ) -> None:
        if n_estimators < 1:
            raise DetectorError(f"n_estimators must be at least 1, got {n_estimators}")
        self.seed = seed
        self.n_estimators = n_estimators
        self.max_samples = max_samples
        self.feature_names: tuple[str, ...] = ()
        self._model: IsolationForest | None = None

    def fit(self, features: FeatureMatrix, feature_names: Sequence[str]) -> None:
        check_feature_matrix(features)
        check_feature_names(features, feature_names)
        # contamination is left at its default: it only sets the cut-off used by
        # predict(), and we threshold scores ourselves.
        model = IsolationForest(
            n_estimators=self.n_estimators,
            max_samples=self.max_samples,
            random_state=self.seed,
        )
        model.fit(features)
        self._model = model
        self.feature_names = tuple(feature_names)

    def score(self, features: FeatureMatrix) -> Scores:
        """Anomaly score from the paper, in (0, 1]. Higher is more anomalous."""
        if self._model is None:
            raise DetectorError("score called before fit")
        check_feature_matrix(features, expected_columns=len(self.feature_names))
        # score_samples returns the negated paper score.
        return np.asarray(-self._model.score_samples(features), dtype=np.float64)
