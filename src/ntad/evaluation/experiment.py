"""Fit a detector on one set of flows and measure its scores on labelled flows.

The detector sees the training flows only. An alert threshold is a quantile of the
training scores, so the test flows have no say in it. Flows labelled as attempted attacks
are neither benign nor attack: they are counted apart and left out of every other number.

The threshold is set on the flows the detector was fitted on, which flatters it when
there are few of them. Fit on a full capture.
"""

from __future__ import annotations

import math
import statistics
from collections.abc import Mapping, Sequence
from typing import Any

import numpy as np
from numpy.typing import NDArray
from sklearn.metrics import average_precision_score, roc_auc_score

from ntad.contracts import Flow
from ntad.evaluation.labels import BENIGN
from ntad.features import build_features
from ntad.registry import DETECTORS, Scores

DEFAULT_FALSE_POSITIVE_RATES = (0.01, 0.001)

_Mask = NDArray[np.bool_]


class EvaluationError(ValueError):
    pass


def _rate(hits: _Mask) -> float | None:
    return float(hits.mean()) if hits.size else None


def _roc_auc(scores: Scores, positive: _Mask, negative: _Mask) -> float | None:
    if not positive.any() or not negative.any():
        return None
    keep = positive | negative
    return float(roc_auc_score(positive[keep], scores[keep]))


def score_metrics(
    train_scores: Scores,
    test_scores: Scores,
    labels: Sequence[str],
    attempted: Sequence[bool],
    false_positive_rates: Sequence[float] = DEFAULT_FALSE_POSITIVE_RATES,
) -> dict[str, Any]:
    """Metrics for one fitted detector. A value is None where it is undefined."""
    if not train_scores.size or not np.isfinite(train_scores).all():
        raise EvaluationError("training scores must be finite and not empty")
    if not len(labels) == len(attempted) == test_scores.size:
        raise EvaluationError("test scores, labels and attempted flags differ in length")
    ranked = np.sort(train_scores)
    label = np.asarray(labels)
    tried = np.asarray(attempted, dtype=np.bool_)
    benign = (label == BENIGN) & ~tried
    attack = (label != BENIGN) & ~tried
    kinds = sorted(set(label[attack].tolist()))
    judged = benign | attack

    metrics: dict[str, Any] = {
        "average_precision": (
            float(average_precision_score(attack[judged], test_scores[judged]))
            if attack.any() and benign.any()
            else None
        ),
        "roc_auc": _roc_auc(test_scores, attack, benign),
        "roc_auc_by_label": {
            kind: _roc_auc(test_scores, attack & (label == kind), benign) for kind in kinds
        },
        "at_false_positive_rate": {},
    }
    for target in false_positive_rates:
        # The lowest threshold that at most this share of training scores exceed.
        threshold = float(ranked[ranked.size - 1 - math.floor(ranked.size * target)])
        alert = test_scores > threshold
        true_alerts = int((alert & attack).sum())
        judged_alerts = int((alert & judged).sum())
        metrics["at_false_positive_rate"][repr(target)] = {
            "threshold": threshold,
            "benign_alert_rate": _rate(alert[benign]),
            "recall": _rate(alert[attack]),
            "precision": true_alerts / judged_alerts if judged_alerts else None,
            "attempted_alert_rate": _rate(alert[tried]),
            "recall_by_label": {kind: _rate(alert[attack & (label == kind)]) for kind in kinds},
        }
    return metrics


def _across_seeds(runs: Sequence[Any]) -> Any:
    first = runs[0]
    if isinstance(first, dict):
        return {key: _across_seeds([run[key] for run in runs]) for key in first}
    if any(run is None for run in runs):
        return None
    # The statistics module is exact here: equal runs give that value and a spread of 0.
    spread = statistics.stdev(runs) if len(runs) > 1 else None
    return {"mean": statistics.mean(runs), "std": spread}


def _evidence(flows: Sequence[Flow]) -> list[str]:
    return sorted({flow.evidence_sha256 for flow in flows})


def evaluate_flows(
    train_flows: Sequence[Flow],
    test_flows: Sequence[Flow],
    test_labels: Mapping[str, tuple[str, int | None]],
    *,
    detector: str,
    feature_set: str,
    seeds: Sequence[int],
    false_positive_rates: Sequence[float] = DEFAULT_FALSE_POSITIVE_RATES,
) -> dict[str, Any]:
    """Report for one detector and feature set, averaged over seeds."""
    if not seeds or len(set(seeds)) != len(seeds):
        raise EvaluationError("seeds must be a non-empty list without repeats")
    if not all(0 <= seed < 2**32 for seed in seeds):
        raise EvaluationError("seeds must be between 0 and 4294967295")
    if not all(math.isfinite(rate) and 0 < rate < 1 for rate in false_positive_rates):
        raise EvaluationError("false positive rates must be between 0 and 1")
    if len(set(false_positive_rates)) != len(false_positive_rates):
        raise EvaluationError("false positive rates must not repeat")
    if not train_flows or not test_flows:
        raise EvaluationError("training and test flows must not be empty")
    missing = sum(flow.flow_id not in test_labels for flow in test_flows)
    if missing:
        raise EvaluationError(f"{missing} test flows have no label: wrong labels file?")
    factory = DETECTORS.get(detector)

    train = build_features(train_flows, feature_set)
    test = build_features(test_flows, feature_set)
    found = [test_labels[flow_id] for flow_id in test.flow_ids]
    labels = [label for label, _ in found]
    attempted = [category is not None for _, category in found]

    runs = []
    for seed in seeds:
        model = factory(seed=seed)
        model.fit(train.matrix, train.names)
        runs.append(
            score_metrics(
                model.score(train.matrix),
                model.score(test.matrix),
                labels,
                attempted,
                false_positive_rates,
            )
        )

    by_label: dict[str, dict[str, int]] = {}
    for label, tried in zip(labels, attempted, strict=True):
        counts = by_label.setdefault(label, {"flows": 0, "attempted": 0})
        counts["attempted" if tried else "flows"] += 1
    return {
        "detector": detector,
        "feature_set": feature_set,
        "features": list(train.names),
        "seeds": list(seeds),
        "train": {"flows": len(train_flows), "evidence_sha256": _evidence(train_flows)},
        "test": {
            "flows": len(test_flows),
            "evidence_sha256": _evidence(test_flows),
            "by_label": dict(sorted(by_label.items())),
        },
        "metrics": _across_seeds(runs),
    }
