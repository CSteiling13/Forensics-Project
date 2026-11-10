"""Flows to alerts in one call: features, fit, score, threshold, reasons."""

from __future__ import annotations

import json
from collections.abc import Sequence
from dataclasses import dataclass

from ntad import __version__
from ntad.alerts import RaisedAlert, raise_alerts, score_threshold
from ntad.contracts import Flow
from ntad.features import build_features
from ntad.integrity import sha256_text
from ntad.registry import DETECTORS

DEFAULT_ALERT_SHARE = 0.01


class PipelineError(ValueError):
    pass


@dataclass(frozen=True, slots=True)
class DetectionRun:
    run_id: str
    settings: dict[str, object]  # everything the run ID is derived from
    threshold: float
    flows: int
    alerts: list[RaisedAlert]


def _evidence(flows: Sequence[Flow]) -> list[str]:
    return sorted({flow.evidence_sha256 for flow in flows})


def detect(
    train_flows: Sequence[Flow],
    flows: Sequence[Flow],
    *,
    detector: str,
    feature_set: str,
    seed: int,
    alert_share: float = DEFAULT_ALERT_SHARE,
    reasons: int = 3,
) -> DetectionRun:
    """Fit on the training flows, then alert on the flows scoring above their threshold.

    The threshold is the score that `alert_share` of the training flows exceed.
    """
    if not train_flows or not flows:
        raise PipelineError("training flows and flows to score must not be empty")
    if not 0 <= seed < 2**32:
        raise PipelineError("seed must be between 0 and 4294967295")
    factory = DETECTORS.get(detector)
    settings: dict[str, object] = {
        "ntad_version": __version__,
        "detector": detector,
        "feature_set": feature_set,
        "seed": seed,
        "alert_share": alert_share,
        "reasons": reasons,
        "train_evidence_sha256": _evidence(train_flows),
        "evidence_sha256": _evidence(flows),
    }
    # The same settings on the same evidence always give the same ID.
    run_id = sha256_text(json.dumps(settings, sort_keys=True))[:16]

    train = build_features(train_flows, feature_set)
    scored = build_features(flows, feature_set)
    model = factory(seed=seed)
    model.fit(train.matrix, train.names)
    threshold = score_threshold(model.score(train.matrix), alert_share)
    alerts = raise_alerts(
        flows,
        model.score(scored.matrix),
        threshold,
        train=train.matrix,
        names=train.names,
        features=scored.matrix,
        run_id=run_id,
        method=detector,
        reasons=reasons,
    )
    return DetectionRun(run_id, settings, threshold, len(flows), alerts)
