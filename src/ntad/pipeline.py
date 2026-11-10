"""Flows to alerts in one call: features, fit, score, threshold, reasons."""

from __future__ import annotations

import json
import platform
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

import numpy as np
import sklearn

from ntad import __version__
from ntad.alerts import RaisedAlert, raise_alerts, score_threshold
from ntad.contracts import EvidenceFile, Flow
from ntad.detectors.base import check_seed
from ntad.features import FeatureTable, build_features
from ntad.flows import CaptureStats, FlowExtractor, evidence_hashes
from ntad.integrity import register_evidence, sha256_bytes, verify_evidence
from ntad.narrative import DEFAULT_MERGE_GAP_S, Case, group_incidents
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


def _input(flows: Sequence[Flow], table: FeatureTable) -> dict[str, object]:
    # The feature values stand for the flows: whatever changes a score changes them.
    content = "\n".join(table.flow_ids).encode("ascii") + table.matrix.tobytes()
    return {
        "evidence_sha256": evidence_hashes(flows),
        "flows": len(flows),
        "features_sha256": sha256_bytes(content),
    }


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
    check_seed(seed)
    factory = DETECTORS.get(detector)
    train = build_features(train_flows, feature_set)
    scored = build_features(flows, feature_set)
    settings: dict[str, object] = {
        "versions": {
            "ntad": __version__,
            "python": platform.python_version(),
            "numpy": np.__version__,
            "scikit-learn": sklearn.__version__,
        },
        "detector": detector,
        "feature_set": feature_set,
        "seed": seed,
        "alert_share": alert_share,
        "reasons": reasons,
        "train": _input(train_flows, train),
        "scored": _input(flows, scored),
    }
    # The same settings on the same flows always give the same ID.
    run_id = sha256_bytes(json.dumps(settings, sort_keys=True).encode("utf-8"))[:16]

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


@dataclass(frozen=True, slots=True)
class Investigation:
    evidence: EvidenceFile
    capture: CaptureStats
    flows: list[Flow]
    run: DetectionRun
    case: Case


def investigate(
    capture: Path,
    baseline_flows: Sequence[Flow],
    *,
    detector: str,
    feature_set: str,
    seed: int,
    alert_share: float = DEFAULT_ALERT_SHARE,
    merge_gap_s: float = DEFAULT_MERGE_GAP_S,
) -> Investigation:
    """Capture to case: flows, alerts against the baseline, incidents.

    The capture is hashed before it is read and checked again afterwards.
    """
    evidence = register_evidence(capture)
    extractor = FlowExtractor(evidence)
    flows = list(extractor.flows(capture))
    verify_evidence(capture, evidence)
    if not flows:
        raise PipelineError(f"no flows in {capture.name}: nothing to examine")
    run = detect(
        baseline_flows,
        flows,
        detector=detector,
        feature_set=feature_set,
        seed=seed,
        alert_share=alert_share,
    )
    case = Case(
        run_id=run.run_id,
        settings=run.settings,
        threshold=run.threshold,
        flows=run.flows,
        alerts=len(run.alerts),
        ts_first_ns=min(flow.ts_start_ns for flow in flows),
        ts_last_ns=max(flow.ts_end_ns for flow in flows),
        merge_gap_s=merge_gap_s,
        incidents=group_incidents(run.alerts, run.run_id, merge_gap_s),
    )
    return Investigation(evidence, extractor.stats, flows, run, case)
