"""Scores to alerts: the threshold, the reasons, and a filter that finds the packets."""

from __future__ import annotations

import ipaddress
import json
import math
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import TextIO

import numpy as np

from ntad.capture import SCTP, TCP, UDP
from ntad.contracts import Alert, Flow
from ntad.detectors.ecdf_tail import EcdfTailDetector
from ntad.registry import FeatureMatrix, Scores

_NS_PER_S = 10**9
_PORT_FIELDS = {TCP: "tcp", UDP: "udp", SCTP: "sctp"}


class AlertError(ValueError):
    pass


def score_threshold(train_scores: Scores, share: float) -> float:
    """The lowest threshold that at most this share of training scores exceed."""
    if not train_scores.size or not np.isfinite(train_scores).all():
        raise AlertError("training scores must be finite and not empty")
    if not (math.isfinite(share) and 0 < share < 1):
        raise AlertError(
            f"the share of training flows to alert on must be between 0 and 1: {share}"
        )
    ranked = np.sort(train_scores)
    return float(ranked[ranked.size - 1 - math.floor(ranked.size * share)])


def _seconds(ts_ns: int) -> str:
    return f"{ts_ns // _NS_PER_S}.{ts_ns % _NS_PER_S:09d}"


def display_filter(flow: Flow) -> str:
    """Wireshark display filter for the flow's packets, both directions, within its times."""
    key = flow.key
    v6 = ipaddress.ip_address(key.src_ip).version == 6
    ip = "ipv6" if v6 else "ip"
    ports = _PORT_FIELDS.get(key.proto)

    def one_way(src: str, sport: int, dst: str, dport: int) -> str:
        ends = f"{ip}.src == {src} && {ip}.dst == {dst}"
        if ports is None:
            return ends
        return f"{ends} && {ports}.srcport == {sport} && {ports}.dstport == {dport}"

    forward = one_way(key.src_ip, key.src_port, key.dst_ip, key.dst_port)
    backward = one_way(key.dst_ip, key.dst_port, key.src_ip, key.src_port)
    if ports is not None:
        protocol = ""
    elif v6:
        protocol = f" && ipv6.nxt == {key.proto}"
    else:
        protocol = f" && ip.proto == {key.proto}"
    return (
        f"(({forward}) || ({backward})){protocol}"
        f" && frame.time_epoch >= {_seconds(flow.ts_start_ns)}"
        f" && frame.time_epoch <= {_seconds(flow.ts_end_ns)}"
    )


@dataclass(frozen=True, slots=True)
class Reason:
    feature: str
    value: float
    # Share of training flows whose value was at least this far into the same tail.
    training_share: float


@dataclass(frozen=True, slots=True)
class RaisedAlert:
    alert: Alert
    flow: Flow
    reasons: tuple[Reason, ...]


def unusual_features(
    train: FeatureMatrix, names: Sequence[str], rows: FeatureMatrix, count: int
) -> list[tuple[Reason, ...]]:
    """Per row, the features furthest into the tails of the training data, rarest first.

    This describes the flow, whatever detector scored it. It is not a trace of that
    detector's own reasoning.
    """
    if count < 1:
        raise AlertError(f"at least one reason is needed, got {count}")
    if not rows.shape[0]:
        return []
    tails = EcdfTailDetector()
    tails.fit(train, names)
    surprise = tails.surprise(rows)
    # Stable sort, so equally rare features keep their column order.
    rarest = np.argsort(-surprise, axis=1, kind="stable")[:, :count]
    return [
        tuple(
            Reason(names[column], float(row[column]), float(math.exp(-row_surprise[column])))
            for column in columns
        )
        for row, row_surprise, columns in zip(rows, surprise, rarest.tolist(), strict=True)
    ]


def raise_alerts(
    flows: Sequence[Flow],
    scores: Scores,
    threshold: float,
    *,
    train: FeatureMatrix,
    names: Sequence[str],
    features: FeatureMatrix,
    run_id: str,
    method: str,
    reasons: int = 3,
) -> list[RaisedAlert]:
    """Flows scoring above the threshold, most anomalous first.

    Rank counts every flow of the run, so rank 1 is its highest score. Equal scores are
    ordered by flow ID.
    """
    if not len(flows) == scores.size == features.shape[0]:
        raise AlertError("flows, scores and feature rows differ in number")
    order = sorted(range(len(flows)), key=lambda i: (-scores[i], flows[i].flow_id))
    flagged = [i for i in order if scores[i] > threshold]
    explained = unusual_features(train, names, features[flagged], reasons)
    raised = []
    for rank, (index, why) in enumerate(zip(flagged, explained, strict=True), start=1):
        flow = flows[index]
        alert = Alert(
            flow_id=flow.flow_id,
            evidence_sha256=flow.evidence_sha256,
            run_id=run_id,
            method=method,
            score=float(scores[index]),
            rank=rank,
            top_features=tuple(reason.feature for reason in why),
            display_filter=display_filter(flow),
        )
        raised.append(RaisedAlert(alert, flow, why))
    return raised


def _utc(ts_ns: int) -> str:
    whole = datetime.fromtimestamp(ts_ns // _NS_PER_S, tz=UTC)
    return f"{whole:%Y-%m-%dT%H:%M:%S}.{ts_ns % _NS_PER_S:09d}Z"


def write_alerts_jsonl(raised: Sequence[RaisedAlert], out: TextIO) -> None:
    """One JSON object per line, in the order given."""
    for item in raised:
        alert, flow, key = item.alert, item.flow, item.flow.key
        record = {
            "rank": alert.rank,
            "score": alert.score,
            "method": alert.method,
            "run_id": alert.run_id,
            "flow_id": alert.flow_id,
            "evidence_sha256": alert.evidence_sha256,
            "src_ip": key.src_ip,
            "src_port": key.src_port,
            "dst_ip": key.dst_ip,
            "dst_port": key.dst_port,
            "proto": key.proto,
            "start_utc": _utc(flow.ts_start_ns),
            "end_utc": _utc(flow.ts_end_ns),
            "ts_start_ns": flow.ts_start_ns,
            "ts_end_ns": flow.ts_end_ns,
            "packets": flow.packets,
            "bytes": flow.fwd.bytes + flow.bwd.bytes,
            "reasons": [
                {
                    "feature": reason.feature,
                    "value": reason.value,
                    "training_share": reason.training_share,
                }
                for reason in item.reasons
            ],
            "display_filter": alert.display_filter,
        }
        out.write(json.dumps(record) + "\n")
