"""Command-line interface."""

from __future__ import annotations

import argparse
import csv
import json
import sys
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from dataclasses import asdict
from pathlib import Path
from typing import TextIO

import ntad.detectors  # noqa: F401  registers the detectors
from ntad import __version__
from ntad.alerts import AlertError, write_alerts_jsonl
from ntad.capture import CaptureError
from ntad.contracts import Flow
from ntad.detectors.base import DetectorError
from ntad.evaluation.experiment import (
    DEFAULT_FALSE_POSITIVE_RATES,
    EvaluationError,
    evaluate_flows,
)
from ntad.evaluation.labels import (
    DATASETS,
    LabelError,
    dataset_label_rules,
    read_labels_csv,
    write_labels_csv,
)
from ntad.features import FEATURE_SETS, FeatureError, build_features, write_features_csv
from ntad.flows import FlowError, FlowExtractor, read_flows_csv, write_flows_csv
from ntad.integrity import IntegrityError, register_evidence, verify_evidence
from ntad.narrative import NarrativeError, incident_record, render_report
from ntad.pipeline import DEFAULT_ALERT_SHARE, PipelineError, detect, investigate
from ntad.registry import DETECTORS, RegistryError

# Everything a bad input file or argument can raise. Reported as one line, not a traceback.
_INPUT_ERRORS = (
    OSError,
    UnicodeError,
    csv.Error,
    IntegrityError,
    CaptureError,
    FlowError,
    FeatureError,
    LabelError,
    DetectorError,
    EvaluationError,
    AlertError,
    PipelineError,
    NarrativeError,
    RegistryError,
)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="ntad")
    parser.add_argument("--version", action="version", version=f"ntad {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)

    hash_cmd = commands.add_parser("hash", help="print name, size and SHA-256 of capture files")
    hash_cmd.add_argument("files", nargs="+", type=Path)

    flows_cmd = commands.add_parser("flows", help="extract flows from a capture to CSV")
    flows_cmd.add_argument("capture", type=Path)
    flows_cmd.add_argument("-o", "--output", type=Path, required=True)

    label_cmd = commands.add_parser("label", help="write a ground-truth label for each flow")
    label_cmd.add_argument("flows", type=Path, help="CSV written by the flows command")
    label_cmd.add_argument("--dataset", choices=DATASETS, required=True)
    label_cmd.add_argument("-o", "--output", type=Path, required=True)

    features_cmd = commands.add_parser("features", help="compute a feature row for each flow")
    features_cmd.add_argument("flows", type=Path, help="CSV written by the flows command")
    features_cmd.add_argument(
        "--set", dest="feature_set", choices=sorted(FEATURE_SETS), required=True
    )
    features_cmd.add_argument("-o", "--output", type=Path, required=True)

    evaluate_cmd = commands.add_parser(
        "evaluate", help="fit a detector on one capture's flows and score another's against labels"
    )
    evaluate_cmd.add_argument("--train-flows", type=Path, required=True, help="flows to fit on")
    evaluate_cmd.add_argument("--test-flows", type=Path, required=True)
    evaluate_cmd.add_argument("--test-labels", type=Path, required=True)
    evaluate_cmd.add_argument("--detector", choices=DETECTORS.names(), required=True)
    evaluate_cmd.add_argument(
        "--set", dest="feature_set", choices=sorted(FEATURE_SETS), required=True
    )
    evaluate_cmd.add_argument("--seeds", type=int, nargs="+", default=[1, 2, 3, 4, 5])
    evaluate_cmd.add_argument(
        "--fpr",
        type=float,
        nargs="+",
        default=list(DEFAULT_FALSE_POSITIVE_RATES),
        help="share of training flows allowed above the alert threshold",
    )
    evaluate_cmd.add_argument("-o", "--output", type=Path, required=True)

    alerts_cmd = commands.add_parser(
        "alerts", help="score a capture's flows and write those above the threshold"
    )
    alerts_cmd.add_argument("flows", type=Path, help="flows to score")
    alerts_cmd.add_argument("--train-flows", type=Path, required=True, help="flows to fit on")
    alerts_cmd.add_argument("--detector", choices=DETECTORS.names(), required=True)
    alerts_cmd.add_argument(
        "--set", dest="feature_set", choices=sorted(FEATURE_SETS), required=True
    )
    alerts_cmd.add_argument("--seed", type=int, default=1)
    alerts_cmd.add_argument(
        "--share",
        type=float,
        default=DEFAULT_ALERT_SHARE,
        help="share of training flows that would alert; sets the threshold",
    )
    alerts_cmd.add_argument("--limit", type=int, help="write only this many alerts, highest first")
    alerts_cmd.add_argument("-o", "--output", type=Path, required=True)

    investigate_cmd = commands.add_parser(
        "investigate", help="capture to flows, alerts, incidents and a case report"
    )
    investigate_cmd.add_argument("capture", type=Path)
    investigate_cmd.add_argument(
        "--baseline", type=Path, required=True, help="flows CSV of traffic taken as normal"
    )
    investigate_cmd.add_argument("--detector", choices=DETECTORS.names(), default="ecdf_tail")
    investigate_cmd.add_argument(
        "--set", dest="feature_set", choices=sorted(FEATURE_SETS), default="flow_context"
    )
    investigate_cmd.add_argument("--seed", type=int, default=1)
    investigate_cmd.add_argument("--share", type=float, default=DEFAULT_ALERT_SHARE)
    investigate_cmd.add_argument("-o", "--output", type=Path, required=True, help="case folder")

    commands.add_parser("detectors", help="list registered detectors")
    return parser


@contextmanager
def _replacing(output: Path) -> Iterator[TextIO]:
    """Write beside the target and rename, so a failed run leaves no half-written file."""
    partial = output.with_name(output.name + ".partial")
    # Exclusive, so an existing file of that name, which may be the input, is never touched.
    handle = partial.open("x", encoding="utf-8", newline="")
    try:
        with handle:
            yield handle
        partial.replace(output)
    except BaseException:
        partial.unlink(missing_ok=True)
        raise


def _extract_flows(capture: Path, output: Path) -> dict[str, object]:
    evidence = register_evidence(capture)
    if output.exists() and output.samefile(capture):
        raise IntegrityError(f"refusing to write the output over the capture: {output}")
    extractor = FlowExtractor(evidence)
    with _replacing(output) as out:
        write_flows_csv(extractor.flows(capture), out)
        verify_evidence(capture, evidence)
    stats = asdict(extractor.stats)
    stats["skipped"] = dict(sorted(extractor.stats.skipped.items()))
    return {"evidence": asdict(evidence), "output": str(output), **stats}


def _label_flows(flows: Path, dataset: str, output: Path) -> dict[str, object]:
    rules = dataset_label_rules(dataset)
    if output.exists() and output.samefile(flows):
        raise LabelError(f"refusing to write the labels over the flows: {output}")
    with flows.open(encoding="utf-8", newline="") as source, _replacing(output) as out:
        counts = write_labels_csv(read_flows_csv(source), rules, out)
    return {"output": str(output), "flows": counts.total(), "labels": dict(sorted(counts.items()))}


def _compute_features(flows: Path, feature_set: str, output: Path) -> dict[str, object]:
    if output.exists() and output.samefile(flows):
        raise FeatureError(f"refusing to write the features over the flows: {output}")
    with flows.open(encoding="utf-8", newline="") as source:
        table = build_features(list(read_flows_csv(source)), feature_set)
    with _replacing(output) as out:
        write_features_csv(table, out)
    return {"output": str(output), "flows": len(table.flow_ids), "features": list(table.names)}


def _read_flows(path: Path) -> list[Flow]:
    with path.open(encoding="utf-8", newline="") as source:
        return list(read_flows_csv(source))


def _evaluate(args: argparse.Namespace) -> dict[str, object]:
    output: Path = args.output
    for source in (args.train_flows, args.test_flows, args.test_labels):
        if output.exists() and output.samefile(source):
            raise EvaluationError(f"refusing to write the report over an input: {output}")
    with args.test_labels.open(encoding="utf-8", newline="") as source:
        labels = {
            flow_id: (label, attempted) for flow_id, label, attempted in read_labels_csv(source)
        }
    report = evaluate_flows(
        _read_flows(args.train_flows),
        _read_flows(args.test_flows),
        labels,
        detector=args.detector,
        feature_set=args.feature_set,
        seeds=args.seeds,
        false_positive_rates=args.fpr,
    )
    with _replacing(output) as out:
        out.write(json.dumps(report, indent=2, sort_keys=True) + "\n")
    return report


def _write_alerts(args: argparse.Namespace) -> dict[str, object]:
    output: Path = args.output
    for source in (args.flows, args.train_flows):
        if output.exists() and output.samefile(source):
            raise AlertError(f"refusing to write the alerts over an input: {output}")
    if args.limit is not None and args.limit < 1:
        raise AlertError(f"--limit must be at least 1, got {args.limit}")
    run = detect(
        _read_flows(args.train_flows),
        _read_flows(args.flows),
        detector=args.detector,
        feature_set=args.feature_set,
        seed=args.seed,
        alert_share=args.share,
    )
    written = run.alerts[: args.limit]
    with _replacing(output) as out:
        write_alerts_jsonl(written, out)
    return {
        "run_id": run.run_id,
        "settings": run.settings,
        "threshold": run.threshold,
        "flows": run.flows,
        "alerts": len(run.alerts),
        "written": len(written),
        "output": str(output),
    }


def _investigate(args: argparse.Namespace) -> dict[str, object]:
    folder: Path = args.output
    found = investigate(
        args.capture,
        _read_flows(args.baseline),
        detector=args.detector,
        feature_set=args.feature_set,
        seed=args.seed,
        alert_share=args.share,
    )
    folder.mkdir(parents=True, exist_ok=True)
    incidents = [incident_record(incident) for incident in found.case.incidents]
    with _replacing(folder / "flows.csv") as out:
        write_flows_csv(found.flows, out)
    with _replacing(folder / "alerts.jsonl") as out:
        write_alerts_jsonl(found.run.alerts, out)
    with _replacing(folder / "incidents.json") as out:
        out.write(json.dumps(incidents, indent=2) + "\n")
    with _replacing(folder / "report.md") as out:
        out.write(render_report(found.case))
    return {
        "evidence": asdict(found.evidence),
        "run_id": found.run.run_id,
        "packets": found.capture.packets,
        "flows": found.run.flows,
        "alerts": len(found.run.alerts),
        "incidents": len(incidents),
        "report": str(folder / "report.md"),
    }


def main(argv: Sequence[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    if args.command == "hash":
        try:
            records = [asdict(register_evidence(path)) for path in args.files]
        except _INPUT_ERRORS as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 1
        print(json.dumps(records, indent=2, sort_keys=True))
    elif args.command == "flows":
        try:
            summary = _extract_flows(args.capture, args.output)
        except _INPUT_ERRORS as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 1
        print(json.dumps(summary, indent=2, sort_keys=True))
    elif args.command == "label":
        try:
            summary = _label_flows(args.flows, args.dataset, args.output)
        except _INPUT_ERRORS as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 1
        print(json.dumps(summary, indent=2, sort_keys=True))
    elif args.command == "features":
        try:
            summary = _compute_features(args.flows, args.feature_set, args.output)
        except _INPUT_ERRORS as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 1
        print(json.dumps(summary, indent=2, sort_keys=True))
    elif args.command == "evaluate":
        try:
            report = _evaluate(args)
        except _INPUT_ERRORS as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 1
        print(json.dumps(report["metrics"], indent=2, sort_keys=True))
    elif args.command == "alerts":
        try:
            summary = _write_alerts(args)
        except _INPUT_ERRORS as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 1
        print(json.dumps(summary, indent=2, sort_keys=True))
    elif args.command == "investigate":
        try:
            summary = _investigate(args)
        except _INPUT_ERRORS as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 1
        print(json.dumps(summary, indent=2, sort_keys=True))
    else:
        for name in DETECTORS.names():
            print(name)
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
