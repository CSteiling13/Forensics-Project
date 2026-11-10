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
from ntad.registry import DETECTORS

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
    else:
        for name in DETECTORS.names():
            print(name)
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
