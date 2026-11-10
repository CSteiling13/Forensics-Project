"""Command-line interface."""

from __future__ import annotations

import argparse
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
from ntad.evaluation.labels import DATASETS, LabelError, dataset_label_rules, write_labels_csv
from ntad.features import FEATURE_SETS, FeatureError, build_features, write_features_csv
from ntad.flows import FlowError, FlowExtractor, read_flows_csv, write_flows_csv
from ntad.integrity import IntegrityError, register_evidence, verify_evidence
from ntad.registry import DETECTORS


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
    except BaseException:
        partial.unlink(missing_ok=True)
        raise
    partial.replace(output)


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


def main(argv: Sequence[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    if args.command == "hash":
        try:
            records = [asdict(register_evidence(path)) for path in args.files]
        except IntegrityError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 1
        print(json.dumps(records, indent=2, sort_keys=True))
    elif args.command == "flows":
        try:
            summary = _extract_flows(args.capture, args.output)
        except (OSError, IntegrityError, CaptureError, FlowError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 1
        print(json.dumps(summary, indent=2, sort_keys=True))
    elif args.command == "label":
        try:
            summary = _label_flows(args.flows, args.dataset, args.output)
        except (OSError, FlowError, LabelError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 1
        print(json.dumps(summary, indent=2, sort_keys=True))
    elif args.command == "features":
        try:
            summary = _compute_features(args.flows, args.feature_set, args.output)
        except (OSError, FlowError, FeatureError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 1
        print(json.dumps(summary, indent=2, sort_keys=True))
    else:
        for name in DETECTORS.names():
            print(name)
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
