"""Command-line interface."""

from __future__ import annotations

import argparse
import csv
import json
import sys
import time
from collections.abc import Callable, Iterator, Sequence
from contextlib import ExitStack, contextmanager
from dataclasses import asdict
from pathlib import Path
from typing import TextIO

import ntad.detectors  # noqa: F401  registers the detectors
from ntad import __version__
from ntad.alerts import AlertError, utc_text, write_alerts_jsonl
from ntad.capture import CaptureError
from ntad.contracts import Flow
from ntad.detectors.base import DetectorError
from ntad.evaluation.experiment import (
    DEFAULT_ALERT_SHARES,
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
from ntad.features import (
    FEATURE_SETS,
    FeatureError,
    build_features,
    describe_features,
    write_features_csv,
)
from ntad.flows import FlowError, FlowExtractor, read_flows_csv, write_flows_csv
from ntad.integrity import IntegrityError, register_evidence, verify_evidence
from ntad.manifest import manifest_record
from ntad.narrative import incident_record, render_html, render_report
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
    RegistryError,
)


_SET_HELP = "flow: each flow alone. flow_context: plus what its hosts did in the 60 s before"
_SHARE_HELP = "share of the baseline flows that score above the alert threshold"


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ntad",
        description="Find unusual traffic in a packet capture and trace it back to the packets.",
    )
    parser.add_argument("--version", action="version", version=f"ntad {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)

    def command(name: str, about: str) -> argparse.ArgumentParser:
        return commands.add_parser(name, help=about, description=about)

    def output(to: argparse.ArgumentParser, what: str) -> None:
        to.add_argument("-o", "--output", type=Path, required=True, help=what)

    def detector_and_features(to: argparse.ArgumentParser) -> None:
        to.add_argument("--detector", choices=DETECTORS.names(), required=True)
        to.add_argument(
            "--set", dest="feature_set", choices=sorted(FEATURE_SETS), required=True, help=_SET_HELP
        )

    hash_cmd = command("hash", "print name, size and SHA-256 of capture files")
    hash_cmd.add_argument("files", nargs="+", type=Path, help="pcap or pcapng files")

    flows_cmd = command("flows", "extract flows from a capture to CSV")
    flows_cmd.add_argument("capture", type=Path, help="pcap or pcapng file, never modified")
    output(flows_cmd, "flows CSV to write")

    investigate_cmd = command(
        "investigate", "capture to flows, alerts, incidents and a case report"
    )
    investigate_cmd.add_argument("capture", type=Path, help="pcap or pcapng file to examine")
    investigate_cmd.add_argument(
        "--baseline", type=Path, required=True, help="flows CSV of traffic taken as normal"
    )
    output(investigate_cmd, "case folder to write")

    alerts_cmd = command("alerts", "score flows and write those above the threshold")
    alerts_cmd.add_argument("flows", type=Path, help="flows CSV to score")
    alerts_cmd.add_argument(
        "--baseline", type=Path, required=True, help="flows CSV of traffic taken as normal"
    )
    detector_and_features(alerts_cmd)
    alerts_cmd.add_argument("--seed", type=int, default=1, help="for detectors that use chance")
    alerts_cmd.add_argument("--share", type=float, default=DEFAULT_ALERT_SHARE, help=_SHARE_HELP)
    alerts_cmd.add_argument("--limit", type=int, help="write only this many alerts, highest first")
    output(alerts_cmd, "alerts file to write, one JSON object per line")

    features_cmd = command("features", "write the feature values of each flow, for inspection")
    features_cmd.add_argument("flows", type=Path, help="flows CSV")
    features_cmd.add_argument(
        "--set", dest="feature_set", choices=sorted(FEATURE_SETS), required=True, help=_SET_HELP
    )
    output(features_cmd, "features CSV to write")

    label_cmd = command("label", "write a ground-truth label for each flow of a known dataset")
    label_cmd.add_argument("flows", type=Path, help="flows CSV")
    label_cmd.add_argument("--dataset", choices=DATASETS, required=True)
    output(label_cmd, "labels CSV to write")

    evaluate_cmd = command(
        "evaluate", "fit a detector on one capture's flows and score another's against labels"
    )
    evaluate_cmd.add_argument(
        "--train-flows", type=Path, required=True, help="flows CSV to fit on, taken as normal"
    )
    evaluate_cmd.add_argument("--test-flows", type=Path, required=True, help="flows CSV to score")
    evaluate_cmd.add_argument(
        "--test-labels", type=Path, required=True, help="labels CSV for the test flows"
    )
    detector_and_features(evaluate_cmd)
    evaluate_cmd.add_argument(
        "--seeds", type=int, nargs="+", default=[1, 2, 3, 4, 5], help="one fit per seed"
    )
    evaluate_cmd.add_argument(
        "--share", type=float, nargs="+", default=list(DEFAULT_ALERT_SHARES), help=_SHARE_HELP
    )
    output(evaluate_cmd, "report file to write, JSON")

    command("detectors", "list the detectors")
    return parser


def _partial(output: Path) -> Path:
    if output.is_dir():  # also "." and "..", which have no name to write beside
        raise IsADirectoryError(f"{output}: is a folder, and a file has to be written here")
    return output.with_name(output.name + ".partial")


@contextmanager
def _replacing(output: Path) -> Iterator[TextIO]:
    """Write beside the target and rename, so a failed run leaves no half-written file."""
    partial = _partial(output)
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
    try:
        with flows.open(encoding="utf-8", newline="") as source, _replacing(output) as out:
            counts = write_labels_csv(read_flows_csv(source), rules, out)
    except UnicodeError as exc:
        raise FlowError(f"{flows}: not a flow CSV: it is not text") from exc
    return {"output": str(output), "flows": counts.total(), "labels": dict(sorted(counts.items()))}


def _compute_features(flows: Path, feature_set: str, output: Path) -> dict[str, object]:
    if output.exists() and output.samefile(flows):
        raise FeatureError(f"refusing to write the features over the flows: {output}")
    table = build_features(_read_flows(flows), feature_set)
    with _replacing(output) as out:
        write_features_csv(table, out)
    return {
        "output": str(output),
        "flows": len(table.flow_ids),
        # Name and definition of each column, in file order.
        "features": [list(pair) for pair in describe_features(feature_set)],
    }


def _read_flows(path: Path) -> list[Flow]:
    try:
        with path.open(encoding="utf-8", newline="") as source:
            return list(read_flows_csv(source))
    except FlowError as exc:
        raise FlowError(f"{path}: {exc}") from exc
    except UnicodeError as exc:  # a capture or other binary file given as the flows
        raise FlowError(f"{path}: not a flow CSV: it is not text") from exc


def _evaluate(args: argparse.Namespace) -> dict[str, object]:
    output: Path = args.output
    for source in (args.train_flows, args.test_flows, args.test_labels):
        if output.exists() and output.samefile(source):
            raise EvaluationError(f"refusing to write the report over an input: {output}")
    try:
        with args.test_labels.open(encoding="utf-8", newline="") as source:
            labels = {flow_id: (label, tried) for flow_id, label, tried in read_labels_csv(source)}
    except LabelError as exc:
        raise LabelError(f"{args.test_labels}: {exc}") from exc
    except UnicodeError as exc:
        raise LabelError(f"{args.test_labels}: not a label CSV: it is not text") from exc
    report = evaluate_flows(
        _read_flows(args.train_flows),
        _read_flows(args.test_flows),
        labels,
        detector=args.detector,
        feature_set=args.feature_set,
        seeds=args.seeds,
        alert_shares=args.share,
    )
    with _replacing(output) as out:
        out.write(json.dumps(report, indent=2, sort_keys=True) + "\n")
    return report


def _write_alerts(args: argparse.Namespace) -> dict[str, object]:
    output: Path = args.output
    for source in (args.flows, args.baseline):
        if output.exists() and output.samefile(source):
            raise AlertError(f"refusing to write the alerts over an input: {output}")
    if args.limit is not None and args.limit < 1:
        raise AlertError(f"--limit must be at least 1, got {args.limit}")
    run = detect(
        _read_flows(args.baseline),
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


# The manifest comes last: it lists the SHA-256 of every file before it.
_CASE_FILES = (
    "flows.csv",
    "alerts.jsonl",
    "incidents.json",
    "report.md",
    "report.html",
    "custody.jsonl",
    "manifest.json",
)


def _investigate(args: argparse.Namespace) -> dict[str, object]:
    folder: Path = args.output
    if folder.exists() and not folder.is_dir():
        raise PipelineError(f"the case folder is an existing file: {folder}")
    outputs = [folder / name for name in _CASE_FILES]
    for source in (args.capture, args.baseline):
        if any(path.exists() and path.samefile(source) for path in outputs):
            raise PipelineError(f"refusing to write the case over an input: {source}")
    found = investigate(args.capture, _read_flows(args.baseline))
    incidents = [incident_record(incident) for incident in found.case.incidents]
    folder.mkdir(parents=True, exist_ok=True)
    # All are written before any is renamed, so a failure while writing leaves the old case whole.
    with ExitStack() as stack:
        # The stack renames in reverse order, so entering the manifest first renames it
        # last: if any other rename fails, no new manifest is written. An old one may then
        # no longer match the files renamed before the failure.
        manifest = stack.enter_context(_replacing(outputs[-1]))
        handles = [stack.enter_context(_replacing(p)) for p in outputs[:-1]]
        flows, alerts, listing, report, page, custody = handles
        write_flows_csv(found.flows, flows)
        write_alerts_jsonl(found.run.alerts, alerts)
        listing.write(json.dumps(incidents, indent=2) + "\n")
        report.write(render_report(found.case))
        page.write(render_html(found.case))
        custody.writelines(json.dumps(record) + "\n" for record in found.custody)
        for handle in handles:
            handle.flush()
        record = manifest_record(
            found.run.run_id,
            found.case.evidence,
            found.run.settings,
            found.started_utc,
            utc_text(time.time_ns()),
            {path.name: _partial(path) for path in outputs[:-1]},
        )
        manifest.write(json.dumps(record, indent=2) + "\n")
    return {
        "evidence": asdict(found.case.evidence),
        "run_id": found.run.run_id,
        "packets": found.case.packets,
        "flows": found.case.flows,
        "alerts": found.case.alerts,
        "incidents": len(incidents),
        "report": str(folder / "report.md"),
    }


def _hash(args: argparse.Namespace) -> list[dict[str, object]]:
    return [asdict(register_evidence(path)) for path in args.files]


_COMMANDS: dict[str, Callable[[argparse.Namespace], object]] = {
    "hash": _hash,
    "flows": lambda args: _extract_flows(args.capture, args.output),
    "label": lambda args: _label_flows(args.flows, args.dataset, args.output),
    "features": lambda args: _compute_features(args.flows, args.feature_set, args.output),
    "evaluate": lambda args: _evaluate(args)["metrics"],
    "alerts": _write_alerts,
    "investigate": _investigate,
}


def main(argv: Sequence[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    if args.command == "detectors":
        print("\n".join(DETECTORS.names()))
        return 0
    try:
        result = _COMMANDS[args.command](args)
    except _INPUT_ERRORS as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
