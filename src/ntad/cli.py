"""Command-line interface."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from dataclasses import asdict
from pathlib import Path

import ntad.detectors  # noqa: F401  registers the detectors
from ntad import __version__
from ntad.integrity import IntegrityError, register_evidence
from ntad.registry import DETECTORS


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="ntad")
    parser.add_argument("--version", action="version", version=f"ntad {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)

    hash_cmd = commands.add_parser("hash", help="print name, size and SHA-256 of capture files")
    hash_cmd.add_argument("files", nargs="+", type=Path)

    commands.add_parser("detectors", help="list registered detectors")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    if args.command == "hash":
        try:
            records = [asdict(register_evidence(path)) for path in args.files]
        except IntegrityError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 1
        print(json.dumps(records, indent=2, sort_keys=True))
    else:
        for name in DETECTORS.names():
            print(name)
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
