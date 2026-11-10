"""Ground-truth labels for flows, from the labelling rules published for a dataset."""

from __future__ import annotations

import csv
import ipaddress
import tomllib
from collections import Counter
from collections.abc import Callable, Iterable, Iterator, Sequence
from dataclasses import dataclass
from importlib import resources
from typing import TextIO

from ntad.contracts import Flow

BENIGN = "BENIGN"
DATASETS = ("cicids2017",)
LABEL_COLUMNS = ("flow_id", "label", "attempted")

_MEASURES: dict[str, Callable[[Flow], int]] = {
    "fwd_packets": lambda f: f.fwd.packets,
    "bwd_packets": lambda f: f.bwd.packets,
    "fwd_payload_bytes": lambda f: f.fwd.payload_bytes,
    "bwd_payload_bytes": lambda f: f.bwd.payload_bytes,
    "duration_us": lambda f: f.duration_ns // 1000,
}
_IP_FIELDS = ("src", "dst")
_PORT_FIELDS = ("src_ports", "dst_ports", "not_src_ports", "not_dst_ports")
_REQUIRED = ("label", "start_ns", "end_ns")
_KNOWN = {*_REQUIRED, "attempted", *_IP_FIELDS, *_PORT_FIELDS, *_MEASURES}


class LabelError(ValueError):
    pass


@dataclass(frozen=True, slots=True)
class LabelRule:
    """Flows that start in a time window and match every condition given get the label."""

    label: str
    start_ns: int  # first packet of the flow, inclusive
    end_ns: int  # inclusive
    # Set for flows that are part of an attack but did not carry it out.
    attempted: int | None = None
    src: frozenset[str] | None = None  # initiator addresses
    dst: frozenset[str] | None = None
    src_ports: frozenset[int] | None = None
    dst_ports: frozenset[int] | None = None
    not_src_ports: frozenset[int] = frozenset()
    not_dst_ports: frozenset[int] = frozenset()
    # (measure, lowest, highest), either bound may be None.
    bounds: tuple[tuple[str, int | None, int | None], ...] = ()

    def matches(self, flow: Flow) -> bool:
        key = flow.key
        if not self.start_ns <= flow.ts_start_ns <= self.end_ns:
            return False
        if self.src is not None and key.src_ip not in self.src:
            return False
        if self.dst is not None and key.dst_ip not in self.dst:
            return False
        if self.src_ports is not None and key.src_port not in self.src_ports:
            return False
        if self.dst_ports is not None and key.dst_port not in self.dst_ports:
            return False
        if key.src_port in self.not_src_ports or key.dst_port in self.not_dst_ports:
            return False
        for measure, lowest, highest in self.bounds:
            value = _MEASURES[measure](flow)
            if lowest is not None and value < lowest:
                return False
            if highest is not None and value > highest:
                return False
        return True


def _integer(value: object, what: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise LabelError(f"{what} must be an integer, got {value!r}")
    return value


def _addresses(value: object, what: str) -> frozenset[str]:
    if not isinstance(value, list) or not value:
        raise LabelError(f"{what} must be a non-empty list of IP addresses")
    try:
        return frozenset(str(ipaddress.ip_address(item)) for item in value)
    except ValueError as exc:
        raise LabelError(f"{what}: {exc}") from exc


def _ports(value: object, what: str) -> frozenset[int]:
    if not isinstance(value, list) or not value:
        raise LabelError(f"{what} must be a non-empty list of ports")
    ports = frozenset(_integer(item, what) for item in value)
    if min(ports) < 0 or max(ports) > 65535:
        raise LabelError(f"{what} has a port outside 0 to 65535")
    return ports


def _bound(value: object, what: str) -> tuple[int | None, int | None]:
    if not isinstance(value, dict) or not value or set(value) - {"min", "max"}:
        raise LabelError(f"{what} must be a table with min, max or both")
    lowest = _integer(value["min"], what) if "min" in value else None
    highest = _integer(value["max"], what) if "max" in value else None
    if lowest is not None and highest is not None and lowest > highest:
        raise LabelError(f"{what} has min above max")
    return lowest, highest


def _rule(raw: object, number: int) -> LabelRule:
    where = f"rule {number}"
    if not isinstance(raw, dict):
        raise LabelError(f"{where} is not a table")
    unknown = sorted(set(raw) - _KNOWN)
    missing = [name for name in _REQUIRED if name not in raw]
    if unknown:
        raise LabelError(f"{where}: unknown keys {unknown}")
    if missing:
        raise LabelError(f"{where}: missing keys {missing}")
    label = raw["label"]
    if not isinstance(label, str) or not label:
        raise LabelError(f"{where}: label must be a non-empty string")
    start_ns = _integer(raw["start_ns"], f"{where}: start_ns")
    end_ns = _integer(raw["end_ns"], f"{where}: end_ns")
    if end_ns < start_ns:
        raise LabelError(f"{where}: end_ns is before start_ns")
    attempted = _integer(raw["attempted"], f"{where}: attempted") if "attempted" in raw else None
    if label == BENIGN and attempted is not None:
        raise LabelError(f"{where}: a {BENIGN} rule cannot be attempted")
    addresses = {n: _addresses(raw[n], f"{where}: {n}") for n in _IP_FIELDS if n in raw}
    ports = {n: _ports(raw[n], f"{where}: {n}") for n in _PORT_FIELDS if n in raw}
    return LabelRule(
        label=label,
        start_ns=start_ns,
        end_ns=end_ns,
        attempted=attempted,
        src=addresses.get("src"),
        dst=addresses.get("dst"),
        src_ports=ports.get("src_ports"),
        dst_ports=ports.get("dst_ports"),
        not_src_ports=ports.get("not_src_ports", frozenset()),
        not_dst_ports=ports.get("not_dst_ports", frozenset()),
        bounds=tuple((m, *_bound(raw[m], f"{where}: {m}")) for m in _MEASURES if m in raw),
    )


def parse_label_rules(text: str) -> tuple[LabelRule, ...]:
    """Read rules from TOML: an array of `rule` tables, in the order they apply."""
    try:
        document = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise LabelError(f"rules are not valid TOML: {exc}") from exc
    rules = document.get("rule")
    if set(document) != {"rule"} or not isinstance(rules, list):
        raise LabelError("rules must be a list of [[rule]] tables and nothing else")
    return tuple(_rule(raw, number) for number, raw in enumerate(rules, start=1))


def dataset_label_rules(dataset: str) -> tuple[LabelRule, ...]:
    if dataset not in DATASETS:
        raise LabelError(f"no labelling rules for {dataset!r}; known: {', '.join(DATASETS)}")
    source = resources.files(__package__) / f"{dataset}.toml"
    return parse_label_rules(source.read_text(encoding="utf-8"))


def label_flow(flow: Flow, rules: Sequence[LabelRule]) -> tuple[str, int | None]:
    """Label and attempted category from the last rule that matches, else benign."""
    for rule in reversed(rules):
        if rule.matches(flow):
            return rule.label, rule.attempted
    return BENIGN, None


def write_labels_csv(
    flows: Iterable[Flow], rules: Sequence[LabelRule], out: TextIO
) -> Counter[str]:
    """Write one label per flow and return how many flows got each."""
    writer = csv.writer(out, lineterminator="\n")
    writer.writerow(LABEL_COLUMNS)
    counts: Counter[str] = Counter()
    for flow in flows:
        label, attempted = label_flow(flow, rules)
        writer.writerow([flow.flow_id, label, "" if attempted is None else attempted])
        counts[label if attempted is None else f"{label} (attempted)"] += 1
    return counts


def read_labels_csv(source: TextIO) -> Iterator[tuple[str, str, int | None]]:
    """Flow ID, label and attempted category from what write_labels_csv wrote."""
    reader = csv.reader(source)
    if tuple(next(reader, ())) != LABEL_COLUMNS:
        raise LabelError("not a label CSV: the header does not match")
    seen: set[str] = set()
    for row in reader:
        if len(row) != len(LABEL_COLUMNS) or not row[0] or not row[1]:
            raise LabelError(f"label CSV line {reader.line_num}: expected flow_id,label,attempted")
        if row[0] in seen:
            raise LabelError(f"label CSV line {reader.line_num}: flow {row[0]} is labelled twice")
        seen.add(row[0])
        try:
            yield row[0], row[1], int(row[2]) if row[2] else None
        except ValueError:
            raise LabelError(
                f"label CSV line {reader.line_num}: attempted is not a number: {row[2]!r}"
            ) from None
