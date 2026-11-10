"""Alerts to incidents, and the case report an investigator reads.

An incident is the alerts of one initiating host with no long gap between them. It
describes behaviour that flow metadata can support. It does not say the behaviour was an
attack, and an address is not a person.
"""

from __future__ import annotations

import ipaddress
import json
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass

from ntad.alerts import RaisedAlert, epoch_text, utc_text
from ntad.integrity import sha256_bytes

DEFAULT_MERGE_GAP_S = 300
_NS_PER_S = 10**9
_PROTOCOLS = {1: "icmp", 6: "tcp", 17: "udp", 58: "icmpv6", 132: "sctp"}
_LISTED = 5  # hosts, services and features named per incident
_EXAMPLES = 3

# What an incident's numbers have to reach for a pattern to be named.
PORT_SCAN_PORTS = 100  # distinct ports on one responder
HOST_SWEEP_HOSTS = 20  # distinct responders
REPEATED_CONNECTIONS = 100  # alerts to one service
LARGE_TRANSFER_BYTES = 100 * 1024 * 1024


class NarrativeError(ValueError):
    pass


@dataclass(frozen=True, slots=True)
class Incident:
    incident_id: str
    actor: str  # the initiating host
    ts_start_ns: int  # first packet of its earliest alerted flow
    ts_end_ns: int  # last packet of any of its alerted flows
    alerts: int
    packets: int
    bytes: int
    responders: int  # distinct hosts contacted
    ports: int  # distinct responder ports
    top_responders: tuple[tuple[str, int], ...]  # address and alert count
    top_services: tuple[tuple[str, int], ...]  # "address protocol/port" and alert count
    top_features: tuple[tuple[str, int], ...]  # feature and alerts citing it
    patterns: tuple[str, ...]
    examples: tuple[RaisedAlert, ...]  # its highest-ranked alerts

    @property
    def display_filter(self) -> str:
        field = "ipv6.addr" if ipaddress.ip_address(self.actor).version == 6 else "ip.addr"
        return (
            f"{field} == {self.actor}"
            f" && frame.time_epoch >= {epoch_text(self.ts_start_ns)}"
            f" && frame.time_epoch <= {epoch_text(self.ts_end_ns)}"
        )


def _service(alert: RaisedAlert) -> str:
    key = alert.flow.key
    protocol = _PROTOCOLS.get(key.proto, f"ip-proto-{key.proto}")
    return f"{key.dst_ip} {protocol}/{key.dst_port}"


def _patterns(
    members: Sequence[RaisedAlert], services: Counter[str], total_bytes: int
) -> list[str]:
    ports_per_responder: dict[str, set[int]] = {}
    for item in members:
        ports_per_responder.setdefault(item.flow.key.dst_ip, set()).add(item.flow.key.dst_port)
    found = []
    if max(len(ports) for ports in ports_per_responder.values()) >= PORT_SCAN_PORTS:
        found.append("many ports on one host")
    if len(ports_per_responder) >= HOST_SWEEP_HOSTS:
        found.append("many hosts")
    if services.most_common(1)[0][1] >= REPEATED_CONNECTIONS:
        found.append("many connections to one service")
    if total_bytes >= LARGE_TRANSFER_BYTES:
        found.append("large transfer")
    return found


def _incident(run_id: str, members: Sequence[RaisedAlert]) -> Incident:
    flows = [item.flow for item in members]
    actor = flows[0].key.src_ip
    start = flows[0].ts_start_ns
    responders = Counter(flow.key.dst_ip for flow in flows)
    services = Counter(_service(item) for item in members)
    features = Counter(name for item in members for name in item.alert.top_features)
    total_bytes = sum(flow.fwd.bytes + flow.bwd.bytes for flow in flows)

    def top(counts: Counter[str]) -> tuple[tuple[str, int], ...]:
        # Ties by name, so the listing does not depend on the order alerts arrived in.
        return tuple(sorted(counts.items(), key=lambda pair: (-pair[1], pair[0]))[:_LISTED])

    return Incident(
        incident_id=sha256_bytes(f"{run_id}|{actor}|{start}".encode())[:12],
        actor=actor,
        ts_start_ns=start,
        ts_end_ns=max(flow.ts_end_ns for flow in flows),
        alerts=len(members),
        packets=sum(flow.packets for flow in flows),
        bytes=total_bytes,
        responders=len(responders),
        ports=len({flow.key.dst_port for flow in flows}),
        top_responders=top(responders),
        top_services=top(services),
        top_features=top(features),
        patterns=tuple(_patterns(members, services, total_bytes)),
        examples=tuple(sorted(members, key=lambda item: item.alert.rank)[:_EXAMPLES]),
    )


def group_incidents(
    alerts: Sequence[RaisedAlert], run_id: str, merge_gap_s: float = DEFAULT_MERGE_GAP_S
) -> list[Incident]:
    """One incident per initiating host and burst of alerts, largest first.

    Two alerts of a host belong together when their flows start no more than
    `merge_gap_s` apart.
    """
    if merge_gap_s <= 0:
        raise NarrativeError(f"merge_gap_s must be positive, got {merge_gap_s}")
    gap_ns = round(merge_gap_s * _NS_PER_S)
    ordered = sorted(alerts, key=lambda a: (a.flow.key.src_ip, a.flow.ts_start_ns, a.flow.flow_id))
    incidents = []
    members: list[RaisedAlert] = []
    for item in ordered:
        if members and (
            item.flow.key.src_ip != members[-1].flow.key.src_ip
            or item.flow.ts_start_ns - members[-1].flow.ts_start_ns > gap_ns
        ):
            incidents.append(_incident(run_id, members))
            members = []
        members.append(item)
    if members:
        incidents.append(_incident(run_id, members))
    return sorted(incidents, key=lambda i: (-i.alerts, i.ts_start_ns, i.actor))


def incident_record(incident: Incident) -> dict[str, object]:
    """Plain data for JSON output."""
    return {
        "incident_id": incident.incident_id,
        "actor": incident.actor,
        "start_utc": utc_text(incident.ts_start_ns),
        "end_utc": utc_text(incident.ts_end_ns),
        "ts_start_ns": incident.ts_start_ns,
        "ts_end_ns": incident.ts_end_ns,
        "alerts": incident.alerts,
        "packets": incident.packets,
        "bytes": incident.bytes,
        "responders": incident.responders,
        "ports": incident.ports,
        "top_responders": [list(pair) for pair in incident.top_responders],
        "top_services": [list(pair) for pair in incident.top_services],
        "top_features": [list(pair) for pair in incident.top_features],
        "patterns": list(incident.patterns),
        "example_flow_ids": [item.alert.flow_id for item in incident.examples],
        "display_filter": incident.display_filter,
    }


@dataclass(frozen=True, slots=True)
class Case:
    run_id: str
    settings: dict[str, object]
    threshold: float
    flows: int
    alerts: int
    ts_first_ns: int  # earliest and latest packet among the scored flows
    ts_last_ns: int
    merge_gap_s: float
    incidents: Sequence[Incident]


def _duration(ns: int) -> str:
    seconds = ns // _NS_PER_S
    if seconds < 60:
        return f"{ns / _NS_PER_S:.1f} s"
    hours, rest = divmod(seconds, 3600)
    minutes, seconds = divmod(rest, 60)
    return f"{hours} h {minutes:02d} min" if hours else f"{minutes} min {seconds:02d} s"


def _size(count: int) -> str:
    for unit, scale in (("GB", 1024**3), ("MB", 1024**2), ("kB", 1024)):
        if count >= scale:
            return f"{count / scale:.1f} {unit}"
    return f"{count} B"


def _count(number: int, noun: str) -> str:
    return f"{number:,} {noun}" if number == 1 else f"{number:,} {noun}s"


def _listing(pairs: Sequence[tuple[str, int]]) -> str:
    return ", ".join(f"{name} ({count:,})" for name, count in pairs)


def _clock(ts_ns: int) -> str:
    return utc_text(ts_ns)[:19].replace("T", " ")


def _incident_section(number: int, incident: Incident) -> list[str]:
    lines = [
        f"### {number}. Incident `{incident.incident_id}`: {incident.actor}",
        "",
        f"- **When:** {_clock(incident.ts_start_ns)} to {_clock(incident.ts_end_ns)} UTC"
        f" ({_duration(incident.ts_end_ns - incident.ts_start_ns)})",
        f"- **Volume:** {incident.alerts:,} alerted flows, {incident.packets:,} packets,"
        f" {_size(incident.bytes)}",
        f"- **Reached:** {_count(incident.responders, 'host')} on"
        f" {_count(incident.ports, 'distinct port')}",
        f"- **Most alerts to hosts:** {_listing(incident.top_responders)}",
        f"- **Most alerts to services:** {_listing(incident.top_services)}",
        f"- **Pattern:** {', '.join(incident.patterns) or 'none of the named patterns'}",
        f"- **Most cited unusual features:** {_listing(incident.top_features)}",
        f"- **All its packets:** `{incident.display_filter}`",
        "",
        "Highest-ranked alerts:",
        "",
        "| Rank | Score | Flow ID | To | Start (UTC) | Unusual features |",
        "|---|---|---|---|---|---|",
    ]
    for item in incident.examples:
        reasons = ", ".join(
            f"{reason.feature} (as extreme in {reason.training_share:.4%} of baseline)"
            for reason in item.reasons
        )
        lines.append(
            f"| {item.alert.rank:,} | {item.alert.score:.3f} | `{item.alert.flow_id}` |"
            f" {_service(item)} | {_clock(item.flow.ts_start_ns)} | {reasons} |"
        )
    lines += ["", "Packets of the highest-ranked alert:", "", "```"]
    lines += [incident.examples[0].alert.display_filter, "```", ""]
    return lines


_LIMITS = (
    "An alert means a flow is unusual against the baseline flows. Unusual is not malicious, "
    "and an attack that looks like ordinary traffic raises no alert.",
    "An incident names an address, not a person or a device's owner.",
    "Only packet headers, sizes and timing were used. Nothing here describes the content of "
    "any connection.",
    "The initiating host is the sender of the first packet seen. For a flow captured from the "
    "middle, or one continuing after a timeout, that can be the wrong end.",
    "Patterns are thresholds on counts, stated in the method section. They describe what was "
    "counted and are not a classification of intent.",
    "The baseline is whatever flows were supplied as normal. Anything unusual in them is "
    "treated as normal here.",
)


def render_report(case: Case, detailed: int = 10) -> str:
    """The case report as Markdown. The same case always gives the same text."""
    if detailed < 0:
        raise NarrativeError(f"detailed must not be negative, got {detailed}")
    settings = case.settings
    incidents = case.incidents
    share = case.alerts / case.flows if case.flows else 0.0
    lines = [
        f"# Case report, run `{case.run_id}`",
        "",
        "Generated from the run's alerts. Every flow ID, incident ID and hash below can be "
        "looked up in the files written beside this report.",
        "",
        "## 1. Evidence",
        "",
        f"- Flows examined: {case.flows:,}, from {_clock(case.ts_first_ns)} to"
        f" {_clock(case.ts_last_ns)} UTC.",
        "- Capture and baseline, by SHA-256, flow count and a hash of the feature values:",
        "",
        "```json",
        json.dumps(
            {"examined": settings.get("scored"), "baseline": settings.get("train")},
            indent=2,
            sort_keys=True,
        ),
        "```",
        "",
        "## 2. Method",
        "",
        f"- Detector `{settings.get('detector')}` on feature set `{settings.get('feature_set')}`,"
        f" seed {settings.get('seed')}, fitted on the baseline flows only.",
        f"- A flow is alerted when its score is above {case.threshold:.6g}, the score that"
        f" {settings.get('alert_share'):.2%} of baseline flows exceed.",
        f"- An incident is the alerts of one initiating host whose flows start no more than"
        f" {case.merge_gap_s:g} s apart.",
        f"- Patterns: many ports on one host is {PORT_SCAN_PORTS} or more distinct ports;"
        f" many hosts is {HOST_SWEEP_HOSTS} or more; many connections to one service is"
        f" {REPEATED_CONNECTIONS} or more alerts; a large transfer is"
        f" {_size(LARGE_TRANSFER_BYTES)} or more.",
        f"- Versions: {json.dumps(settings.get('versions'), sort_keys=True)}",
        "",
        "## 3. Detection",
        "",
        f"{case.alerts:,} of {case.flows:,} flows were alerted ({share:.1%}), in"
        f" {len(incidents):,} incidents.",
        "",
        "## 4. Incidents",
        "",
        "Largest first.",
        "",
        "| # | Incident | Host | Start (UTC) | Lasted | Alerts | Hosts | Ports | Pattern |",
        "|---|---|---|---|---|---|---|---|---|",
    ]
    for number, incident in enumerate(incidents[:detailed], start=1):
        lines.append(
            f"| {number} | `{incident.incident_id}` | {incident.actor} |"
            f" {_clock(incident.ts_start_ns)} |"
            f" {_duration(incident.ts_end_ns - incident.ts_start_ns)} | {incident.alerts:,} |"
            f" {incident.responders:,} | {incident.ports:,} |"
            f" {', '.join(incident.patterns) or '-'} |"
        )
    rest = incidents[detailed:]
    if rest:
        lines += [
            "",
            f"{len(rest):,} smaller incidents with {sum(i.alerts for i in rest):,} alerts"
            " are in the incidents file and not detailed here.",
        ]
    lines += ["", "## 5. Incident detail", ""]
    for number, incident in enumerate(incidents[:detailed], start=1):
        lines += _incident_section(number, incident)
    lines += ["## 6. What this report cannot show", ""]
    lines += [f"- {limit}" for limit in _LIMITS]
    lines += [
        "",
        "## 7. Reproducing it",
        "",
        f"The run ID `{case.run_id}` is a hash of the settings below and of both sets of"
        " flows. The same command on the same files gives the same ID, alerts and report.",
        "",
        "```json",
        json.dumps(settings, indent=2, sort_keys=True),
        "```",
        "",
    ]
    return "\n".join(lines)
