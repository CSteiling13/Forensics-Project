"""Alerts to incidents, and the case report an investigator reads.

An incident is the alerts of one initiating host with no long gap between them. It
describes behaviour that flow metadata can support. It does not say the behaviour was an
attack, and an address is not a person.
"""

from __future__ import annotations

import html
import ipaddress
import json
import re
from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass

from ntad.alerts import RaisedAlert, epoch_text, utc_text
from ntad.capture import ICMP, ICMPV6, SCTP, TCP, UDP
from ntad.contracts import NS_PER_S, EvidenceFile
from ntad.integrity import sha256_bytes

# Two alerts of a host belong to one incident when their flows start no further apart.
MERGE_GAP_S = 300
_PROTOCOLS = {ICMP: "icmp", TCP: "tcp", UDP: "udp", ICMPV6: "icmpv6", SCTP: "sctp"}
_PORT_PROTOCOLS = (TCP, UDP, SCTP)
_LISTED = 5  # hosts, services and features named per incident
_EXAMPLES = 3
_DETAILED = 10  # incidents the report describes in full

# What an incident's numbers have to reach for a pattern to be named.
PORT_SCAN_PORTS = 100  # distinct ports on one responder
HOST_SWEEP_HOSTS = 20  # distinct responders
REPEATED_CONNECTIONS = 100  # alerts to one service
LARGE_VOLUME_BYTES = 100 * 1024 * 1024  # 100 MiB, both directions, all alerted flows


@dataclass(frozen=True, slots=True)
class Incident:
    """A burst of alerts from one initiating host.

    Its members are the run's alerts whose flow was started by `actor` between
    `ts_start_ns` and `last_start_ns`, both included.
    """

    incident_id: str
    run_id: str
    evidence_sha256: tuple[str, ...]
    actor: str
    ts_start_ns: int  # first packet of its earliest alerted flow
    last_start_ns: int  # first packet of its latest alerted flow
    ts_end_ns: int  # last packet of any of its alerted flows
    alerts: int
    # TCP flows whose initiator sent no SYN: the actor may really be the responder.
    direction_uncertain: int
    packets: int
    bytes: int
    responders: int  # distinct hosts contacted
    ports: int  # distinct responder ports, over the protocols that have ports
    top_responders: tuple[tuple[str, int], ...]  # address and alert count
    top_services: tuple[tuple[str, int], ...]  # "address protocol/port" and alert count
    top_features: tuple[tuple[str, int], ...]  # feature and alerts citing it
    patterns: tuple[str, ...]
    examples: tuple[RaisedAlert, ...]  # its highest-ranked alerts

    @property
    def display_filter(self) -> str:
        """Every packet to or from the actor in the incident's time span, alerted or not."""
        field = "ipv6.addr" if ipaddress.ip_address(self.actor).version == 6 else "ip.addr"
        return (
            f"{field} == {self.actor}"
            f" && frame.time_epoch >= {epoch_text(self.ts_start_ns)}"
            f" && frame.time_epoch <= {epoch_text(self.ts_end_ns)}"
        )


def _service(alert: RaisedAlert) -> str:
    key = alert.flow.key
    protocol = _PROTOCOLS.get(key.proto, f"ip-proto-{key.proto}")
    if key.proto not in _PORT_PROTOCOLS:
        return f"{key.dst_ip} {protocol}"
    return f"{key.dst_ip} {protocol}/{key.dst_port}"


def _direction_known(alert: RaisedAlert) -> bool:
    return alert.flow.key.proto != TCP or alert.flow.fwd.syn > 0


def _patterns(members: Sequence[RaisedAlert]) -> list[str]:
    """Patterns the counts support, from the alerts whose direction is known.

    A reply recorded as a flow of its own makes the target look like the initiator, and
    a scanned host would otherwise appear to be scanning.
    """
    ports_per_responder: dict[str, set[int]] = {}
    services: Counter[str] = Counter()
    volume = 0
    for item in filter(_direction_known, members):
        key = item.flow.key
        ports_per_responder.setdefault(key.dst_ip, set()).add(key.dst_port)
        services[_service(item)] += 1
        volume += item.flow.fwd.bytes + item.flow.bwd.bytes
    found = []
    if max(map(len, ports_per_responder.values()), default=0) >= PORT_SCAN_PORTS:
        found.append("many ports on one host")
    if len(ports_per_responder) >= HOST_SWEEP_HOSTS:
        found.append("many hosts")
    if max(services.values(), default=0) >= REPEATED_CONNECTIONS:
        found.append("many connections to one service")
    if volume >= LARGE_VOLUME_BYTES:
        found.append("large total volume")
    return found


def _incident(run_id: str, members: Sequence[RaisedAlert]) -> Incident:
    flows = [item.flow for item in members]
    actor = flows[0].key.src_ip
    start = flows[0].ts_start_ns
    responders = Counter(flow.key.dst_ip for flow in flows)
    features = Counter(name for item in members for name in item.alert.top_features)

    def top(counts: Counter[str]) -> tuple[tuple[str, int], ...]:
        # Ties by name, so the listing does not depend on the order alerts arrived in.
        return tuple(sorted(counts.items(), key=lambda pair: (-pair[1], pair[0]))[:_LISTED])

    return Incident(
        incident_id=sha256_bytes(f"{run_id}|{actor}|{start}".encode())[:12],
        run_id=run_id,
        evidence_sha256=tuple(sorted({flow.evidence_sha256 for flow in flows})),
        actor=actor,
        ts_start_ns=start,
        last_start_ns=flows[-1].ts_start_ns,
        ts_end_ns=max(flow.ts_end_ns for flow in flows),
        alerts=len(members),
        direction_uncertain=sum(not _direction_known(item) for item in members),
        packets=sum(flow.packets for flow in flows),
        bytes=sum(flow.fwd.bytes + flow.bwd.bytes for flow in flows),
        responders=len(responders),
        ports=len({f.key.dst_port for f in flows if f.key.proto in _PORT_PROTOCOLS}),
        top_responders=top(responders),
        top_services=top(Counter(_service(item) for item in members)),
        top_features=top(features),
        patterns=tuple(_patterns(members)),
        examples=tuple(sorted(members, key=lambda item: item.alert.rank)[:_EXAMPLES]),
    )


def group_incidents(alerts: Sequence[RaisedAlert], run_id: str) -> list[Incident]:
    """One incident per initiating host and burst of alerts, most alerts first."""
    gap_ns = MERGE_GAP_S * NS_PER_S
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
        "run_id": incident.run_id,
        "evidence_sha256": list(incident.evidence_sha256),
        "actor": incident.actor,
        "start_utc": utc_text(incident.ts_start_ns),
        "end_utc": utc_text(incident.ts_end_ns),
        "ts_start_ns": incident.ts_start_ns,
        "last_start_ns": incident.last_start_ns,
        "ts_end_ns": incident.ts_end_ns,
        "alerts": incident.alerts,
        "direction_uncertain": incident.direction_uncertain,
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
    """What the report is rendered from: one capture examined in one run."""

    run_id: str
    settings: Mapping[str, object]  # what the run ID is a hash of
    threshold: float
    evidence: EvidenceFile
    packets: int  # in the capture
    skipped: Mapping[str, int]  # packets not placed in a flow, by reason
    flows: int
    alerts: int
    ts_first_ns: int  # earliest and latest packet among the flows
    ts_last_ns: int
    incidents: Sequence[Incident]


def _duration(ns: int) -> str:
    if ns < 59.95 * NS_PER_S:  # anything that would print as 60.0 s goes to minutes
        return f"{ns / NS_PER_S:.1f} s"
    seconds = round(ns / NS_PER_S)
    hours, rest = divmod(seconds, 3600)
    minutes, seconds = divmod(rest, 60)
    return f"{hours} h {minutes:02d} min" if hours else f"{minutes} min {seconds:02d} s"


def _size(count: int) -> str:
    for unit, scale in (("GiB", 1024**3), ("MiB", 1024**2), ("KiB", 1024)):
        if count >= scale:
            return f"{count / scale:.1f} {unit}"
    return f"{count} B"


def _count(number: int, noun: str) -> str:
    return f"{number:,} {noun}" if number == 1 else f"{number:,} {noun}s"


def _listing(pairs: Sequence[tuple[str, int]]) -> str:
    return ", ".join(f"{name} ({count:,})" for name, count in pairs)


def _literal(text: str) -> str:
    """Text from outside, safe in a code span on one line: non-printables, ` and \\ escaped."""
    return "".join(
        c
        if c.isprintable() and c not in "`\\"
        else f"\\u{ord(c):04x}"
        if ord(c) <= 0xFFFF
        else f"\\U{ord(c):08x}"
        for c in text
    )


def _clock(ts_ns: int) -> str:
    return utc_text(ts_ns)[:19].replace("T", " ")


def _incident_section(number: int, incident: Incident) -> list[str]:
    lines = [
        f"### {number}. Incident `{incident.incident_id}`: {incident.actor}",
        "",
        f"- **When:** {_clock(incident.ts_start_ns)} to {_clock(incident.ts_end_ns)} UTC"
        f" ({_duration(incident.ts_end_ns - incident.ts_start_ns)})",
        f"- **Volume:** {_count(incident.alerts, 'alerted flow')},"
        f" {_count(incident.packets, 'packet')}, {_size(incident.bytes)}",
        f"- **Contacted:** {_count(incident.responders, 'host')} on"
        f" {_count(incident.ports, 'distinct port')}",
        f"- **Most alerts to hosts:** {_listing(incident.top_responders)}",
        f"- **Most alerts to services:** {_listing(incident.top_services)}",
        f"- **Pattern:** {', '.join(incident.patterns) or 'none of the named patterns'}",
        f"- **Most cited unusual features:** {_listing(incident.top_features)}",
    ]
    if incident.direction_uncertain:
        lines.append(
            f"- **Direction uncertain:** {_count(incident.direction_uncertain, 'alerted flow')}"
            " began without a SYN from this host, so it may have been answering, not"
            " initiating. They are left out of the pattern."
        )
    lines += [
        f"- **Its alerts:** lines of `alerts.jsonl` with `src_ip` {incident.actor} and"
        f" `ts_start_ns` from {incident.ts_start_ns} to {incident.last_start_ns}",
        "- **All packets of this host in the time span, alerted or not:**"
        f" `{incident.display_filter}`",
        "",
        "Highest-ranked alerts:",
        "",
        "| Rank | Score | Flow ID | To | Start (UTC) | Unusual features |",
        "|---|---|---|---|---|---|",
    ]
    for item in incident.examples:
        reasons = ", ".join(
            f"{reason.feature} (as extreme in {reason.baseline_share:.4%} of baseline)"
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
    "An incident is a burst of alerts from one address. It is not a finding that an attack "
    "took place, and many incidents are a single unusual flow.",
    "Incidents are listed by number of alerts, so quiet activity ranks low however serious.",
    "An incident names an address, not a person or a device's owner.",
    "Only packet headers, sizes and timing were used. Nothing here describes the content of "
    "any connection.",
    "The initiating host is the sender of the first packet seen. A flow captured from the "
    "middle, one continuing after a timeout, or a reply recorded before its request can have "
    "it the wrong way round. Check the reverse direction before reading much into a host.",
    "Patterns are thresholds on counts, stated in the method section. They describe what was "
    "counted and are not a classification of intent.",
    "The filter given for an incident selects every packet of its host in the time span, "
    "including traffic that raised no alert.",
    "The baseline is whatever flows were supplied as normal. Anything unusual in them is "
    "treated as normal here.",
)


def render_report(case: Case) -> str:
    """The case report as Markdown. The same case always gives the same text."""
    settings = case.settings
    incidents = case.incidents
    evidence = case.evidence
    share = case.alerts / case.flows
    skipped = ", ".join(f"{count:,} {reason}" for reason, count in sorted(case.skipped.items()))
    lines = [
        f"# Case report, run `{case.run_id}`",
        "",
        "Generated from the run's alerts. Flow IDs and incident IDs below are those in"
        " `flows.csv`, `alerts.jsonl` and `incidents.json` beside this report.",
        "",
        "## 1. Evidence",
        "",
        f"- Capture examined: `{_literal(evidence.name)}`, {evidence.size_bytes:,} bytes,"
        f" SHA-256 `{evidence.sha256}`. The hash was the same after reading as before.",
        f"- {case.packets:,} packets, {case.flows:,} flows, from {_clock(case.ts_first_ns)} to"
        f" {_clock(case.ts_last_ns)} UTC.",
        f"- Packets not placed in a flow and so not examined: {skipped or 'none'}.",
        "- The baseline flows are identified in section 7.",
        "- `custody.jsonl` logs when the capture was hashed, read and verified. `manifest.json`"
        " lists the run's inputs, settings and times, and the SHA-256 of every other file in"
        " this folder.",
        "",
        "## 2. Method",
        "",
        f"- Detector `{settings['detector']}` on feature set `{settings['feature_set']}`,"
        " fitted on the baseline flows only.",
        f"- A flow is alerted when its score is above {case.threshold:.6g}, the score that"
        f" {settings['alert_share']:.2%} of baseline flows exceed.",
        "- An incident is the alerts of one initiating host whose flows start no more than"
        f" {MERGE_GAP_S} s apart.",
        f"- Patterns: many ports on one host is {PORT_SCAN_PORTS} or more distinct ports;"
        f" many hosts is {HOST_SWEEP_HOSTS} or more; many connections to one service is"
        f" {REPEATED_CONNECTIONS} or more alerts; a large total volume is"
        f" {_size(LARGE_VOLUME_BYTES)} or more, both directions, summed over the alerted"
        " flows.",
        "",
        "## 3. Detection",
        "",
        f"{case.alerts:,} of {case.flows:,} flows were alerted ({share:.1%}), in"
        f" {_count(len(incidents), 'incident')}.",
        "",
    ]
    detailed = incidents[:_DETAILED]
    if detailed:
        lines += [
            "## 4. Incidents",
            "",
            "Most alerts first.",
            "",
            "| # | Incident | Host | Start (UTC) | Lasted | Alerts | Hosts | Ports | Pattern |",
            "|---|---|---|---|---|---|---|---|---|",
        ]
        for number, incident in enumerate(detailed, start=1):
            lines.append(
                f"| {number} | `{incident.incident_id}` | {incident.actor} |"
                f" {_clock(incident.ts_start_ns)} |"
                f" {_duration(incident.ts_end_ns - incident.ts_start_ns)} | {incident.alerts:,} |"
                f" {incident.responders:,} | {incident.ports:,} |"
                f" {', '.join(incident.patterns) or '-'} |"
            )
        rest = incidents[_DETAILED:]
        if rest:
            lines += [
                "",
                f"{_count(len(rest), 'smaller incident')} with"
                f" {_count(sum(i.alerts for i in rest), 'alert')} are in `incidents.json`"
                " and not detailed here.",
            ]
        lines += ["", "## 5. Incident detail", ""]
        for number, incident in enumerate(detailed, start=1):
            lines += _incident_section(number, incident)
    else:
        lines += ["## 4. Incidents", "", "None.", "", "## 5. Incident detail", "", "None.", ""]
    lines += ["## 6. What this report cannot show", ""]
    lines += [f"- {limit}" for limit in _LIMITS]
    lines += [
        "",
        "## 7. Reproducing it",
        "",
        f"The run ID `{case.run_id}` is a hash of the settings below, which identify the"
        " baseline and the examined flows by evidence hash, flow count and a hash of their"
        " feature values. The same command on the same files and machine gives the same ID,"
        " alerts and report.",
        "",
        "```json",
        json.dumps(settings, indent=2, sort_keys=True),
        "```",
        "",
    ]
    return "\n".join(lines)


# Bar colour by an incident's first pattern, in the order `_patterns` names them.
_PATTERN_COLOURS = (
    ("many ports on one host", "#2a78d6"),
    ("many hosts", "#eb6834"),
    ("many connections to one service", "#1baf7a"),
    ("large total volume", "#eda100"),
)
_NO_PATTERN_COLOUR = "#9b9a95"
_CHAR_WIDTH = 7.5  # SVG units per character of a 12 px host label, a little generous
_PLOT_WIDTH = 760
_ROW_HEIGHT = 22
_DAY_NS = 86_400 * NS_PER_S

_STYLE = """
body { margin: 0 auto; max-width: 960px; padding: 16px; background: #fcfcfb; color: #0b0b0b;
  font: 15px/1.5 system-ui, sans-serif; }
code, pre { font: 13px ui-monospace, monospace; background: #f0efec; border-radius: 3px; }
code { padding: 0 3px; overflow-wrap: anywhere; }
pre { padding: 8px; overflow-x: auto; }
table { border-collapse: collapse; margin: 8px 0; }
th, td { border-bottom: 1px solid #deddd8; padding: 4px 8px; text-align: left;
  vertical-align: top; }
td { white-space: nowrap; }
td:last-child { white-space: normal; }
td code { overflow-wrap: normal; }
.scroll { overflow-x: auto; }
.legend span { display: inline-block; margin-right: 16px; }
.swatch { display: inline-block; width: 12px; height: 12px; border-radius: 3px; margin-right: 4px;
  vertical-align: -1px; }
svg text { font: 12px system-ui, sans-serif; fill: #52514e; }
"""


def _colour(incident: Incident) -> str:
    colours = dict(_PATTERN_COLOURS)
    return colours[incident.patterns[0]] if incident.patterns else _NO_PATTERN_COLOUR


def _timeline(case: Case) -> list[str]:
    """One row per host, one bar per incident from its first to its last flow."""
    rows: dict[str, list[Incident]] = {}
    for incident in sorted(case.incidents, key=lambda i: (i.ts_start_ns, i.actor)):
        rows.setdefault(incident.actor, []).append(incident)
    span = max(case.ts_last_ns - case.ts_first_ns, 1)
    detailed = {incident.incident_id for incident in case.incidents[:_DETAILED]}
    label_width = round(max(map(len, rows)) * _CHAR_WIDTH) + 12

    def x(ts_ns: int) -> float:
        return label_width + (ts_ns - case.ts_first_ns) / span * _PLOT_WIDTH

    axis_y = len(rows) * _ROW_HEIGHT + 4
    width, height = label_width + _PLOT_WIDTH + 10, axis_y + 24
    parts = [
        f'<div class="scroll"><svg viewBox="0 0 {width} {height}" width="{width}"'
        f' height="{height}" role="img" aria-label="Incidents over time, one row per host">'
    ]
    for row, (actor, incidents) in enumerate(rows.items()):
        top = row * _ROW_HEIGHT
        parts.append(f'<text x="0" y="{top + 15}">{html.escape(actor)}</text>')
        for incident in incidents:
            left = x(incident.ts_start_ns)
            bar_width = max(x(incident.ts_end_ns) - left, 3.0)
            tip = (
                f"{incident.incident_id}: {_clock(incident.ts_start_ns)} to"
                f" {_clock(incident.ts_end_ns)} UTC, {_count(incident.alerts, 'alert')},"
                f" {', '.join(incident.patterns) or 'no named pattern'}"
            )
            bar = (
                f'<rect x="{left:.1f}" y="{top + 4}" width="{bar_width:.1f}" height="14" rx="3"'
                f' fill="{_colour(incident)}"><title>{html.escape(tip)}</title></rect>'
            )
            if incident.incident_id in detailed:
                bar = f'<a href="#incident-{incident.incident_id}">{bar}</a>'
            parts.append(bar)
    parts.append(
        f'<line x1="{label_width}" y1="{axis_y}" x2="{label_width + _PLOT_WIDTH}"'
        f' y2="{axis_y}" stroke="#deddd8"/>'
    )
    for step in range(5):
        tick = label_width + step * _PLOT_WIDTH / 4
        anchor = ("start", "middle", "middle", "middle", "end")[step]
        label = _clock(case.ts_first_ns + span * step // 4)
        if span < _DAY_NS:
            label = label[11:]  # the caption below gives the date
        parts.append(
            f'<text x="{tick:.1f}" y="{axis_y + 16}" text-anchor="{anchor}">{label}</text>'
        )
    parts.append("</svg></div>")
    swatches = [*_PATTERN_COLOURS, ("none of the named patterns", _NO_PATTERN_COLOUR)]
    parts.append(
        '<p class="legend">Colour is the first pattern named: '
        + "".join(
            f'<span><span class="swatch" style="background:{colour}"></span>'
            f"{html.escape(name)}</span>"
            for name, colour in swatches
        )
        + "</p>"
    )
    parts.append(
        f"<p>Times are UTC, from {_clock(case.ts_first_ns)} to {_clock(case.ts_last_ns)}."
        " A bar runs from the incident's first alerted flow to the end of its last one."
        " Hover over a bar for its incident.</p>"
    )
    return parts


def _inline(text: str) -> str:
    """Escape, then turn the report's `code` and **bold** into tags, bold only outside code."""
    pieces = re.split(r"`([^`]*)`", html.escape(text))  # odd pieces were inside backticks
    return "".join(
        f"<code>{piece}</code>" if n % 2 else re.sub(r"\*\*(.+?)\*\*", r"<b>\1</b>", piece)
        for n, piece in enumerate(pieces)
    )


def render_html(case: Case) -> str:
    """The case report as one offline HTML page, with a timeline before the incident table."""
    # Converted from the Markdown so the two always say the same thing. Only what
    # `render_report` writes is handled, each construct on lines of its own.
    detailed = {incident.incident_id for incident in case.incidents[:_DETAILED]}
    lines = iter(render_report(case).split("\n"))
    title = f"Case report, run {case.run_id}"
    out = [
        "<!DOCTYPE html>",
        '<html lang="en">',
        f'<head><meta charset="utf-8"><title>{html.escape(title)}</title>'
        f"<style>{_STYLE}</style></head>",
        "<body>",
    ]
    open_block = ""  # "ul" or "table" while one is being written
    for line in lines:
        kind = "ul" if line.startswith("- ") else "table" if line.startswith("|") else ""
        if open_block and kind != open_block:
            out.append("</ul>" if open_block == "ul" else "</table></div>")
            open_block = ""
        if kind and not open_block:
            out.append("<ul>" if kind == "ul" else '<div class="scroll"><table>')
            open_block = kind
        if line.startswith("```"):
            block = []
            for inner in lines:
                if inner == "```":
                    break
                block.append(inner)
            out.append(f"<pre>{html.escape(chr(10).join(block))}</pre>")
        elif line.startswith("### "):
            incident_id = line.split("`")[1]
            anchor = html.escape(f"incident-{incident_id}")
            out.append(f'<h3 id="{anchor}">{_inline(line[4:])}</h3>')
        elif line.startswith("## "):
            if line == "## 4. Incidents" and detailed:
                out += _timeline(case)
            out.append(f"<h2>{_inline(line[3:])}</h2>")
        elif line.startswith("# "):
            out.append(f"<h1>{_inline(line[2:])}</h1>")
        elif kind == "ul":
            out.append(f"<li>{_inline(line[2:])}</li>")
        elif kind == "table":
            cells = [cell.strip() for cell in line.strip("|").split("|")]
            if set(cells[0]) == {"-"}:
                continue
            tag = "th" if out[-1].endswith("<table>") else "td"
            row = []
            for cell in cells:
                text = _inline(cell)
                if tag == "td" and cell.strip("`") in detailed and cell.startswith("`"):
                    text = f'<a href="#incident-{cell.strip("`")}">{text}</a>'
                row.append(f"<{tag}>{text}</{tag}>")
            out.append(f"<tr>{''.join(row)}</tr>")
        elif line:
            out.append(f"<p>{_inline(line)}</p>")
    out += ["</body>", "</html>", ""]
    return "\n".join(out)
