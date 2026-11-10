"""Compare ntad's flows with tshark's reading of the same capture.

Both tools' packets are grouped by conversation (the two endpoints and the protocol) and
the packets and IP bytes of each conversation are compared. Needs tshark.

    uv run python tests/tshark_comparison.py CAPTURE [--tshark PATH]
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import subprocess
import sys
from collections import Counter
from functools import lru_cache
from pathlib import Path
from typing import NamedTuple

from ntad.capture import ICMP, ICMPV6, SCTP, TCP, UDP
from ntad.flows import FlowExtractor
from ntad.integrity import IntegrityError, open_evidence, register_evidence

# Two (address, port) endpoints in sorted order, then the IP protocol number.
Conversation = tuple[tuple[str, int], tuple[str, int], int]
Totals = dict[Conversation, list[int]]  # packets, IP bytes

_FIELDS = (
    "frame.protocols", "ip.src", "ip.dst", "ip.proto", "ip.len", "ip.id", "ip.flags.mf",
    "ip.frag_offset", "ipv6.src", "ipv6.dst", "ipv6.plen", "ipv6.fraghdr.ident",
    "ipv6.fraghdr.more", "ipv6.fraghdr.offset", "tcp.stream",
    "tcp.srcport", "tcp.dstport", "udp.srcport", "udp.dstport", "sctp.srcport", "sctp.dstport",
)  # fmt: skip
_TRANSPORTS = {"tcp": TCP, "udp": UDP, "sctp": SCTP, "icmp": ICMP, "icmpv6": ICMPV6}
_SET = ("1", "True")  # how tshark prints a set flag, depending on its version
_EXAMPLES = 10


class TsharkView(NamedTuple):
    totals: Totals
    left_out: Counter[str]  # packets not put in a conversation, by reason
    fragmented_datagrams: int
    later_fragments: int  # joined to the conversation of their first fragment
    tcp_streams: int


@lru_cache(maxsize=65536)
def _canonical(address: str) -> str:
    return str(ipaddress.ip_address(address))


def _conversation(src: str, sport: int, dst: str, dport: int, proto: int) -> Conversation:
    first, second = sorted(((_canonical(src), sport), (_canonical(dst), dport)))
    return first, second, proto


def tshark_view(capture: Path, tshark: str) -> TsharkView:
    """Conversations as tshark sees them."""
    command = [
        tshark, "-n", "-r", "-", "-T", "fields", "-E", "occurrence=f",
        # Without reassembly a fragment keeps its own IP length and only the first has ports.
        "-o", "ip.defragment:FALSE", "-o", "ipv6.defragment:FALSE",
    ]  # fmt: skip
    for field in _FIELDS:
        command += ["-e", field]
    totals: Totals = {}
    left_out: Counter[str] = Counter()
    streams: set[str] = set()
    # Later fragments carry no ports. They are added to the conversation of the first
    # fragment with the same addresses, protocol and identification, which is also ntad's
    # rule, so this script cannot show that rule to be wrong. Entries are never removed.
    fragmented: dict[tuple[str, str, str, str], list[int]] = {}
    later_fragments = 0
    # tshark reads the capture from the file this process opened, not from its path: on one
    # machine tshark was refused a path that this process could read.
    with open_evidence(capture) as handle:
        try:
            process = subprocess.Popen(  # noqa: S603  no shell, fixed arguments
                command, stdin=handle, stdout=subprocess.PIPE, text=True
            )
        except FileNotFoundError:
            raise SystemExit(f"tshark not found: {tshark}") from None
    with process:
        assert process.stdout is not None
        for line in process.stdout:
            row = dict(zip(_FIELDS, line.rstrip("\n").split("\t"), strict=True))
            layers = row["frame.protocols"].split(":")
            version = next((name for name in layers if name in ("ip", "ipv6")), None)
            if version is None:
                left_out["not IP"] += 1
                continue
            if version == "ip":
                src, dst, size = row["ip.src"], row["ip.dst"], int(row["ip.len"])
                datagram = (src, dst, row["ip.proto"], row["ip.id"])
                more, offset = row["ip.flags.mf"], row["ip.frag_offset"]
            else:
                src, dst, size = row["ipv6.src"], row["ipv6.dst"], 40 + int(row["ipv6.plen"])
                datagram = (src, dst, "", row["ipv6.fraghdr.ident"])
                more, offset = row["ipv6.fraghdr.more"], row["ipv6.fraghdr.offset"]
            if offset not in ("", "0"):
                if datagram in fragmented:
                    fragmented[datagram][0] += 1
                    fragmented[datagram][1] += size
                    later_fragments += 1
                else:
                    left_out["later fragment without its first"] += 1
                continue
            # The transport is the first layer after IP, past any IPv6 extension headers.
            # Anything further in, such as the packet an ICMP error quotes, is not it.
            after_ip = layers[layers.index(version) + 1 :]
            transport = next((name for name in after_ip if not name.startswith("ipv6.")), "")
            if transport in _TRANSPORTS:
                proto = _TRANSPORTS[transport]
            elif version == "ip":
                proto = int(row["ip.proto"])
            else:
                left_out["IPv6 with a transport this script does not map"] += 1
                continue
            sport = dport = 0
            if proto in (TCP, UDP, SCTP):
                ports = row[f"{transport}.srcport"], row[f"{transport}.dstport"]
                if "" in ports:
                    left_out["transport header not decoded"] += 1
                    continue
                sport, dport = int(ports[0]), int(ports[1])
            entry = totals.setdefault(_conversation(src, sport, dst, dport, proto), [0, 0])
            entry[0] += 1
            entry[1] += size
            if more in _SET:
                fragmented[datagram] = entry
            if proto == TCP:
                streams.add(row["tcp.stream"])
    if process.returncode:
        raise SystemExit(f"tshark exited with status {process.returncode}")
    return TsharkView(totals, left_out, len(fragmented), later_fragments, len(streams))


def ntad_view(capture: Path) -> tuple[Totals, dict[str, int], int]:
    """The same conversations from ntad's flows, what it skipped, and its TCP flows."""
    extractor = FlowExtractor(register_evidence(capture))
    totals: Totals = {}
    tcp_flows = 0
    for flow in extractor.flows(capture):
        key = flow.key
        conversation = _conversation(key.src_ip, key.src_port, key.dst_ip, key.dst_port, key.proto)
        entry = totals.setdefault(conversation, [0, 0])
        entry[0] += flow.packets
        entry[1] += flow.fwd.bytes + flow.bwd.bytes
        tcp_flows += key.proto == TCP
    return totals, dict(extractor.stats.skipped), tcp_flows


def compare(capture: Path, tshark: str) -> dict[str, object]:
    view = tshark_view(capture, tshark)
    theirs = view.totals
    ours, skipped, tcp_flows = ntad_view(capture)
    both = theirs.keys() & ours.keys()
    differing = sorted(key for key in both if theirs[key] != ours[key])

    def show(key: Conversation) -> str:
        (a, a_port), (b, b_port), proto = key
        return f"{a}:{a_port} <-> {b}:{b_port} proto {proto}"

    return {
        "capture": capture.name,
        "tshark": {
            "conversations": len(theirs),
            "packets": sum(packets for packets, _ in theirs.values()),
            "ip_bytes": sum(size for _, size in theirs.values()),
            "tcp_streams": view.tcp_streams,
            "fragmented_datagrams": view.fragmented_datagrams,
            "later_fragments": view.later_fragments,
            "left_out": dict(sorted(view.left_out.items())),
        },
        "ntad": {
            "conversations": len(ours),
            "packets": sum(packets for packets, _ in ours.values()),
            "ip_bytes": sum(size for _, size in ours.values()),
            "tcp_flows": tcp_flows,
            "tcp_conversations": sum(key[2] == TCP for key in ours),
            "skipped": dict(sorted(skipped.items())),
        },
        "conversations_in_both": len(both),
        "identical_packets_and_bytes": len(both) - len(differing),
        "differing": [
            {"conversation": show(key), "tshark": theirs[key], "ntad": ours[key]}
            for key in differing[:_EXAMPLES]
        ],
        "differing_total": len(differing),
        "only_tshark": [show(key) for key in sorted(theirs.keys() - ours.keys())[:_EXAMPLES]],
        "only_tshark_total": len(theirs.keys() - ours.keys()),
        "only_ntad": [show(key) for key in sorted(ours.keys() - theirs.keys())[:_EXAMPLES]],
        "only_ntad_total": len(ours.keys() - theirs.keys()),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("capture", type=Path)
    parser.add_argument("--tshark", default="tshark", help="tshark program to run")
    args = parser.parse_args()
    try:
        result = compare(args.capture, args.tshark)
    except IntegrityError as exc:
        raise SystemExit(f"error: {exc}") from None
    print(json.dumps(result, indent=2))  # noqa: T201
    return 0


if __name__ == "__main__":
    sys.exit(main())
