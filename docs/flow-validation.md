# Checking flow extraction against tshark

The tool reads captures and builds flows with its own code, so its packet accounting was compared with an independent reader: tshark 4.6.4, which decodes packets with Wireshark's dissectors.

## What is compared

Both tools read the same capture. Each tool's packets are grouped by conversation: the two endpoints (address and port) and the IP protocol. For every conversation the number of packets and the sum of IP datagram lengths are compared.

- tshark's side: one line of fields per packet, grouped by `tests/tshark_comparison.py`. Reassembly is turned off so that each fragment keeps its own length, and a later fragment is added to the conversation of the first fragment with the same addresses, protocol and identification, which is also what ntad does.
- ntad's side: the flows of `FlowExtractor`, with the flows of one conversation added together.

One conversation can be several ntad flows, because ntad also ends a flow on an idle timeout, on the 1800 s cut and after a TCP close. So flow counts are not compared one to one. They are shown beside tshark's count of TCP streams, which tshark splits by its own rule (a new SYN with a new sequence number).

## Results

| Capture | Packets (tshark / ntad) | Conversations | Identical packets and bytes | Differing |
|---|---|---|---|---|
| `data/demo-baseline.pcap` | 25,724 / 25,724 | 2,412 | 2,412 | 0 |
| `data/demo-suspect.pcap` | 44,907 / 44,907 | 3,684 | 3,684 | 0 |
| CIC-IDS2017 Monday, 13:00 to 13:30 UTC | 553,483 / 553,483 | 27,282 | 27,282 | 0 |
| CIC-IDS2017 Friday, 17:45 to 18:15 UTC (during the port scan) | 677,429 / 677,429 | 169,381 | 169,381 | 0 |
| CIC-IDS2017 Friday, whole capture (8.8 GB) | 9,944,187 / 9,944,185 | 397,139 | 397,137 | 2 |

Every conversation tshark found is in ntad's flows and the other way round, in all five. Both tools set aside the same number of non-IP frames (3,248, 3,501 and 53,687 in the three real captures).

TCP streams and flows on the whole Friday capture: tshark counts 348,829 streams; ntad has 349,232 TCP flows over 294,131 TCP conversations. Port pairs are reused during the day, and each tool splits a reused pair by its own rule.

## The two that differ

Both are Kerberos exchanges over UDP with one fragmented datagram, and in both ntad has one packet fewer (5 against 6).

This capture holds some packets twice. In these two exchanges the order is: first fragment, first fragment again, last fragment, last fragment again. ntad forgets a fragmented datagram once its last fragment has arrived, so the second copy of the last fragment finds nothing to join. ntad counts such packets instead of dropping them silently: its summary for this capture reports `"fragment": 2` under `skipped`. Checked for one of the two exchanges by listing its fragments in tshark.

That is 2 packets in 9,944,187.

## What this does not check

- Flow boundaries: when a flow starts and ends, and why. Only the totals per conversation are compared.
- Direction, TCP flags, payload lengths and the gaps between packets.
- IPv6 with a transport other than TCP, UDP, SCTP or ICMPv6: the script leaves those packets out. There were none in these captures.
- Captures with VLAN, MPLS, PPPoE or Linux cooked framing. The real captures here are plain Ethernet.
- Other versions of tshark.

An earlier, separate check covers the display filters: for five flows of the Friday capture, the filter the tool writes for a flow selected exactly as many frames in tshark as the flow has packets.

## Running it again

tshark must be installed.

```bash
uv run python tests/tshark_comparison.py data/demo-suspect.pcap
```

It prints the counts above as JSON, with up to ten examples of any conversation that differs or exists on one side only. The demonstration captures take about two seconds, the whole Friday capture about eight minutes.
