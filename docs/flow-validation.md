# Checking our flows against tshark

The tool reads captures and builds flows with its own code, so we wanted to check its packet counting against something independent. We used tshark 4.6.4, which decodes packets with Wireshark's dissectors.

## What we compared

Both tools read the same capture. We group each tool's packets by conversation, meaning the two endpoints (address and port) and the IP protocol. Then for every conversation we compare the number of packets and the sum of the IP datagram lengths.

- On tshark's side, `tests/tshark_comparison.py` gets one line of fields per packet from tshark and groups them. Reassembly is turned off so each fragment keeps its own length. A later fragment is added to the conversation of the first fragment with the same addresses, protocol and identification. That's the same rule ntad uses, so for fragments the two sides aren't independent (see the limits below).
- On ntad's side, we take the flows from `FlowExtractor` and add together the flows that belong to one conversation.

One conversation can be several ntad flows, because ntad also ends a flow on an idle timeout, at the 1800 second cut, and after a TCP close. So we don't compare flow counts one to one. We show them next to tshark's count of TCP streams, which tshark splits by its own rule (a new SYN with a new sequence number).

## Results

| Capture | Packets (tshark / ntad) | Conversations | Identical packets and bytes | Differing |
|---|---|---|---|---|
| `data/demo-baseline.pcap` | 25,724 / 25,724 | 2,412 | 2,412 | 0 |
| `data/demo-suspect.pcap` | 44,907 / 44,907 | 3,684 | 3,684 | 0 |
| CIC-IDS2017 Monday, 13:00 to 13:30 UTC | 553,483 / 553,483 | 27,282 | 27,282 | 0 |
| CIC-IDS2017 Friday, 17:45 to 18:15 UTC (during the port scan) | 677,429 / 677,429 | 169,381 | 169,381 | 0 |
| CIC-IDS2017 Friday, whole capture (8.8 GB) | 9,944,187 / 9,944,187 | 397,139 | 397,139 | 0 |

In all five, every conversation tshark found is in ntad's flows, and the other way round. Both tools set aside the same number of non-IP frames (3,248, 3,501 and 53,687 in the three real captures).

The two demo captures are made by our own generator, so those rows are weak evidence. The real captures are the ones that count.

Fragmentation is rare in this traffic. The whole Friday capture has 98 fragmented datagrams with 196 later fragments, each half-hour slice has 6 with 12, and the demo captures have none.

For TCP on the whole Friday capture, tshark counts 348,829 streams and ntad has 349,232 TCP flows over 294,131 TCP conversations. Port pairs get reused during the day, and each tool splits a reused pair by its own rule.

## The two that differed before issue 27

The first run on the whole Friday capture found two conversations that differed. Both were Kerberos exchanges over UDP with one fragmented datagram. In both, ntad had one packet fewer (5 against 6).

This capture has some packets in it twice. In these two exchanges the order is: first fragment, first fragment again, last fragment, last fragment again. ntad forgot a fragmented datagram once its last fragment had arrived, so the second copy of the last fragment had nothing to join. We checked both exchanges by listing their fragments in tshark.

This was a bug in ntad, not something about the traffic. Any fragment that arrived after its datagram's last fragment was skipped, so a middle fragment that just arrived late would have been lost the same way. ntad did count what it skipped: its summary for this capture reported `"fragment": 2` under `skipped`. That's 2 packets out of 9,944,187.

We fixed it in issue 27. ntad now keeps a fragmented datagram after its last fragment, until a new first fragment reuses the identification or the table of 4,096 datagrams is full and the oldest half is forgotten, so late and duplicated fragments join their flow. The tests cover each order of arrival, and the tshark test has a case with the last fragment captured twice. The cost is that nothing is forgotten because time has passed. If a new datagram between the same two hosts reuses the identification, and its first fragment wasn't captured or arrives after its other fragments, those fragments are added to the old datagram's flow. On a capture with few fragmented datagrams the reused identification can come hours later.

After the fix we reran the comparison on the whole Friday capture. All 397,139 conversations match, both tools count 9,944,187 packets and 8,342,385,260 IP bytes, and ntad's summary no longer has any skipped fragments, only the 53,687 non-IP frames.

## What this doesn't check

- Where flows start and end, and why. We only compare the totals for each conversation, and a total can hide two errors that cancel out.
- Anything other than packets and bytes: direction, TCP flags, payload lengths, timestamps and the gaps between packets.
- The fragment rule itself. Both sides join a later fragment to its first one by addresses, protocol and identification. If that rule were wrong, both would be wrong together. With 98 fragmented datagrams in ten million packets, there isn't much evidence about fragments either way. IPv6 fragments were only tested on a capture we built for it.
- The choice of key. Both sides use the outer header for tunnelled packets and port 0 for protocols without ports, so all ICMP between two hosts is one conversation.
- Truncated and malformed packets. tshark counts a packet whose transport header is cut short, and ntad sets it aside as malformed. The real captures had none, so this never came up.
- IPv6 with a transport other than TCP, UDP, SCTP or ICMPv6. The script leaves those packets out and says how many. There were none here.
- Other framing. The real captures are plain Ethernet. We checked VLAN tags on a capture we built. MPLS, PPPoE, Linux cooked, loopback and raw IP weren't checked at all.
- Versions of tshark other than 4.6.4, apart from whatever version the automated tests find.

An earlier, separate check covers the display filters. For five flows of the Friday capture, the filter the tool writes for a flow selected exactly as many frames in tshark as the flow has packets.

## Running it again

You need tshark installed.

```bash
uv run python tests/tshark_comparison.py data/demo-suspect.pcap
```

It prints the counts above as JSON, with up to ten examples of any conversation that differs or only exists on one side. The demo captures take about two seconds. The whole Friday capture took a little over eight minutes and about 12 GB of memory at its peak.

`tests/test_tshark_comparison.py` runs the comparison on the suspect demo capture and on seven small captures we built to test awkward decoding: an ICMP error quoting the packet it answers, IPv4 and IPv6 fragments, IPv4 fragments with the last one captured twice, an IPv6 extension header, IPv4 inside IPv4, and a VLAN tag. Those tests are skipped if tshark isn't installed.
