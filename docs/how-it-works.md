# How it works

These are our notes on how each step works, in more detail than the [README](../README.md).

## Flows

The tool reads pcap and pcapng captures. The packets can be framed as Ethernet, VLAN, MPLS, PPPoE, Linux cooked, loopback or raw IP, and can be IPv4 or IPv6. On our machine, `ntad flows` read the Friday capture of CIC-IDS2017 (ten million packets) in about two minutes, hashing included.

`ntad flows` writes one row for each flow. A flow covers both directions of a conversation. The row has the 5-tuple, the start and end time, packet and byte counts, packet sizes and TCP flags for each direction, the gaps between packets, and why the flow ended. The command never changes the capture, and it checks the capture's hash before and after.

These are the rules for when a flow ends:

- A TCP flow ends after 300 seconds with no packets.
- UDP and everything else ends after 60 seconds with no packets.
- Any flow is cut off after 1800 seconds.
- A closed TCP connection stops collecting packets 5 seconds after its FIN exchange or reset.

Packets that can't be put in a flow are counted by reason in the summary. The capture has to be in time order to within one second. If it isn't, the tool refuses it, and you can sort it into a copy with `reordercap`. The output is written to a temporary file and then renamed, and the command won't write over the capture.

We checked the packet counting against tshark. On the whole Friday capture of CIC-IDS2017, all 397,139 conversations have the same packet and byte counts in both tools. Two used to differ because of a bug with fragments that arrived after their datagram's last fragment, which we fixed. See [flow-validation.md](flow-validation.md).

## Flow features

`ntad features` writes one row of numbers for each flow. There are two sets, so we could measure what the extra columns add:

- `flow` has 34 columns and only looks at the flow itself: duration, packets, bytes and payload in each direction, the mean, spread and maximum of packet length, the initiator's share of the bytes, packet and byte rates, gaps between packets, SYN, FIN, RST and PSH flags, protocol, whether the responder answered, whether the initiator of a TCP flow sent a SYN, and whether each port is below 1024.
- `flow_context` adds 6 columns about the 60 seconds before the flow started: how many flows its initiator opened, how many different ports and hosts the initiator contacted, how many flows and different initiators reached the responder, and how many flows went to the same service. The window is the 60 seconds up to and including the flow's start, and the flow counts itself. These columns need every flow of the capture, not a sample.

Each column is defined in `src/ntad/features.py`. No column is an address or a port number. Counts, byte totals, rates and times are stored as log(1 + x), and packet lengths are in bytes. Nothing is fitted to the data here, so no statistics of the test data can leak into training.

Limits of the features:

- The context columns describe how a host behaves. In a dataset where every attack comes from one machine, that behaviour can single the machine out as well as its address would. The results in the README are for `flow_context` only, so keep that in mind when reading them.
- If the initiator of a TCP flow sent no SYN, the flow is usually the continuation of a connection that a timeout cut. Its direction is a guess, so its per-direction columns might be swapped.
- Packet lengths are whatever the capture recorded. If the capturing machine used segmentation offload, a recorded packet can be much bigger than anything actually sent on the wire. That shifts packet counts, lengths and gaps.

## Alerts

`ntad alerts` fits a detector on the baseline flows, scores the flows you give it, and writes the ones above the threshold as JSON lines, most anomalous first. The threshold is the score that `--share` of the baseline flows are above (1% by default). `investigate` and `evaluate` set it the same way.

Each alert has:

- `rank`, `score` and `method`. Rank 1 is the highest score in the run, and `method` is the detector that gave the score.
- The flow: its ID, addresses, ports, protocol, start and end (in UTC and in nanoseconds), packets and bytes.
- `evidence_sha256`, the hash of the capture the flow came from, and `run_id`.
- `reasons`: the three features of the flow that are furthest into the tails of the baseline flows. Each one has its value and a `baseline_share`, which is the share of baseline flows (counting this one) that are at least that far into the same tail. The reasons describe the flow no matter which detector scored it. They are not a trace of what the detector did.
- `display_filter`: a Wireshark display filter that selects the flow's packets in the original capture by addresses, ports and time. ICMP errors that quote the flow's headers are kept out. For flows without ports the filter uses the layer operator (`ip.src#1`), which older Wireshark versions don't have.

The run ID is the first 16 hex characters of a SHA-256. What goes into the hash: the detector, feature set, seed, share, the versions of this program, Python, NumPy and scikit-learn, and for both sets of flows their evidence hashes, how many there are, and a hash of their flow IDs and feature values. If any of those change, the ID changes. `--limit` isn't part of it, because it only shortens the file. The command prints these settings along with the threshold and the number of alerts.

We checked the filters with tshark 4.6.4 on the Friday capture of CIC-IDS2017. For five flows (TCP with 61 packets, TCP with 2 packets, UDP, ICMP and SCTP) the filter selected exactly as many frames as the flow has packets. We didn't check other Wireshark versions, the GUI, or IPv6 flows on real traffic.

Limits:

- If a datagram is fragmented, the filter only selects part of it, and which fragment depends on Wireshark's reassembly setting.
- The time bounds are inclusive. So if the next flow on the same addresses and ports has a packet with the very same timestamp as this flow's last packet, that packet gets selected too.
- One alert is one flow, so a scan or flood makes as many alerts as it has flows. On Friday that was 258,459 of 543,174 flows with `ecdf_tail` and the context features.

## Incidents and the case report

An incident is all the alerts from one initiating host whose flows start no more than five minutes apart. It records its time span, counts, the hosts and services it contacted, the features its alerts mention most, and its three highest-ranked alerts. Its members are the lines of `alerts.jsonl` from that host that start between the incident's first and last start time. Its display filter selects every packet of that host in the time span, whether it was alerted or not.

An incident gets a pattern when its counts reach a set threshold: 100 or more different ports on one host, 20 or more hosts, 100 or more alerts to one service, or 100 MiB or more in total. A pattern describes what was counted, not what the host intended. TCP flows that started without a SYN from the host are counted separately and left out of the pattern. The reason is that a reply recorded as its own flow makes the target look like the initiator, and without this rule a server that got scanned looks like it's doing the scanning.

Section 6 of the report says what flow metadata can't show: content, people, attacks that look like normal traffic, and that an incident is a burst of unusual flows, not a finding that an attack happened.

`report.html` is the same report as one web page. It's built from the Markdown report, so the two can't say different things. It adds a timeline under the Incidents heading, with one row per host and one bar per incident. The page has no scripts and loads nothing from the internet, and text that comes from the capture is escaped.

Each case also gets two files about the run itself. `custody.jsonl` has one line for each thing done to the capture (hashed, read, verified) with the time in UTC, the capture's SHA-256 and the tool version. `manifest.json` has the capture's name, size and hash, the settings the run ID is made from, when the run started and finished, and the SHA-256 of each of the other six files. It's written last, and only if every other file was written.

On the Friday capture of CIC-IDS2017 (8.8 GB, 10 million packets) `investigate` takes about three minutes and turns 258,459 alerted flows into 434 incidents. The four biggest are the dataset's port scans and its denial-of-service attack, from the attacking address.

## Repeatability

On one machine, the same inputs and settings give byte-identical files and the same run and incident IDs. The exceptions are `custody.jsonl` and `manifest.json`, which record the time of the run. Between machines, feature values and scores can differ in their last digits, because logarithms come from the system's maths library, and then the IDs are different too. On the demo captures, Windows and Linux gave the same 3,749 flows, 1,299 alerts and 20 incidents in the same order. So only compare reports that were made on the same machine.

## Evaluation

`ntad evaluate` fits a detector on the flows of one capture, scores the flows of another, and writes a JSON report. How it works:

- The detector is fitted only on the training flows. They play the part of the baseline and are taken to be benign. With CIC-IDS2017 that's Monday.
- An alert is a score above a threshold, and the threshold is a quantile of the training scores. With `--share 0.01` it's the score that 1% of training flows are above. The test flows have no say in it. The report shows what share of benign test flows alert, which can be different from the target. The threshold is set on the same flows the detector was fitted on. That's reliable for a full capture and optimistic for a few hundred flows.
- For each attack label, the report gives the share of its flows that alert and the ROC-AUC of that label against benign flows. Overall it gives average precision and ROC-AUC.
- Flows labelled as attempted attacks are counted separately and left out of every other number.
- Each seed is a separate fit. The report gives the mean and the sample standard deviation over the seeds (none for a single seed), and it names the evidence hashes of the flows it used. The spread only reflects the detector's randomness, so one seed is enough for `ecdf_tail`, which has none.

Average precision and precision depend on how common attacks are in the test capture, so they can't be compared between days. The number to read first is the recall for each label at the threshold, because a high ROC-AUC can go together with no alerts at all.

## Dataset and ground truth

We developed and evaluated the tool on the CIC-IDS2017 packet captures (Sharafaldin, Habibi Lashkari and Ghorbani, ICISSP 2018). It's five days of traffic from a small office network. Monday is benign and Tuesday to Friday have scripted attacks.

The labels that come with the dataset have documented errors, so `ntad label` doesn't use them. Instead it applies the corrected labelling logic of Liu, Engelen, Lynar, Essam and Joosen, "Error Prevalence in NIDS datasets: A Case Study on CIC-IDS-2017 and CSE-CIC-IDS-2018" (IEEE CNS 2022) to our own flows. Each rule is a time window for the flow's first packet, plus endpoints, ports and bounds on a few counters. The rules are in `src/ntad/evaluation/cicids2017.toml` in the same order as the published notebook, and the last rule that matches a flow decides its label. A flow that no rule matches is `BENIGN`.

`labels.csv` has one row per flow with `flow_id`, `label` and `attempted`. `attempted` is filled in for flows that belong to an attack but didn't carry it out, like a handshake with no request. It holds the category number that the authors of the labelling logic use. Whether those count as attacks is a decision for the evaluation, so we keep them separate.

Limits of the labels:

- The rules were written for flows cut by a different tool with different timeouts. Conditions on addresses, ports and start time carry over directly. Conditions on packet counts, payload totals and duration are applied to our flows as they are, and they can come out differently where the two tools split a connection differently.
- We don't apply one published exception: benign flows during the third port scan on Thursday that are identified by a largest payload of 408 bytes. Our flow records don't carry that value.
- A rule names the initiator and the responder, so traffic that the victim appears to start isn't covered. That happens when a flow's first packets weren't captured. It also happens when a reply is recorded just before its request: a reset answering a scan probe can then become a one-packet flow of its own, from the victim, labelled `BENIGN`.
