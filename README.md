# Network Traffic Anomaly Detection

A digital forensics tool that reads a packet capture, finds the traffic that is unusual against a baseline of normal traffic, groups it into incidents, and writes a case report in which every statement leads back to flows, packets and the capture's SHA-256.

It answers the questions an investigator starts with: which hosts behaved abnormally, when, towards whom, how unusual it was, and where exactly the packets are.

## Team

- Carter Steiling
- Grant Alexander

## Features

- **Evidence integrity.** The capture is opened read-only, hashed before it is read and checked again afterwards. Flows, alerts, incidents and the report each carry the SHA-256 of the capture they came from.
- **Flow extraction.** Reads pcap and pcapng directly (Ethernet, VLAN, MPLS, PPPoE, Linux cooked, loopback, raw IP; IPv4 and IPv6) and builds bidirectional flows with documented timeouts. About 85,000 packets per second on real traffic, in constant memory per open flow.
- **Anomaly detection.** Two detectors behind one interface: a statistical one (`ecdf_tail`) and Isolation Forest. Both learn from baseline flows only. No address or port number is used as a feature.
- **Alerts with reasons.** Each alert names the flow, its rank and score, the features that made it unusual and how rare each is in the baseline, and a Wireshark display filter that selects its packets in the original capture.
- **Incidents.** Alerts are grouped per initiating host and burst of activity, so a port scan of 139,000 flows reads as one incident with a start, an end, its targets and a pattern.
- **Case report.** A Markdown report generated from the incidents: evidence, method, incidents largest first, detail and packet filters for each, and what the analysis cannot show.
- **Evaluation.** With ground-truth labels (rules for CIC-IDS2017 are included), reports what share of each attack's flows alert and how many benign flows do.
- **Repeatable.** On one machine, the same capture, baseline and settings give byte-identical output and the same run ID. See Repeatability below for what can differ between machines.

## Setup

Requires Python 3.12 or later.

With [uv](https://docs.astral.sh/uv/), which installs the right Python version and the locked dependencies:

```bash
uv sync
uv run ntad --version
```

Or with pip, in a virtual environment:

```bash
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
pip install -e .
ntad --version
```

The examples below use `uv run ntad`; with the pip setup, type `ntad`.

## Try it

Two small captures are included, so the tool can be run straight after setup. It takes a few seconds.

```bash
uv run ntad flows data/demo-baseline.pcap -o baseline-flows.csv
uv run ntad investigate data/demo-suspect.pcap --baseline baseline-flows.csv -o case/
```

The second command prints a summary (3,749 flows, 1,299 alerts, 20 incidents) and writes `case/report.md`. Open it and look at:

- **Section 4, the incident table.** The first row is host 10.20.0.66 with 1,274 alerted flows and two patterns: many ports on one host, and many connections to one service. That is a scan of 1,024 ports on the server 10.20.0.10, followed by 250 short connections to its SSH port, the shape a password-guessing run has. The row for 10.20.0.27 carries the pattern large total volume: one upload of 120 MiB to an outside address.
- **Section 5, the detail for incident 1.** When it started and ended, what it contacted, which features of its flows were unusual and how rare each is in the baseline, and two Wireshark filters. Open `data/demo-suspect.pcap` in Wireshark and paste the filter under "All packets of this host": it selects the 7,552 packets of the incident.
- **Section 6**, what the report cannot show.

The other rows are ordinary workstations with a handful of unusual flows each. They are in the report because unusual is not the same as malicious.

Both captures are synthetic. `data/make_demo_captures.py` builds them from a fixed seed: ten minutes of invented office traffic each, with the scan, the SSH connections and the upload planted in the second one. The planted traffic is easy to tell apart from the rest, on purpose. They show what the tool produces; they say nothing about how well it detects real attacks. For that, see Evaluation below.

## Running it on your own captures

You need two captures: one of normal traffic for the baseline, and the one to examine.

```bash
# 1. Flows of the normal traffic, once.
uv run ntad flows normal.pcap -o baseline-flows.csv

# 2. Examine a capture against that baseline.
uv run ntad investigate suspect.pcap --baseline baseline-flows.csv -o case/
```

`investigate` uses `ecdf_tail` with the context features, prints a summary, and writes four files into `case/`:

| File | Content |
|---|---|
| `report.md` | The case report. Start here |
| `incidents.json` | Every incident: host, time span, counts, targets, pattern, packet filter |
| `alerts.jsonl` | One line per alerted flow, most anomalous first, with reasons and a packet filter |
| `flows.csv` | Every flow of the capture |

To look at the packets behind an incident or an alert, open the capture in Wireshark and paste its `display_filter` into the filter bar.

### All commands

| Command | Does |
|---|---|
| `ntad hash FILE...` | Name, size and SHA-256 of capture files |
| `ntad flows CAPTURE -o flows.csv` | Capture to flows |
| `ntad investigate CAPTURE --baseline FLOWS -o DIR` | Capture to flows, alerts, incidents and report |
| `ntad alerts FLOWS --baseline FLOWS --detector NAME --set NAME -o alerts.jsonl` | Alerts only, from flows already extracted, with a choice of detector |
| `ntad features FLOWS --set NAME -o features.csv` | Feature values per flow, for inspection. Its summary gives each column's definition |
| `ntad label FLOWS --dataset cicids2017 -o labels.csv` | Ground-truth label per flow |
| `ntad evaluate --train-flows FLOWS --test-flows FLOWS --test-labels LABELS --detector NAME --set NAME -o report.json` | Detection rates against labels |
| `ntad detectors` | Registered detectors |

Every command has `--help`. A bad input gives a one-line error and a non-zero exit code, and never a partial output file.

## Repository layout

| Path | Content |
|---|---|
| `src/ntad/` | The tool. One module per stage: `integrity`, `capture`, `flows`, `features`, `detectors/`, `alerts`, `narrative`, `evaluation/`, `pipeline`, `cli`, plus `contracts` (record types shared by all stages) and `registry` (the detector interface) |
| `tests/` | Unit and end-to-end tests. Their captures are built in code, apart from the two demonstration captures. `tshark_comparison.py` checks flows against tshark |
| `docs/` | The check of flow extraction against tshark. The written report and the slides go here |
| `data/` | Two synthetic demonstration captures and the script that builds them. Real captures are kept out of the repository |

## How it works

### Flows

`ntad flows` writes one row per bidirectional flow: the 5-tuple, start and end time, packet and byte counts, packet sizes and TCP flags per direction, gaps between packets, and why the flow ended. It never modifies the capture and checks its hash before and after.

A TCP flow idles out after 300 s, UDP and other protocols after 60 s, any flow is cut after 1800 s, and a closed TCP connection stops collecting packets 5 s after its FIN exchange or reset. Packets that cannot be placed in a flow are counted by reason in the summary. The capture must be in time order to within a second; one that is not is refused, and can be sorted into a copy with `reordercap`. The output is written to a temporary file and renamed, and the command refuses to write over the capture.

The packet accounting was checked against tshark: on the whole Friday capture of CIC-IDS2017, 397,137 of 397,139 conversations have identical packet and byte counts in both tools, and the two that differ are explained. See [docs/flow-validation.md](docs/flow-validation.md).

### Incidents and the case report

An incident is the alerts of one initiating host whose flows start no more than five minutes apart. It records its time span, counts, the hosts and services it contacted, the features its alerts cite most, and its three highest-ranked alerts. Its members are the lines of `alerts.jsonl` from that host that start between the incident's first and last start time. Its display filter selects every packet of that host in the time span, alerted or not.

A pattern is named when the counts reach a stated threshold: 100 or more distinct ports on one host, 20 or more hosts, 100 or more alerts to one service, or 100 MiB or more in total. Patterns describe what was counted, not intent. TCP flows that began without a SYN from the host are counted apart and left out of the pattern, because a reply recorded as a flow of its own makes the target look like the initiator: without this, a scanned server appears to be scanning.

The report closes with what flow metadata cannot show: content, people, attacks that look like ordinary traffic, and that an incident is a burst of unusual flows, not a finding that an attack took place.

On the Friday capture of CIC-IDS2017 (8.8 GB, 10 million packets) `investigate` takes about three minutes and turns 258,459 alerted flows into 434 incidents. The four largest are the dataset's port scans and its denial-of-service attack, from the attacking address.

### Flow features

`ntad features` writes one row of numbers per flow. Two sets exist so their effect can be measured:

- `flow` (34 columns) uses one flow alone: duration, packets, bytes and payload per direction, packet length mean, spread and maximum, the initiator's share of bytes, packet and byte rates, gaps between packets, SYN, FIN, RST and PSH flags, protocol, whether the responder answered, whether a TCP flow's initiator sent a SYN, and whether each port is below 1024.
- `flow_context` adds 6 columns describing the 60 seconds before the flow started: flows its initiator opened, distinct ports and hosts the initiator contacted, flows and distinct initiators reaching the responder, and flows to the same service. The window is the 60 seconds up to and including the flow's start, and the flow counts itself. These columns need every flow of the capture, not a sample.

Each column's definition is in `src/ntad/features.py`. No column is an address or a port number. Counts, byte totals, rates and times are stored as log(1 + x); packet lengths are in bytes. Nothing is fitted, so no statistics of test data can leak into training.

Limits of the features:

- The context columns describe a host's behaviour, and in a dataset where every attack comes from one machine that behaviour can single the machine out as well as an address would. Results for the two sets should be reported side by side.
- A TCP flow whose initiator sent no SYN is usually the continuation of a connection that was cut by a timeout. Its direction is a guess, so its per-direction columns may be swapped.
- Packet lengths are what the capture recorded. Where the capturing host used segmentation offload, a recorded packet can be far larger than anything sent on the wire, which shifts packet counts, lengths and gaps.

### Alerts

`ntad alerts` fits a detector on the baseline flows, scores the given flows, and writes those above the threshold as JSON lines, most anomalous first. The threshold is the score that `--share` of the baseline flows exceed (1% by default). `investigate` and `evaluate` set it the same way.

Each alert has:

- `rank` and `score`; rank 1 is the highest score in the run.
- the flow: ID, addresses, ports, protocol, start and end in UTC and in nanoseconds, packets and bytes.
- `evidence_sha256` of the capture the flow came from, and `run_id`.
- `reasons`: the three features of the flow furthest into the tails of the baseline flows, each with its value and `baseline_share`, the share of baseline flows, counting this one, at least that far into the same tail. They describe the flow whichever detector scored it; they are not a trace of that detector's reasoning.
- `display_filter`: a Wireshark display filter selecting the flow's packets in the original capture, by addresses, ports and time. ICMP errors that quote the flow's headers are kept out. Filters for flows without ports use the layer operator (`ip.src#1`), which older Wireshark versions do not have.

The run ID is the first 16 hex characters of a SHA-256 over the detector, feature set, seed, share, the versions of this program, Python, NumPy and scikit-learn, and for both sets of flows their evidence hashes, their number and a hash of their flow IDs and feature values. A change to any of those gives another ID. `--limit` is not part of it: it only shortens the file. The command prints these settings with the threshold and the number of alerts.

Checked with tshark 4.6.4 on the Friday capture of CIC-IDS2017: for five flows (TCP with 61 and with 2 packets, UDP, ICMP and SCTP) the filter selected exactly as many frames as the flow has packets. Not checked: other Wireshark versions, the GUI, IPv6 flows on real traffic.

Limits:

- When a datagram is fragmented, the filter selects only part of it, and which fragment depends on Wireshark's reassembly setting.
- The time bounds are inclusive, so a packet of the next flow on the same addresses and ports with the very same timestamp as this flow's last packet would be selected too.
- One alert is one flow, so a scan or flood produces as many alerts as it has flows: 258,459 of Friday's 543,174 flows with `ecdf_tail` and context features.

### Repeatability

On one machine the same inputs and settings give byte-identical files and the same run and incident IDs. Between machines, feature values and scores can differ in their last digits, because logarithms come from the system's maths library, and the IDs then differ. On the demonstration captures Windows and Linux gave the same 3,749 flows, 1,299 alerts and 20 incidents in the same order. Compare reports made on one machine.

### Evaluation

`ntad evaluate` fits a detector on one capture's flows, scores another's, and writes a JSON report. The protocol:

- The detector is fitted on the training flows only, which play the part of the baseline and are taken to be benign. With CIC-IDS2017 that is Monday.
- An alert is a score above a threshold, and the threshold is a quantile of the training scores: with `--share 0.01`, the score that 1% of training flows exceed. The test flows have no say in it, and the report shows the share of benign test flows that alert, which can differ from the target. The threshold is set on the same flows the detector was fitted on, which is reliable for a full capture and optimistic for a few hundred flows.
- Per attack label the report gives the share of its flows that alert, and the ROC-AUC of that label against benign flows. Overall it gives average precision and ROC-AUC.
- Flows labelled as attempted attacks are counted apart and left out of every other number.
- Each seed is a separate fit. The report gives the mean and the sample standard deviation over seeds (none for a single seed), and names the evidence hashes of the flows it used. The spread reflects the detector's randomness only, so one seed is enough for `ecdf_tail`, which has none.

Average precision and precision depend on how common attacks are in the test capture, so they cannot be compared between days. Recall per label at the threshold is the number to read first: a high ROC-AUC can go with no alerts at all.

### Dataset and ground truth

Development and evaluation use the CIC-IDS2017 packet captures (Sharafaldin, Habibi Lashkari and Ghorbani, ICISSP 2018): five days of traffic from a small office network, Monday benign and Tuesday to Friday with scripted attacks.

The labels that ship with that dataset have documented errors, so `ntad label` does not use them. It applies the corrected labelling logic of Liu, Engelen, Lynar, Essam and Joosen, "Error Prevalence in NIDS datasets: A Case Study on CIC-IDS-2017 and CSE-CIC-IDS-2018" (IEEE CNS 2022) to our own flows. Each rule is a time window for the flow's first packet plus endpoints, ports and bounds on a few counters; the rules are in `src/ntad/evaluation/cicids2017.toml` in the order of the published notebook, and the last rule that matches a flow decides. A flow no rule matches is `BENIGN`.

`labels.csv` has one row per flow: `flow_id`, `label`, and `attempted`. `attempted` is filled for flows that belong to an attack but did not carry it out, such as a handshake with no request, and holds the category number used by the labelling logic's authors. Whether those count as attacks is a choice for the evaluation, so they are kept apart.

Limits of the labels:

- The rules were written for flows cut by a different tool with different timeouts. Conditions on addresses, ports and start time carry over directly. Conditions on packet counts, payload totals and duration are applied to our flows as they are, and can fall differently where the two tools split a connection differently.
- One published exception is not applied: benign flows during the third port scan on Thursday identified by a largest payload of 408 bytes, which our flow records do not carry.
- A rule names the initiator and responder, so traffic the victim appears to start is not covered. That happens when a flow's first packets were not captured, and when a reply is recorded just before its request: a reset answering a scan probe can then form a one-packet flow of its own, from the victim, labelled `BENIGN`.

## Contributing

How we split work and avoid collisions is in [CONTRIBUTING.md](CONTRIBUTING.md). Open work is tracked in the [issues](../../issues).

## Development checks

These need the development tools, which `uv sync` installs.

```bash
uv run ruff format --check .
uv run ruff check .
uv run mypy
uv run pytest
```
