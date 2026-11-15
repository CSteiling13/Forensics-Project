# Network Traffic Anomaly Detection

Final project for IT 360.

A digital forensics tool that reads a packet capture, finds the traffic that is unusual compared with a baseline of normal traffic, groups it into incidents, and writes a case report. Every statement in the report leads back to flows, to packets, and to the SHA-256 of the capture.

It answers the questions an investigator starts with: which hosts behaved abnormally, when, towards whom, how unusual it was, and where exactly the packets are.

## Team

- Carter Steiling
- Grant Alexander

## Features

- **Evidence integrity.** The capture is opened read-only, hashed before it is read and checked again afterwards. The flows, alerts, incidents and report all carry that hash.
- **Flow extraction.** Reads pcap and pcapng files directly and groups packets into two-way flows. Checked against tshark on ten million real packets.
- **Anomaly detection.** A statistical detector (`ecdf_tail`) and Isolation Forest, both trained only on the baseline. No address or port number is used as a feature.
- **Alerts with reasons.** Each alert names the flow, how unusual it is and why, and gives a Wireshark display filter that selects its packets in the original capture.
- **Incidents.** Alerts are grouped by host and time, so a port scan of 139,000 flows reads as one incident.
- **Case report.** A Markdown report: the evidence, the method, the incidents, the packets behind each, and what the analysis cannot show.
- **Evaluation.** With ground-truth labels, measures how much of each attack is caught and how many normal flows are flagged. Labelling rules for the CIC-IDS2017 dataset are included.
- **Repeatable.** On one machine, the same inputs give byte-identical output.

## How it works

```
capture -> flows -> features -> scores -> alerts -> incidents -> report
```

| Step | What happens | Code in `src/ntad/` |
|---|---|---|
| 1 | The capture is hashed, read without being changed, and hashed again | `integrity.py` |
| 2 | Packets are grouped into two-way flows, each with its packet, byte, flag and timing counts | `capture.py`, `flows.py` |
| 3 | Each flow becomes 40 numbers: 34 describe the flow itself, 6 describe what its two hosts were doing in the 60 seconds before | `features.py` |
| 4 | A detector learns what those numbers look like in the baseline, then scores every flow of the capture | `detectors/` |
| 5 | A flow that scores higher than 99% of the baseline flows becomes an alert, with the three features that made it unusual and a Wireshark filter | `alerts.py` |
| 6 | Alerts from one host whose flows start within five minutes of each other become one incident, and the report is written | `narrative.py` |

`pipeline.py` joins the steps and `cli.py` is the command line. `evaluation/` holds the labelling rules and the scoring against them. The detail of every step is in [docs/how-it-works.md](docs/how-it-works.md).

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

Both captures are synthetic. `data/make_demo_captures.py` builds them from a fixed seed: ten minutes of invented office traffic each, with the scan, the SSH connections and the upload planted in the second one. The planted traffic is easy to tell apart from the rest, on purpose. The captures show what the tool produces. How well it detects real attacks is under "How well it works" below.

## Running it on your own captures

Use the same two commands with your own files: a capture of normal traffic for the baseline, and the capture to examine.

`investigate` prints a summary and writes four files into `case/`:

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

## How well it works

Tested on CIC-IDS2017 [1], a public dataset of five days of traffic from a small office network. Monday has no attacks; Tuesday to Friday have scripted ones. The detector was trained on Monday and run on the other four days, with the settings `investigate` uses. Attack flows were identified with the corrected labelling rules of [2]. The table gives the share of each attack's flows that raised an alert.

| Day | Attack, as labelled in the dataset | Flows | Alerted |
|---|---|---|---|
| Tue | `FTP-Patator` | 3,991 | 0.0% |
| Tue | `SSH-Patator` | 2,961 | 0.0% |
| Wed | `DoS Hulk` | 158,513 | 98.9% |
| Wed | `DoS GoldenEye` | 7,494 | 32.6% |
| Wed | `DoS Slowloris` | 2,093 | 4.3% |
| Wed | `DoS Slowhttptest` | 1,407 | 14.9% |
| Wed | `Heartbleed` | 1 | 1 of 1 |
| Thu | `Infiltration - Portscan` | 74,667 | 99.0% |
| Thu | `Web Attack - Brute Force` | 73 | 2 of 73 |
| Thu | `Web Attack - XSS` | 18 | 17 of 18 |
| Thu | `Web Attack - SQL Injection` | 13 | 0 of 13 |
| Thu | `Infiltration` | 7 | 5 of 7 |
| Fri | `Portscan` | 160,428 | 99.6% |
| Fri | `DDoS` | 95,683 | 99.1% |
| Fri | `Botnet` | 736 | 36 of 736 |

Patator is a password-guessing tool, here against FTP and SSH. Hulk and GoldenEye flood a web server with requests. Slowloris and Slowhttptest tie it up with slow ones.

Of the normal flows on those four days, between 1.1% and 1.7% also raised an alert. Flows the labelling rules mark as attempts, which belong to an attack but did not carry it out, are left out of the table.

What it catches best is loud: floods and scans, where one host opens thousands of flows in a short time. What it misses is quiet: password guessing against FTP, SSH and a web login, SQL injection and botnet check-ins, where each flow looks like an ordinary session.

Isolation Forest [3] with scikit-learn's default settings, averaged over five seeds, did worse than `ecdf_tail` on Hulk, GoldenEye, the DDoS and both port scans (between 0.4% and 27%), and better on the two slow denial-of-service attacks (Slowloris 66% against 4%, Slowhttptest 19% against 15%). It has not been tuned, and its results varied widely from seed to seed.

Two cautions about these numbers. They come from one dataset, in which each flood and scan comes from one or two addresses. And the alert threshold lets through about 1% of normal flows by design, which on a busy network is a lot of alerts to read.

Separately, the flow extraction was checked against tshark: on the whole Friday capture, 397,137 of 397,139 conversations have identical packet and byte counts in both tools. See [docs/flow-validation.md](docs/flow-validation.md).

## Limitations

- **Unusual is not malicious.** An alert says a flow is rare compared with the baseline. Rare normal activity is flagged, and an attack that looks like normal traffic is not.
- **No content.** Only packet headers, sizes and timing are used. An attack that differs from normal traffic only in what it says, such as SQL injection, cannot be seen.
- **It needs a baseline.** A capture of normal traffic from the same network must be supplied, and anything unusual already in it is treated as normal.
- **Finished captures only.** It reads a capture file, not live traffic, and keeps every flow in memory. The 8.8 GB Friday capture of CIC-IDS2017, ten million packets, took about three minutes and 2.5 GB of memory.
- **Loud first.** Incidents are listed by number of alerts, so a small but serious incident can sit far down the list.
- **One dataset.** The evaluation above is the only one. The demonstration captures are synthetic and do not count as evidence of detection.
- **A known bug.** A piece of a fragmented packet that arrives after the packet's last piece is skipped instead of counted ([issue 27](../../issues/27)). On the Friday capture that is 2 packets in ten million.

## Repository layout

| Path | Content |
|---|---|
| `src/ntad/` | The tool |
| `tests/` | Unit and end-to-end tests. `tshark_comparison.py` checks flows against tshark |
| `data/` | Two synthetic demonstration captures and the script that builds them. Real captures are kept out of the repository |
| `docs/` | [How it works](docs/how-it-works.md) in detail, and the [check against tshark](docs/flow-validation.md). The written report and the slides go here |

## Development

The checks need the development tools, which `uv sync` installs.

```bash
uv run ruff format --check .
uv run ruff check .
uv run mypy
uv run pytest
```

How we split the work is in [CONTRIBUTING.md](CONTRIBUTING.md), and open work is in the [issues](../../issues).

## References

1. I. Sharafaldin, A. Habibi Lashkari and A. A. Ghorbani, "Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization", ICISSP 2018, pp. 108-116. The CIC-IDS2017 dataset.
2. L. Liu, G. Engelen, T. Lynar, D. Essam and W. Joosen, "Error Prevalence in NIDS datasets: A Case Study on CIC-IDS-2017 and CSE-CIC-IDS-2018", IEEE CNS 2022, pp. 254-262. The labelling rules in `src/ntad/evaluation/cicids2017.toml` follow their corrected logic.
3. F. T. Liu, K. M. Ting and Z.-H. Zhou, "Isolation Forest", IEEE ICDM 2008, pp. 413-422.
4. Z. Li, Y. Zhao, X. Hu, N. Botta, C. Ionescu and G. H. Chen, "ECOD: Unsupervised Outlier Detection Using Empirical Cumulative Distribution Functions", IEEE Transactions on Knowledge and Data Engineering (arXiv:2201.00382). `ecdf_tail` is a simpler relative of this method.

Built with Python, NumPy and scikit-learn. Wireshark and tshark were used to check the results.
