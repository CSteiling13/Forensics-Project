# Network Traffic Anomaly Detection

IT 360 final project by Carter Steiling and Grant Alexander.

This tool takes a packet capture and helps an investigator find the traffic worth looking at. It compares the capture against a capture of normal traffic, flags the flows that look unusual, groups them into incidents, and writes a report. For each incident the report gives the host, the times, why it was flagged, and a Wireshark filter that pulls up the exact packets.

The problem we wanted to solve: a capture can hold millions of packets. An investigator needs to know where to start looking, and has to be able to show where each finding came from.

## What it does

- Hashes the capture (SHA-256) before and after reading it, and never writes to it. The hash is carried into the flows, alerts, incidents and report.
- Reads pcap and pcapng files with our own parser and groups the packets into flows, which are two-way conversations.
- Scores every flow against the baseline with an anomaly detector. There are two: a simple statistical one we call `ecdf_tail`, and Isolation Forest from scikit-learn. Neither one uses IP addresses or port numbers as features, only whether a port is below 1024.
- Turns the highest scoring flows into alerts. Each alert says which features made the flow unusual and has a Wireshark display filter for its packets.
- Groups alerts from the same host into incidents, so a burst of 139,000 port-scan flows shows up as one incident.
- Writes a case report in Markdown and as a web page with a timeline of the incidents.
- Writes a custody log and a manifest with each case, so a reader can check what was done to the capture and that the output files are the ones the run wrote.
- Can measure itself against a labelled dataset to see what it catches and what it misses.
- Gives exactly the same output if you run it twice on the same machine, apart from the custody log and the manifest, which record the time of the run.

## Setup

You need Python 3.12 or newer.

The easy way is [uv](https://docs.astral.sh/uv/), which also installs the right Python version:

```bash
uv sync
uv run ntad --version
```

Or with pip:

```bash
python3 -m venv .venv            # Windows: py -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
pip install -e .
ntad --version
```

The commands below are written with `uv run ntad`. If you installed with pip, just type `ntad`.

## Demo

There are two small captures in `data/` so you can try it right away. It takes a few seconds.

```bash
uv run ntad flows data/demo-baseline.pcap -o baseline-flows.csv
uv run ntad investigate data/demo-suspect.pcap --baseline baseline-flows.csv -o case/
```

The first command turns the normal capture into flows. The second one examines the suspect capture against it. It should print 3,749 flows, 1,299 alerts and 20 incidents, and it writes `case/report.md` and `case/report.html`.

Section 4 of the report is the incident table. The top of it looks like this. We left out the incident ID column because the IDs can differ from machine to machine.

| # | Host | Start (UTC) | Lasted | Alerts | Hosts | Ports | Pattern |
|---|---|---|---|---|---|---|---|
| 1 | 10.20.0.66 | 2026-11-04 14:03:00 | 4 min 25 s | 1,274 | 1 | 1,024 | many ports on one host, many connections to one service |
| 2 | 10.20.0.33 | 2026-11-04 14:01:08 | 2 min 29 s | 3 | 3 | 1 | - |
| 3 | 10.20.0.35 | 2026-11-04 14:00:00 | 1 min 09 s | 2 | 2 | 1 | - |
| 4 | 10.20.0.29 | 2026-11-04 14:03:19 | 3 min 24 s | 2 | 2 | 1 | - |
| 5 | 10.20.0.27 | 2026-11-04 14:06:40 | 1 min 12 s | 2 | 2 | 1 | large total volume |

What's going on in it:

- Row 1 is the planted attacker, 10.20.0.66. It scanned 1,024 ports on the server 10.20.0.10 and then made 250 quick connections to its SSH port, which is what password guessing looks like.
- Row 5, 10.20.0.27, uploaded 120 MiB to an outside address.
- The rows in between are normal workstations that each had a few odd-looking flows. They show up because unusual doesn't always mean malicious.

Section 5 of the report has the details for each incident, including two Wireshark filters. To see the packets, open `data/demo-suspect.pcap` in Wireshark and paste in the filter under "All packets of this host" for incident 1. It should show 7,552 packets. Section 6 lists what the report can't tell you.

The demo captures are not real traffic. `data/make_demo_captures.py` generates ten minutes of made-up office traffic for each one, from a fixed seed so the files never change, and plants the scan, the SSH connections and the upload in the second. We made the planted traffic easy to spot on purpose, so the demo only shows what the output looks like. For how the tool does on real attacks, see Results below.

## Using it on your own captures

Use the same two commands with your own files: one capture of normal traffic for the baseline, and the capture you want to examine. `investigate` writes seven files into the output folder:

- `report.md` is the case report. Start here.
- `report.html` is the same report as one web page, with a timeline of the incidents before the incident table. It opens in a browser without internet.
- `incidents.json` has every incident with its host, times, counts, targets, pattern and packet filter.
- `alerts.jsonl` has one line per flagged flow, most unusual first, with the reasons and a packet filter.
- `flows.csv` has every flow in the capture.
- `custody.jsonl` has one line for each thing done to the capture (hashed, read, verified), with the time in UTC, the capture's SHA-256 and the tool version.
- `manifest.json` has the capture's name, size and SHA-256, the settings the run ID is made from, the start and end time, and the SHA-256 of each of the other six files. You can check those hashes with `ntad hash`.

The last two have the times in them, so they're the only files that change when you run the same command again.

Every incident and every alert has a `display_filter`. Paste it into Wireshark's filter bar with the capture open to see the packets behind it.

All the commands:

| Command | What it does |
|---|---|
| `ntad hash FILE...` | Name, size and SHA-256 of capture files |
| `ntad flows CAPTURE -o flows.csv` | Capture to flows |
| `ntad investigate CAPTURE --baseline FLOWS -o DIR` | Capture to flows, alerts, incidents and report |
| `ntad alerts FLOWS --baseline FLOWS --detector NAME --set NAME -o alerts.jsonl` | Just the alerts, from flows you already extracted, with a choice of detector |
| `ntad features FLOWS --set NAME -o features.csv` | The feature values for each flow, if you want to look at them |
| `ntad label FLOWS --dataset cicids2017 -o labels.csv` | Ground-truth label for each flow |
| `ntad evaluate --train-flows FLOWS --test-flows FLOWS --test-labels LABELS --detector NAME --set NAME -o report.json` | Detection rates against the labels |
| `ntad detectors` | Lists the detectors |

Every command has `--help`. If you give one a bad file it prints a one-line error and doesn't leave a half-written output behind.

## How it works

```
capture -> flows -> features -> scores -> alerts -> incidents -> report
```

The code is in `src/ntad/`, one file per step:

1. `integrity.py` hashes the capture before it's read and checks the hash again after.
2. `capture.py` and `flows.py` read the packets and group them into flows. A flow keeps counts of packets, bytes and TCP flags in each direction, plus timing.
3. `features.py` turns each flow into 40 numbers. 34 describe the flow itself and 6 describe what its two hosts were doing in the 60 seconds before it.
4. The detector (in `detectors/`) learns what those numbers normally look like from the baseline, then gives every flow in the capture a score.
5. `alerts.py` makes an alert out of any flow that scores higher than 99% of the baseline flows. It also picks the three features that were most unusual and builds the Wireshark filter.
6. `narrative.py` puts alerts from the same host into one incident if their flows start within five minutes of each other, and writes the report as Markdown and as a web page.

`pipeline.py` ties the steps together and `cli.py` is the command line. `manifest.py` builds the custody log and the manifest. `evaluation/` has the labelling rules and the scoring used for the results below. `contracts.py` has the record types the steps pass to each other, and `registry.py` is the interface the detectors share. It's all Python, with NumPy and scikit-learn.

There's more detail on every step in [docs/how-it-works.md](docs/how-it-works.md).

## Results

We tested it on CIC-IDS2017 [1], a public dataset with five days of traffic from a small office network. Monday is normal traffic only, and Tuesday through Friday have attacks in them. We used Monday as the baseline and ran the tool on the other four days with the same settings `investigate` uses. To know which flows were attacks we used the corrected labelling rules from [2].

This is the share of each attack's flows that got flagged:

| Day | Attack, as labelled by the rules from [2] | Flows | Flagged |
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

Patator is a password guessing tool, used here against FTP and SSH. Hulk and GoldenEye flood a web server with requests. Slowloris and Slowhttptest tie it up with slow ones.

So it's good at loud attacks like floods and port scans, where one host opens thousands of flows in a short time. It's bad at quiet ones: password guessing over FTP, SSH and a web login, SQL injection, and botnet check-ins. In those, every flow looks like a normal session. It catches part of GoldenEye (33%) and little of the two slow attacks (15% and 4%).

Between 1.1% and 1.7% of the normal flows on those days were flagged too. Flows that the labelling rules mark as "attempted", meaning they were part of an attack but didn't carry it out, aren't counted in the table.

We also tried Isolation Forest [3] with scikit-learn's default settings, averaged over five seeds. It did worse than `ecdf_tail` on Hulk, GoldenEye, the DDoS and both port scans (0.4% to 27%), better on Slowloris (66% against 4%), and about the same on Slowhttptest (19% against 15%). We didn't tune it, and its results changed a lot from seed to seed.

Two things to keep in mind about these numbers. They come from one dataset, and in it each flood and scan comes from just one or two addresses. Also, the threshold flags about 1% of normal flows on purpose, which would be a lot of alerts on a busy network.

We also checked our flow extraction against tshark. On the whole Friday capture, which is ten million packets, 397,137 of 397,139 conversations had exactly the same packet and byte counts in both tools. The details are in [docs/flow-validation.md](docs/flow-validation.md).

## Limitations

- Unusual isn't the same as malicious. Rare but normal activity gets flagged, and an attack that looks like normal traffic doesn't.
- It only looks at packet headers, sizes and timing, never the content. An attack that's only different in what it says, like SQL injection, is invisible to it.
- It needs a capture of normal traffic from the same network. Anything strange that's already in that capture gets treated as normal.
- It works on a capture file after the fact, not on live traffic, and it holds every flow in memory. The 8.8 GB Friday capture from CIC-IDS2017 took about three minutes and 2.5 GB of memory.
- Incidents are sorted by how many alerts they have, so a small but serious incident can end up far down the list.
- We only evaluated it on one dataset. The demo captures are made up, so they don't count as evidence that it detects anything.
- It remembers each fragmented packet until a new one between the same two hosts reuses its ID, or until its table of 4,096 packets fills up and it forgets the oldest half. If the first piece of that new packet wasn't captured, or arrives after its other pieces, those pieces get added to the old packet's flow. We accepted that so pieces that arrive late or twice get counted. Before, they were dropped, and that happened to 2 packets on the Friday capture. Nothing is forgotten because time has passed, so on a capture with few fragmented packets the reused ID can come hours later.

## What's in the repository

- `src/ntad/` is the tool.
- `tests/` has the tests. `tshark_comparison.py` is the script that compares our flows with tshark.
- `data/` has the two demo captures and the script that makes them. Real captures aren't in the repository.
- `docs/` has [how it works](docs/how-it-works.md) in more detail and the [tshark check](docs/flow-validation.md). The report and slides go here too.

These are the checks we run before pushing. They need `uv sync` first.

```bash
uv run ruff format --check .
uv run ruff check .
uv run mypy
uv run pytest
```

How we split up the work is in [CONTRIBUTING.md](CONTRIBUTING.md), and what's still open is in the [issues](../../issues).

## References

1. I. Sharafaldin, A. Habibi Lashkari and A. A. Ghorbani, "Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization", ICISSP 2018, pp. 108-116. This is the CIC-IDS2017 dataset.
2. L. Liu, G. Engelen, T. Lynar, D. Essam and W. Joosen, "Error Prevalence in NIDS datasets: A Case Study on CIC-IDS-2017 and CSE-CIC-IDS-2018", IEEE CNS 2022, pp. 254-262. Our labelling rules in `src/ntad/evaluation/cicids2017.toml` follow their corrected logic.
3. F. T. Liu, K. M. Ting and Z.-H. Zhou, "Isolation Forest", IEEE ICDM 2008, pp. 413-422.
4. Z. Li, Y. Zhao, X. Hu, N. Botta, C. Ionescu and G. H. Chen, "ECOD: Unsupervised Outlier Detection Using Empirical Cumulative Distribution Functions", IEEE Transactions on Knowledge and Data Engineering, 2022 (arXiv:2201.00382). `ecdf_tail` is a simpler version of the same idea.
