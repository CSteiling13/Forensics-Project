# Network Traffic Anomaly Detection

A pipeline that turns packet captures into flows, scores them for anomalousness, and produces a case report in which every statement traces back to source packets and an evidence hash.

**Status:** early. Evidence hashing, flow extraction from pcap and pcapng captures, and an Isolation Forest detector exist with tests. Feature engineering, alerting, evaluation and the report are not implemented yet, so nothing connects flows to the detector.

## Team

- TBD

## Setup

Requires [uv](https://docs.astral.sh/uv/), which installs the right Python version.

```bash
uv sync
uv run pytest
```

## Usage

```bash
uv run ntad hash path/to/capture.pcap
uv run ntad flows path/to/capture.pcap -o flows.csv
uv run ntad detectors
```

`ntad flows` writes one row per bidirectional flow: the 5-tuple, start and end time, packet and byte counts, packet sizes and TCP flags per direction, gaps between packets, and why the flow ended. It never modifies the capture and checks its hash before and after.

Flows follow the usual conventions: a TCP flow idles out after 300 s, UDP and other protocols after 60 s, any flow is cut after 1800 s, and a closed TCP connection stops collecting packets 5 s after its FIN exchange or reset. Packets that cannot be placed in a flow are counted by reason in the summary. The capture must be in time order to within a second; one that is not is refused, and can be sorted into a copy with `reordercap`. The output is written to a temporary file and renamed, and the command refuses to write over the capture.

Captures and datasets are never committed. Keep them outside the repository.

## Development checks

```bash
uv run ruff format --check .
uv run ruff check .
uv run mypy
uv run pytest
```

## Demo Video

TBD
