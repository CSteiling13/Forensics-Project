# Network Traffic Anomaly Detection

A pipeline that turns packet captures into flows, scores them for anomalousness, and produces a case report in which every statement traces back to source packets and an evidence hash.

**Status:** foundation only. Evidence hashing, shared record types, the detector plugin registry and a command-line stub exist with tests. Flow extraction, features, detectors, alerts and the report are not implemented yet.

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
uv run ntad detectors
```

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
