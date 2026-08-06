# AuthWatch

![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)
[![Tests](https://github.com/Mahir-bit702/authwatch/actions/workflows/tests.yml/badge.svg)](https://github.com/Mahir-bit702/authwatch/actions/workflows/tests.yml)
![License](https://img.shields.io/badge/license-MIT-green)

AuthWatch is a lightweight blue-team tool that analyzes authentication logs and
flags suspicious login behavior. It uses explainable rules, requires no external
services, and is safe to run locally. On Windows, it can read genuine successful
and failed login events directly from the Security event log.

## What it detects

| Detection | Default severity | Why it matters |
|---|---:|---|
| Brute-force attempt | High | Repeated failures from one IP against one account |
| Impossible travel | Critical | Two successful logins require unrealistic travel speed |
| Known malicious IP | Critical | Source appears in a supplied blocklist |
| New country | Medium | Account succeeds from a country not previously observed |
| Admin login | Medium | Successful access to a privileged account |

## Quick start

```bash
git clone https://github.com/Mahir-bit702/authwatch.git
cd authwatch
python -m venv .venv
```

Activate the virtual environment:

```bash
# Windows PowerShell
.venv\Scripts\Activate.ps1

# Linux/macOS
source .venv/bin/activate
```

Install and analyze the included safe sample data:

```bash
python -m pip install -e .
authwatch samples/auth_events.jsonl --blocklist samples/blocklist.txt
```

For JSON output:

```bash
authwatch samples/auth_events.jsonl --json
```

AuthWatch returns exit code `1` when alerts are found, which makes it useful in
automated pipelines. Exit code `2` means the input or arguments were invalid.

## Scan real Windows login events

Open **PowerShell as Administrator**, enter the AuthWatch folder, and run:

```powershell
.venv\Scripts\python.exe -m pip install -e .
.venv\Scripts\python.exe -m authwatch --windows --minutes 60
```

This read-only command queries Windows Security event IDs `4624` (successful login)
and `4625` (failed login), normalizes them, and applies the same detection rules.
Change `60` to the number of minutes you want to inspect. Add a blocklist if needed:

```powershell
.venv\Scripts\python.exe -m authwatch --windows --minutes 1440 --blocklist samples\blocklist.txt
```

Windows login events do not normally contain country coordinates. Consequently,
country and impossible-travel detections require enriched JSONL data, while brute
force, blocklisted-IP, and administrator-login detection work directly.

## Continuous Windows monitoring

For continuous monitoring with desktop notifications, open VS Code as
**Administrator** and run:

```powershell
.venv\Scripts\python.exe -m authwatch --windows --watch --interval 15 --notify
```

AuthWatch checks the Security log every 15 seconds, suppresses duplicate alerts,
prints new alerts in the terminal, displays a best-effort Windows notification,
and appends evidence to `authwatch-alerts.jsonl`. Stop it safely with `Ctrl+C`.

To monitor without desktop notifications:

```powershell
.venv\Scripts\python.exe -m authwatch --windows --watch --interval 15
```

## Input format

Use newline-delimited JSON (JSONL), with one event per line:

```json
{"timestamp":"2026-07-13T08:00:00Z","username":"analyst","source_ip":"203.0.113.10","success":true,"country":"MY","latitude":3.139,"longitude":101.6869,"is_admin":false}
```

Required fields are `timestamp`, `username`, `source_ip`, and Boolean `success`.
Coordinates, country, and `is_admin` are optional.

## Run the tests

```bash
python -m unittest discover -s tests -v
```

## Project structure

```text
authwatch/
├── authwatch/          # Detection engine, Windows collector, and CLI
├── samples/            # Synthetic, safe demonstration logs
├── tests/              # Automated unit tests
└── .github/workflows/  # CI test workflow
```

## Ethics

This project is intended for defensive monitoring and authorized security work.
The sample IP addresses use documentation-only ranges and do not identify real systems.

## Roadmap

- Windows service or Scheduled Task installation
- Configurable YAML detection rules
- HTML dashboard export
- Optional GeoIP database integration

Contributions and suggestions are welcome.
