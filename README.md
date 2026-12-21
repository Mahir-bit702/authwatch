# AuthWatch · Windows sign-in monitoring

AuthWatch turns Windows authentication events and JSONL records into incident timelines. It runs locally, shows the rules behind each alert and exports the evidence as JSON.

[![Tests](https://github.com/Mahir-bit702/authwatch/actions/workflows/tests.yml/badge.svg)](https://github.com/Mahir-bit702/authwatch/actions/workflows/tests.yml)
![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)
![Version](https://img.shields.io/badge/version-2.0.0-67e8f9)
![Privacy](https://img.shields.io/badge/privacy-local--only-6ee7b7)
![License](https://img.shields.io/badge/license-MIT-green)

[![AuthWatch synthetic replay. Eight events generated five alerts. Three alerts refer to one login, leaving three incidents for review.](docs/replay.svg)](docs/INVESTIGATION.md)

### [Case study · Why five alerts became three incidents](docs/INVESTIGATION.md)

Three alerts point to one sign-in from a new country. Two depend on the same location data. The walkthrough explains how the score reaches 100, which evidence to check next and why a high score alone cannot confirm a compromise.

[Detection rules](authwatch/analyzer.py) · [Correlation logic](authwatch/story.py) · [Tests](tests) · [Architecture](docs/ARCHITECTURE.md)

## Launch the cinematic demo

The demo uses only synthetic RFC 5737 documentation addresses, so it is safe to
show in class, an interview, or a portfolio recording.

```powershell
git clone https://github.com/Mahir-bit702/authwatch.git
cd authwatch
py -m venv .venv
.venv\Scripts\python.exe -m pip install -e .
.venv\Scripts\python.exe -m authwatch --demo --dashboard
```

AuthWatch opens `http://127.0.0.1:8765` and presents the incident as a replayable
three-act story. Use **Replay the incident** to reveal each scene and **Export
evidence** to download the complete local JSON evidence package.

## Monitor real Windows login activity

Open VS Code as **Administrator**, open this repository, and run:

```powershell
git pull
.venv\Scripts\python.exe -m pip install -e .
.venv\Scripts\python.exe -m authwatch --windows --watch --dashboard --interval 15 --notify
```

While the command is running, AuthWatch repeatedly reads the local Windows Security
log, updates the dashboard, suppresses duplicate alerts, shows best-effort desktop
notifications, and appends new evidence to `authwatch-alerts.jsonl`. Press `Ctrl+C`
to stop.

## How analysts use the dashboard

- **Incident Cinema:** replays authentication incidents as scenes instead of a wall of alerts.
- **Signal correlation:** combines simultaneous indicators into one higher-confidence incident.
- **MITRE ATT&CK context:** maps relevant detections to techniques such as T1110 and T1078.
- **Explainable risk:** every score is backed by named rules and preserved evidence.
- **Actionable response:** each incident includes concise analyst recommendations.
- **Offline by design:** dashboard binds only to `127.0.0.1`; no CDN, analytics, or cloud API.
- **Evidence export:** produces a portable JSON package for review or a portfolio demonstration.
- **Accessible demo mode:** tells the complete story without requiring Windows administrator access.

## Detection coverage

| Detection | Severity | Source | ATT&CK context |
|---|---:|---|---|
| Repeated failed logins | High | Windows event 4625 or JSONL | T1110 Brute Force |
| Successful administrator login | Medium | Windows event 4624 or JSONL | T1078 Valid Accounts |
| Known malicious IP | Critical | User-supplied blocklist | Threat-intelligence match |
| New login country | Medium | Enriched JSONL | T1078 Valid Accounts |
| Impossible travel | Critical | Enriched JSONL with coordinates | T1078 Valid Accounts |

Windows login events normally do not contain country coordinates. Therefore,
geographic detections require enriched JSONL input, while brute-force and privileged
login detection work directly with Windows Security telemetry.

## How it works

```mermaid
flowchart LR
    A[Windows 4624/4625<br>or JSONL] --> B[Normalization]
    B --> C[Detection rules]
    C --> D[Signal correlation]
    D --> E[Incident story +<br>MITRE context]
    E --> F[Local dashboard]
    E --> G[JSON evidence]
```

The dashboard server exposes only explicit assets and read-only state endpoints,
adds a restrictive Content Security Policy, disables caching, and rejects unknown
paths. Usernames and IP addresses are rendered as text rather than executable HTML.

## Other commands

Analyze the included JSONL sample in the terminal:

```powershell
.venv\Scripts\python.exe -m authwatch samples\auth_events.jsonl --blocklist samples\blocklist.txt
```

Scan the previous hour once without continuous monitoring:

```powershell
.venv\Scripts\python.exe -m authwatch --windows --minutes 60
```

Run continuous monitoring without the dashboard:

```powershell
.venv\Scripts\python.exe -m authwatch --windows --watch --interval 15 --notify
```

Generate machine-readable output:

```powershell
.venv\Scripts\python.exe -m authwatch samples\auth_events.jsonl --json
```

## Test the project

```powershell
.venv\Scripts\python.exe -m unittest discover -s tests -v
```

The test suite covers detection behavior, Windows XML parsing, Python 3.10 timestamp
compatibility, duplicate suppression, notifications, evidence logging, incident
correlation, dashboard security headers, the local API, and demo-mode integration.

## Project structure

```text
authwatch/
├── authwatch/
│   ├── analyzer.py          # Detection engine and risk scores
│   ├── windows.py           # Read-only Windows event collector
│   ├── monitor.py           # Continuous monitoring and notifications
│   ├── story.py             # Correlation and incident narrative engine
│   ├── dashboard.py         # Local-only API and HTTP server
│   └── dashboard_assets/    # Offline cinematic interface
├── docs/
│   ├── ARCHITECTURE.md      # Design and security boundaries
│   ├── DEMO.md              # 90-second portfolio walkthrough
│   ├── INVESTIGATION.md     # Reproducible synthetic case
│   └── replay.svg           # Alert correlation in the demo
├── samples/                 # Synthetic demonstration evidence
├── tests/                   # Automated regression suite
└── .github/workflows/       # Python 3.10 and 3.12 CI
```

## Scope and limitations

AuthWatch monitors authentication activity while it is running. It is not an
antivirus, EDR replacement, firewall, or automated blocking system. MITRE mappings
provide analyst context; they do not prove that an attacker used a technique.
False positives remain possible, and important decisions should always be verified
against additional evidence.

## Documentation

- [Synthetic sign-in investigation](docs/INVESTIGATION.md)
- [Architecture and security boundaries](docs/ARCHITECTURE.md)
- [90-second demonstration script](docs/DEMO.md)
- [Security policy](SECURITY.md)
- [Contributing guide](CONTRIBUTING.md)

## Roadmap

- Installable Windows service or Scheduled Task mode
- Signed HTML/PDF incident reports
- Optional offline GeoIP database enrichment
- Windows event bookmark persistence across restarts
- Configurable detection rules and organization-specific baselines

## Ethics

Use AuthWatch only on devices and logs you own or are explicitly authorized to
monitor. The project is defensive, read-only, and intentionally ships without
attack automation.

Released under the [MIT License](LICENSE).
