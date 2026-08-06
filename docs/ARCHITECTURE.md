# AuthWatch 2.0 Architecture

AuthWatch is intentionally split into small, testable defensive components. The
system reads authentication evidence, normalizes it, generates explainable alerts,
correlates related signals, and presents the result through a localhost-only interface.

## Data flow

```mermaid
flowchart TD
    W[Windows Security log] -->|wevtutil, read-only| N[Normalizer]
    J[JSONL evidence] --> N
    N --> A[Detection engine]
    A --> M[Continuous monitor]
    A --> S[Story engine]
    M -->|new alerts only| S
    S --> D[Dashboard state]
    D --> H[127.0.0.1 HTTP server]
    H --> U[Incident Cinema UI]
    M --> L[JSONL alert history]
```

## Components

| Component | Responsibility |
|---|---|
| `analyzer.py` | Normalized event model, rule evaluation, risk scores, JSONL loading |
| `windows.py` | Queries and parses Windows events 4624 and 4625 without modifying them |
| `monitor.py` | Polling, alert fingerprinting, duplicate suppression, logging, notifications |
| `story.py` | Correlates co-occurring signals and attaches narrative, actions, and ATT&CK context |
| `dashboard.py` | Thread-safe state plus an explicit-route, localhost-only HTTP server |
| `dashboard_assets/` | Dependency-free HTML, CSS, and JavaScript incident interface |

## Trust boundaries

1. **Windows Security log:** requires administrator privileges and is treated as
   untrusted input. XML fields are normalized before analysis.
2. **JSONL files:** validated line-by-line. Invalid Boolean or required fields cause
   an explicit error rather than a partial result.
3. **Browser boundary:** only `127.0.0.1` is bound. The UI uses same-origin API calls
   and does not load third-party resources.
4. **Export boundary:** evidence leaves memory only when the user explicitly exports
   it or enables the JSONL alert history.

## Dashboard security controls

- Binds to `127.0.0.1`, never `0.0.0.0`.
- Serves a fixed allowlist of asset paths.
- Rejects unknown and traversal-style paths.
- Uses `Content-Security-Policy`, `X-Content-Type-Options`, and `Referrer-Policy`.
- Disables HTTP caching for incident evidence.
- Renders evidence with `textContent`, not HTML interpolation.
- Contains no external JavaScript, web fonts, analytics, or cloud calls.

## Detection model

Rules are deterministic and explainable. An alert records the timestamp, identity,
source address, rule, severity, score, and human-readable evidence. Alerts sharing
the same timestamp, identity, and source are grouped into one incident. Correlation
raises the incident score by four points per additional independent signal, capped
at 100.

MITRE ATT&CK mappings are contextual labels, not proof of attacker intent. Rules
without a defensible direct mapping are labeled as threat intelligence rather than
being forced into an ATT&CK technique.

## Operational limitations

- Monitoring state is in memory and resets when AuthWatch restarts.
- Alert history is append-only JSONL and is not cryptographically signed.
- The Windows collector polls rather than subscribing to the Event Log API.
- Local administrator privileges are powerful; users should close elevated VS Code
  after monitoring is complete.
- AuthWatch does not collect process, file, registry, or packet telemetry.
