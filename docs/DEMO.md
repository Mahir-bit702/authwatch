# AuthWatch 90-Second Portfolio Demo

## Preparation

From the repository folder, install AuthWatch and start the safe replay:

```powershell
.venv\Scripts\python.exe -m pip install -e .
.venv\Scripts\python.exe -m authwatch --demo --dashboard
```

## Suggested narration

**0–15 seconds — The problem**

> Security teams often receive isolated alerts with little context. I built AuthWatch
> to turn authentication evidence into an understandable incident story.

Show the threat posture, local-only indicator, and four summary metrics.

**15–40 seconds — Replay the incident**

Click **Replay the incident**.

> The first scene identifies a brute-force pattern. AuthWatch preserves the evidence,
> assigns an explainable risk score, and maps the behavior to MITRE ATT&CK T1110.

Move to the impossible-travel scene.

> Here, three independent signals converge: a blocklisted address, a new country,
> and impossible travel. Correlation raises the incident to a risk score of 100.

**40–65 seconds — Analyst value**

Show the recommended actions, MITRE coverage, and evidence ledger.

> Every incident tells the analyst what happened, why it matters, what evidence
> triggered it, and what to do next. It avoids pretending that a mapping proves intent.

**65–80 seconds — Real monitoring**

> Demo mode is synthetic and safe, but the same engine can continuously read genuine
> Windows Security events 4624 and 4625. It suppresses duplicates, creates desktop
> notifications, and stores a local JSONL audit trail.

**80–90 seconds — Privacy and proof**

Click **Export evidence**.

> The dashboard is dependency-free, binds only to localhost, and sends no telemetry
> to the cloud. The project includes automated testing on Python 3.10 and 3.12.

## Real-monitor command

Run VS Code as Administrator before demonstrating real Windows telemetry:

```powershell
.venv\Scripts\python.exe -m authwatch --windows --watch --dashboard --interval 15 --notify
```

Use only a device you own or are authorized to monitor.
