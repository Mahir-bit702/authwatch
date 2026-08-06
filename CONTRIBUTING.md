# Contributing to AuthWatch

AuthWatch welcomes defensive, explainable security improvements.

## Development setup

```bash
python -m venv .venv
python -m pip install -e .
python -m unittest discover -s tests -v
```

## Contribution principles

- Keep collection read-only and limited to authorized local evidence.
- Add tests for every detection or parser change.
- Document false-positive risks and operational limitations.
- Prefer standard-library solutions and offline functionality.
- Do not add credential attacks, persistence, evasion, exploitation, or destructive actions.
- Do not force ambiguous behavior into a MITRE ATT&CK mapping.
- Never include real credentials, tokens, private IP inventories, or production logs.

Open an issue before a large architectural change. Pull requests should explain the
defensive use case, evidence model, validation performed, and any privacy impact.
