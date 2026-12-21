# Investigating a sign-in from a new country

**Triage decision** · Review the 02:00 UTC sign-in first. Three rules flag the same successful login. The evidence supports an investigation, but it cannot establish who used the account.

This case uses the [synthetic events and sample blocklist](../authwatch/demo.py) shipped with AuthWatch. All times are UTC on 6 August 2026. The addresses, locations and account activity are demonstration data.

## Timeline

| Time | Observation | What it tells us |
| --- | --- | --- |
| 01:00 | `mahir` signs in from `203.0.113.10` with the country set to MY. | Establishes the first successful sign-in for this account in the sample. |
| 01:10–01:14 | Five failed attempts for `admin` from `198.51.100.44`. | The fifth failure reaches the configured threshold of five within ten minutes. The incident scores 80. |
| 02:00 | `mahir` signs in from `192.0.2.80` with the country set to GB. | The sample blocklist, country change and travel calculation all flag this event. The incident scores 100. |
| 02:05 | `admin` signs in successfully from `203.0.113.77`. | A privileged login scores 45. The source differs from the earlier failed attempts. |

## Why five alerts become three incidents

[The detection engine](../authwatch/analyzer.py) produces five alerts across eight events. [The correlation code](../authwatch/story.py) groups alerts by timestamp, username and source IP. Three alerts share all three fields at 02:00, so they become one incident, `AW-4C790B4A39A0`.

| Rule | Score | Reason |
| --- | ---: | --- |
| `KNOWN_MALICIOUS_IP` | 95 | The address appears in the supplied **demo** blocklist. |
| `IMPOSSIBLE_TRAVEL` | 90 | The coordinates imply roughly 10,546 km in one hour. |
| `NEW_COUNTRY` | 55 | GB has not appeared in an earlier successful sign-in for this account in the sample. |

The highest score is 95. Two additional alerts add four points each, so the cap brings 103 down to **100**. This score ranks work for review. It does not estimate the probability of compromise.

## What I would check next

1. **Validate the location evidence.** Both geographic alerts use the same enrichment data. A corporate VPN or a geolocation error could explain both. Compare the network with known egress addresses and check the accuracy of the location source.
2. **Corroborate the successful sign-in.** Match the timestamp to identity-provider records, device history and MFA results. Confirm the activity with the account owner through a trusted channel.
3. **Keep the administrator events separate.** The failed attempts and the later success involve different source addresses. Check for an approved task or a shared device before drawing a connection.

The sample stops at authentication. It contains no device history, MFA outcome or subsequent account actions, so the case remains **unconfirmed**.

## Reproduce the result

From the repository root with Python 3.10 or later, run

```sh
python -m authwatch --demo --dashboard
```

Choose **Replay the incident** and inspect the second scene. **Export evidence** saves the underlying incident and alert records as JSON. Expect eight events, five alerts and three incidents. The two critical alerts both belong to the 02:00 incident.

For a terminal-only check, run `python -m authwatch --demo --json`. The CLI returns exit code `1` when it finds alerts. The JSON report contains the alerts before grouping. See the [correlation tests](../tests/test_story.py) and [dashboard tests](../tests/test_dashboard.py) for the two layers.

The demo supplies country and coordinate fields. Raw Windows sign-in events alone do not provide this geographic context.

[Back to AuthWatch](../README.md)
