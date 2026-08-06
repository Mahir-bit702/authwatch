import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from authwatch.analyzer import AuthEvent, analyze_events, load_events


BASE = datetime(2026, 1, 1, tzinfo=timezone.utc)


def event(minutes=0, **overrides):
    values = {
        "timestamp": BASE + timedelta(minutes=minutes),
        "username": "analyst",
        "source_ip": "203.0.113.10",
        "success": False,
        "country": "MY",
    }
    values.update(overrides)
    return AuthEvent(**values)


class AnalyzerTests(unittest.TestCase):
    def test_detects_brute_force_once(self):
        events = [event(minutes=index) for index in range(7)]
        alerts = analyze_events(events)
        self.assertEqual([alert.rule for alert in alerts], ["BRUTE_FORCE"])

    def test_does_not_join_failures_from_different_ips(self):
        events = [event(minutes=index, source_ip=f"203.0.113.{index}") for index in range(6)]
        self.assertEqual(analyze_events(events), [])

    def test_detects_impossible_travel_and_new_country(self):
        events = [
            event(success=True, latitude=3.1390, longitude=101.6869, country="MY"),
            event(minutes=60, success=True, latitude=51.5072, longitude=-0.1276, country="GB"),
        ]
        rules = {alert.rule for alert in analyze_events(events)}
        self.assertEqual(rules, {"IMPOSSIBLE_TRAVEL", "NEW_COUNTRY"})

    def test_detects_blocklisted_ip(self):
        alerts = analyze_events([event(success=True)], malicious_ips={"203.0.113.10"})
        self.assertEqual(alerts[0].rule, "KNOWN_MALICIOUS_IP")

    def test_loads_and_validates_jsonl(self):
        payload = {
            "timestamp": "2026-01-01T00:00:00Z",
            "username": "analyst",
            "source_ip": "203.0.113.10",
            "success": True,
        }
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "events.jsonl"
            path.write_text(json.dumps(payload) + "\n", encoding="utf-8")
            self.assertEqual(len(load_events(path)), 1)


if __name__ == "__main__":
    unittest.main()
