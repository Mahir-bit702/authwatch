import unittest
from datetime import datetime, timezone

from authwatch.analyzer import Alert
from authwatch.story import build_incidents


NOW = datetime(2026, 8, 6, tzinfo=timezone.utc)


def alert(rule: str, score: int) -> Alert:
    return Alert(
        timestamp=NOW,
        severity="CRITICAL" if score >= 85 else "MEDIUM",
        rule=rule,
        username="analyst",
        source_ip="203.0.113.10",
        risk_score=score,
        description=f"Evidence for {rule}",
    )


class StoryTests(unittest.TestCase):
    def test_correlates_signals_from_the_same_login(self):
        incidents = build_incidents([
            alert("NEW_COUNTRY", 55),
            alert("IMPOSSIBLE_TRAVEL", 90),
        ])
        self.assertEqual(len(incidents), 1)
        self.assertEqual(incidents[0].risk_score, 94)
        self.assertEqual(set(incidents[0].rules), {"NEW_COUNTRY", "IMPOSSIBLE_TRAVEL"})
        self.assertIn("Multiple independent signals", incidents[0].narrative)

    def test_maps_alerts_to_mitre_attack(self):
        incident = build_incidents([alert("BRUTE_FORCE", 80)])[0]
        self.assertEqual(incident.techniques[0]["id"], "T1110")
        self.assertEqual(incident.techniques[0]["name"], "Brute Force")

    def test_incident_ids_are_deterministic(self):
        first = build_incidents([alert("ADMIN_LOGIN", 45)])[0]
        second = build_incidents([alert("ADMIN_LOGIN", 45)])[0]
        self.assertEqual(first.incident_id, second.incident_id)


if __name__ == "__main__":
    unittest.main()
