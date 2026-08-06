import json
import threading
import unittest
from datetime import datetime, timezone
from pathlib import Path
from urllib.request import urlopen

from authwatch.analyzer import Alert
from authwatch.dashboard import DashboardState, create_dashboard_server


def alert(rule="BRUTE_FORCE", score=80):
    return Alert(
        timestamp=datetime(2026, 8, 6, tzinfo=timezone.utc),
        severity="HIGH",
        rule=rule,
        username="analyst",
        source_ip="203.0.113.10",
        risk_score=score,
        description="Five failed logins in ten minutes.",
    )


class DashboardTests(unittest.TestCase):
    def test_snapshot_contains_correlated_incidents(self):
        state = DashboardState(mode="replay", source="sample.jsonl")
        state.seed(events_scanned=8, alerts=[alert()])
        snapshot = state.snapshot()
        self.assertEqual(snapshot["events_scanned"], 8)
        self.assertEqual(snapshot["incident_count"], 1)
        self.assertEqual(snapshot["incidents"][0]["techniques"][0]["id"], "T1110")

    def test_local_server_exposes_state_with_security_headers(self):
        state = DashboardState(mode="replay", source="sample.jsonl")
        state.seed(events_scanned=8, alerts=[alert()])
        server = create_dashboard_server(state, port=0)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with urlopen(f"http://127.0.0.1:{server.server_address[1]}/api/state") as response:
                payload = json.loads(response.read())
                policy = response.headers["Content-Security-Policy"]
            self.assertEqual(payload["status"], "REPLAY")
            self.assertIn("frame-ancestors 'none'", policy)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)

    def test_unknown_routes_return_404(self):
        state = DashboardState(mode="replay", source="sample.jsonl")
        server = create_dashboard_server(state, port=0)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with self.assertRaises(Exception) as error:
                urlopen(f"http://127.0.0.1:{server.server_address[1]}/private-file")
            self.assertIn("404", str(error.exception))
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)

    def test_dashboard_assets_are_offline_and_render_evidence_safely(self):
        asset_root = Path(__file__).parents[1] / "authwatch" / "dashboard_assets"
        html = (asset_root / "index.html").read_text(encoding="utf-8")
        javascript = (asset_root / "app.js").read_text(encoding="utf-8")
        self.assertNotIn("https://", html)
        self.assertNotIn("http://", html)
        self.assertNotIn("innerHTML", javascript)
        self.assertIn("Every login", html)
        self.assertIn("exportEvidence", javascript)


if __name__ == "__main__":
    unittest.main()
