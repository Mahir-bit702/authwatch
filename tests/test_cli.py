import unittest
from unittest import mock

from authwatch.cli import main


class CliTests(unittest.TestCase):
    def test_demo_dashboard_seeds_incident_story(self):
        captured = {}

        def fake_serve(state, **kwargs):
            captured["snapshot"] = state.snapshot()
            captured["kwargs"] = kwargs
            return 0

        with mock.patch("authwatch.cli.serve_dashboard", side_effect=fake_serve):
            result = main(["--demo", "--dashboard", "--no-browser", "--port", "9000"])
        self.assertEqual(result, 0)
        self.assertGreaterEqual(captured["snapshot"]["incident_count"], 3)
        self.assertEqual(captured["snapshot"]["highest_risk"], 100)
        self.assertEqual(captured["kwargs"]["port"], 9000)

    def test_rejects_multiple_sources(self):
        with mock.patch("sys.stderr"):
            result = main(["events.jsonl", "--demo"])
        self.assertEqual(result, 2)

    def test_rejects_json_dashboard_combination(self):
        with mock.patch("sys.stderr"):
            result = main(["--demo", "--dashboard", "--json"])
        self.assertEqual(result, 2)


if __name__ == "__main__":
    unittest.main()
