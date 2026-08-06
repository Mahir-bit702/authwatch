import json
import tempfile
import unittest
from unittest import mock
from datetime import datetime, timedelta, timezone
from pathlib import Path

from authwatch.analyzer import AuthEvent
from authwatch.monitor import append_alert_log, monitor_windows_events, notify_windows


BASE = datetime.now(timezone.utc).replace(microsecond=0)


def failed_event(minute: int) -> AuthEvent:
    return AuthEvent(
        timestamp=BASE + timedelta(minutes=minute),
        username="guest",
        source_ip="198.51.100.44",
        success=False,
    )


class MonitorTests(unittest.TestCase):
    def test_does_not_repeat_the_same_alert_each_cycle(self):
        events = [failed_event(minute) for minute in range(5)]

        def collector(**_kwargs):
            return events

        cycles = list(
            monitor_windows_events(
                max_cycles=2,
                collector=collector,
                sleep=lambda _seconds: None,
            )
        )
        self.assertEqual(len(cycles[0].new_alerts), 1)
        self.assertEqual(len(cycles[1].new_alerts), 0)

    def test_records_alerts_as_jsonl(self):
        events = [failed_event(minute) for minute in range(5)]
        cycle = next(
            monitor_windows_events(max_cycles=1, collector=lambda **_kwargs: events)
        )
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "alerts.jsonl"
            append_alert_log(path, cycle.new_alerts)
            record = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual(record["rule"], "BRUTE_FORCE")
        self.assertEqual(record["source_ip"], "198.51.100.44")

    def test_launches_a_windows_notification(self):
        events = [failed_event(minute) for minute in range(5)]
        cycle = next(
            monitor_windows_events(max_cycles=1, collector=lambda **_kwargs: events)
        )
        with mock.patch("authwatch.monitor.os.name", "nt"), mock.patch(
            "authwatch.monitor.subprocess.Popen"
        ) as popen:
            shown = notify_windows(cycle.new_alerts)
        self.assertTrue(shown)
        self.assertEqual(popen.call_args.args[0][0], "powershell.exe")


if __name__ == "__main__":
    unittest.main()
