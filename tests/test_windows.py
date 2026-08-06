import unittest

from authwatch.analyzer import analyze_events
from authwatch.windows import parse_windows_events


def windows_event(event_id: int, minute: int, username: str, ip_address: str) -> str:
    return f"""
    <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
      <System>
        <EventID>{event_id}</EventID>
        <TimeCreated SystemTime="2026-08-06T02:{minute:02d}:00.0000000Z" />
      </System>
      <EventData>
        <Data Name="TargetUserName">{username}</Data>
        <Data Name="IpAddress">{ip_address}</Data>
      </EventData>
    </Event>
    """


class WindowsEventTests(unittest.TestCase):
    def test_parses_successful_and_failed_logins(self):
        xml = "<Events>" + windows_event(4624, 0, "mahir", "203.0.113.5") + \
            windows_event(4625, 1, "guest", "198.51.100.2") + "</Events>"
        events = parse_windows_events(xml)
        self.assertEqual(len(events), 2)
        self.assertTrue(events[0].success)
        self.assertFalse(events[1].success)

    def test_real_windows_events_feed_the_brute_force_rule(self):
        xml = "<Events>" + "".join(
            windows_event(4625, minute, "admin2", "198.51.100.44")
            for minute in range(5)
        ) + "</Events>"
        alerts = analyze_events(parse_windows_events(xml))
        self.assertEqual([alert.rule for alert in alerts], ["BRUTE_FORCE"])

    def test_ignores_windows_machine_accounts(self):
        xml = "<Events>" + windows_event(4624, 0, "DESKTOP-ABC$", "-") + "</Events>"
        self.assertEqual(parse_windows_events(xml), [])

    def test_handles_adjacent_event_fragments(self):
        xml = windows_event(4625, 0, "guest", "::ffff:203.0.113.9").replace(
            ".0000000Z", ".1234567Z"
        )
        events = parse_windows_events(xml)
        self.assertEqual(events[0].source_ip, "203.0.113.9")
        self.assertEqual(events[0].timestamp.microsecond, 123456)


if __name__ == "__main__":
    unittest.main()
