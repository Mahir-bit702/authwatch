"""AuthWatch: defensive authentication-log analysis."""

from .analyzer import Alert, AuthEvent, analyze_events, load_events
from .windows import collect_windows_events, parse_windows_events

__all__ = [
    "Alert",
    "AuthEvent",
    "analyze_events",
    "collect_windows_events",
    "load_events",
    "parse_windows_events",
]
__version__ = "1.1.0"
