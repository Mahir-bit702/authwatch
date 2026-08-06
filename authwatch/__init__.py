"""AuthWatch: defensive authentication-log analysis."""

from .analyzer import Alert, AuthEvent, analyze_events, load_events
from .dashboard import DashboardState
from .monitor import MonitorCycle, monitor_windows_events
from .story import Incident, build_incidents
from .windows import collect_windows_events, parse_windows_events

__all__ = [
    "Alert",
    "AuthEvent",
    "DashboardState",
    "Incident",
    "MonitorCycle",
    "analyze_events",
    "build_incidents",
    "collect_windows_events",
    "load_events",
    "monitor_windows_events",
    "parse_windows_events",
]
__version__ = "2.0.0"
