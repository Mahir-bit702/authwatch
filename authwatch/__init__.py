"""AuthWatch: defensive authentication-log analysis."""

from .analyzer import Alert, AuthEvent, analyze_events, load_events

__all__ = ["Alert", "AuthEvent", "analyze_events", "load_events"]
__version__ = "1.0.0"
