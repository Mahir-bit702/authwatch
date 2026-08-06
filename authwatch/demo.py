"""Synthetic authentication sequence used by the cinematic demo mode."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from .analyzer import AuthEvent


def demo_events() -> list[AuthEvent]:
    """Return safe RFC 5737 events that exercise AuthWatch's major detections."""
    start = datetime(2026, 8, 6, 1, 0, tzinfo=timezone.utc)
    events = [
        AuthEvent(start, "mahir", "203.0.113.10", True, "MY", 3.1390, 101.6869),
    ]
    events.extend(
        AuthEvent(
            start + timedelta(minutes=10 + minute),
            "admin",
            "198.51.100.44",
            False,
            "MY",
            is_admin=True,
        )
        for minute in range(5)
    )
    events.extend(
        [
            AuthEvent(
                start + timedelta(hours=1),
                "mahir",
                "192.0.2.80",
                True,
                "GB",
                51.5072,
                -0.1276,
            ),
            AuthEvent(
                start + timedelta(hours=1, minutes=5),
                "admin",
                "203.0.113.77",
                True,
                "MY",
                is_admin=True,
            ),
        ]
    )
    return events


def demo_blocklist() -> set[str]:
    return {"192.0.2.80"}
