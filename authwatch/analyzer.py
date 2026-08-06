"""Core detection logic for AuthWatch."""

from __future__ import annotations

import json
import math
from collections import defaultdict, deque
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Iterable


@dataclass(frozen=True)
class AuthEvent:
    timestamp: datetime
    username: str
    source_ip: str
    success: bool
    country: str = "UNKNOWN"
    latitude: float | None = None
    longitude: float | None = None
    is_admin: bool = False

    @classmethod
    def from_dict(cls, data: dict) -> "AuthEvent":
        required = {"timestamp", "username", "source_ip", "success"}
        missing = required - data.keys()
        if missing:
            raise ValueError(f"Missing required fields: {', '.join(sorted(missing))}")

        timestamp = datetime.fromisoformat(str(data["timestamp"]).replace("Z", "+00:00"))
        if timestamp.tzinfo is None:
            timestamp = timestamp.replace(tzinfo=timezone.utc)

        success = data["success"]
        if not isinstance(success, bool):
            raise ValueError("success must be true or false")

        return cls(
            timestamp=timestamp,
            username=str(data["username"]),
            source_ip=str(data["source_ip"]),
            success=success,
            country=str(data.get("country", "UNKNOWN")).upper(),
            latitude=_optional_float(data.get("latitude")),
            longitude=_optional_float(data.get("longitude")),
            is_admin=bool(data.get("is_admin", False)),
        )


@dataclass(frozen=True)
class Alert:
    timestamp: datetime
    severity: str
    rule: str
    username: str
    source_ip: str
    risk_score: int
    description: str

    def to_dict(self) -> dict:
        result = asdict(self)
        result["timestamp"] = self.timestamp.isoformat()
        return result


def _optional_float(value: object) -> float | None:
    if value is None or value == "":
        return None
    return float(value)


def load_events(path: str | Path) -> list[AuthEvent]:
    """Load newline-delimited JSON authentication events."""
    events: list[AuthEvent] = []
    with Path(path).open("r", encoding="utf-8") as handle:
        for line_number, line in enumerate(handle, start=1):
            if not line.strip():
                continue
            try:
                events.append(AuthEvent.from_dict(json.loads(line)))
            except (json.JSONDecodeError, TypeError, ValueError) as exc:
                raise ValueError(f"Invalid event on line {line_number}: {exc}") from exc
    return sorted(events, key=lambda event: event.timestamp)


def analyze_events(
    events: Iterable[AuthEvent],
    *,
    failure_threshold: int = 5,
    failure_window_minutes: int = 10,
    impossible_speed_kmh: float = 900.0,
    malicious_ips: set[str] | None = None,
) -> list[Alert]:
    """Analyze authentication events and return de-duplicated alerts."""
    malicious_ips = malicious_ips or set()
    recent_failures: dict[tuple[str, str], deque[datetime]] = defaultdict(deque)
    brute_force_alerted: set[tuple[str, str]] = set()
    known_countries: dict[str, set[str]] = defaultdict(set)
    previous_success: dict[str, AuthEvent] = {}
    alerts: list[Alert] = []

    for event in sorted(events, key=lambda item: item.timestamp):
        if event.source_ip in malicious_ips:
            alerts.append(_alert(event, "CRITICAL", "KNOWN_MALICIOUS_IP", 95,
                                 "Login originated from an IP on the supplied blocklist."))

        if not event.success:
            key = (event.username, event.source_ip)
            queue = recent_failures[key]
            queue.append(event.timestamp)
            cutoff = event.timestamp - timedelta(minutes=failure_window_minutes)
            while queue and queue[0] < cutoff:
                queue.popleft()
            if len(queue) >= failure_threshold and key not in brute_force_alerted:
                alerts.append(_alert(
                    event, "HIGH", "BRUTE_FORCE", 80,
                    f"{len(queue)} failed logins within {failure_window_minutes} minutes.",
                ))
                brute_force_alerted.add(key)
            continue

        if event.is_admin:
            alerts.append(_alert(event, "MEDIUM", "ADMIN_LOGIN", 45,
                                 "Successful login to a privileged account."))

        if known_countries[event.username] and event.country not in known_countries[event.username]:
            alerts.append(_alert(event, "MEDIUM", "NEW_COUNTRY", 55,
                                 f"First observed successful login from {event.country}."))

        previous = previous_success.get(event.username)
        speed = _travel_speed(previous, event) if previous else None
        if speed is not None and speed > impossible_speed_kmh:
            alerts.append(_alert(
                event, "CRITICAL", "IMPOSSIBLE_TRAVEL", 90,
                f"Required travel speed was approximately {speed:,.0f} km/h.",
            ))

        known_countries[event.username].add(event.country)
        previous_success[event.username] = event

    return sorted(alerts, key=lambda alert: (-alert.risk_score, alert.timestamp))


def _alert(event: AuthEvent, severity: str, rule: str, score: int, description: str) -> Alert:
    return Alert(event.timestamp, severity, rule, event.username, event.source_ip, score, description)


def _travel_speed(previous: AuthEvent, current: AuthEvent) -> float | None:
    coordinates = (previous.latitude, previous.longitude, current.latitude, current.longitude)
    if any(value is None for value in coordinates):
        return None
    elapsed_hours = (current.timestamp - previous.timestamp).total_seconds() / 3600
    if elapsed_hours <= 0:
        return None
    distance = _haversine(previous.latitude, previous.longitude, current.latitude, current.longitude)
    return distance / elapsed_hours


def _haversine(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    radius_km = 6371.0
    phi1, phi2 = math.radians(lat1), math.radians(lat2)
    delta_phi = math.radians(lat2 - lat1)
    delta_lambda = math.radians(lon2 - lon1)
    value = (
        math.sin(delta_phi / 2) ** 2
        + math.cos(phi1) * math.cos(phi2) * math.sin(delta_lambda / 2) ** 2
    )
    return radius_km * 2 * math.atan2(math.sqrt(value), math.sqrt(1 - value))
