"""Read-only collection of Windows authentication events."""

from __future__ import annotations

import os
import re
import subprocess
import xml.etree.ElementTree as ET
from datetime import datetime, timezone

from .analyzer import AuthEvent


WINDOWS_LOGIN_EVENT_IDS = {4624: True, 4625: False}
IGNORED_USERS = {
    "-",
    "ANONYMOUS LOGON",
    "DWM-1",
    "LOCAL SERVICE",
    "NETWORK SERVICE",
    "SYSTEM",
    "UMFD-0",
}


def collect_windows_events(*, minutes: int = 60, max_events: int = 5000) -> list[AuthEvent]:
    """Query successful and failed logins from the local Windows Security log."""
    if os.name != "nt":
        raise OSError("--windows is available only on Windows")
    if minutes < 1 or max_events < 1:
        raise ValueError("minutes and max-events must be positive")

    milliseconds = minutes * 60 * 1000
    query = (
        "*[System[(EventID=4624 or EventID=4625) "
        f"and TimeCreated[timediff(@SystemTime) <= {milliseconds}]]]"
    )
    command = [
        "wevtutil",
        "qe",
        "Security",
        f"/q:{query}",
        "/f:xml",
        "/e:Events",
        "/rd:true",
        f"/c:{max_events}",
    ]
    try:
        completed = subprocess.run(
            command,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=60,
            check=False,
        )
    except FileNotFoundError as exc:
        raise OSError("Windows event utility (wevtutil) was not found") from exc
    except subprocess.TimeoutExpired as exc:
        raise OSError("Windows Security log query timed out") from exc

    if completed.returncode != 0:
        details = (completed.stderr or completed.stdout).strip()
        if "denied" in details.lower() or "privilege" in details.lower():
            raise PermissionError(
                "Access to the Security log was denied. Open PowerShell as Administrator and retry."
            )
        raise OSError(f"Windows Security log query failed: {details or 'unknown error'}")
    return parse_windows_events(completed.stdout)


def parse_windows_events(xml_text: str) -> list[AuthEvent]:
    """Convert XML returned by wevtutil into normalized AuthWatch events."""
    if not xml_text.strip():
        return []

    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        # Some Windows versions return adjacent Event fragments without a root.
        fragments = re.sub(r"<\?xml[^>]*\?>", "", xml_text).strip()
        try:
            root = ET.fromstring(f"<Events>{fragments}</Events>")
        except ET.ParseError as exc:
            raise ValueError(f"Could not parse Windows event XML: {exc}") from exc

    event_nodes = [root] if _local_name(root.tag) == "Event" else [
        node for node in root.iter() if _local_name(node.tag) == "Event"
    ]
    events: list[AuthEvent] = []
    for node in event_nodes:
        parsed = _parse_event(node)
        if parsed is not None:
            events.append(parsed)
    return sorted(events, key=lambda event: event.timestamp)


def _parse_event(node: ET.Element) -> AuthEvent | None:
    system = _child(node, "System")
    if system is None:
        return None
    event_id_node = _child(system, "EventID")
    time_node = _child(system, "TimeCreated")
    if event_id_node is None or not event_id_node.text or time_node is None:
        return None

    try:
        event_id = int(event_id_node.text)
    except ValueError:
        return None
    if event_id not in WINDOWS_LOGIN_EVENT_IDS:
        return None

    system_time = time_node.attrib.get("SystemTime")
    if not system_time:
        return None
    timestamp = _parse_windows_timestamp(system_time)
    if timestamp.tzinfo is None:
        timestamp = timestamp.replace(tzinfo=timezone.utc)

    values: dict[str, str] = {}
    for candidate in node.iter():
        if _local_name(candidate.tag) != "Data":
            continue
        name = candidate.attrib.get("Name")
        if name:
            values[name] = candidate.text or ""

    username = values.get("TargetUserName", "").strip()
    if not username or username.upper() in IGNORED_USERS or username.endswith("$"):
        return None

    source_ip = _normalize_ip(values.get("IpAddress", ""))
    return AuthEvent(
        timestamp=timestamp,
        username=username,
        source_ip=source_ip,
        success=WINDOWS_LOGIN_EVENT_IDS[event_id],
        country="UNKNOWN",
        is_admin=username.casefold() in {"admin", "administrator"},
    )


def _normalize_ip(value: str) -> str:
    value = value.strip()
    if value.startswith("::ffff:"):
        return value[7:]
    if value in {"", "-", "::1", "127.0.0.1"}:
        return "LOCAL"
    return value


def _parse_windows_timestamp(value: str) -> datetime:
    """Parse Windows timestamps on Python 3.10, which accepts at most 6 fractional digits."""
    normalized = re.sub(r"(\.\d{6})\d+(?=Z|[+-]\d{2}:\d{2}$)", r"\1", value)
    timestamp = datetime.fromisoformat(normalized.replace("Z", "+00:00"))
    if timestamp.tzinfo is None:
        timestamp = timestamp.replace(tzinfo=timezone.utc)
    return timestamp


def _child(parent: ET.Element, name: str) -> ET.Element | None:
    return next((node for node in parent if _local_name(node.tag) == name), None)


def _local_name(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]
