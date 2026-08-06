"""Continuous, read-only monitoring for Windows authentication events."""

from __future__ import annotations

import json
import math
import os
import subprocess
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Callable, Iterator

from .analyzer import Alert, analyze_events
from .windows import collect_windows_events


@dataclass(frozen=True)
class MonitorCycle:
    checked_at: datetime
    events_scanned: int
    new_alerts: tuple[Alert, ...]


def monitor_windows_events(
    *,
    interval_seconds: int = 15,
    failure_threshold: int = 5,
    failure_window_minutes: int = 10,
    max_events: int = 5000,
    malicious_ips: set[str] | None = None,
    max_cycles: int | None = None,
    collector: Callable[..., list] | None = None,
    sleep: Callable[[float], None] | None = None,
) -> Iterator[MonitorCycle]:
    """Yield new alerts while repeatedly scanning the Windows Security log."""
    if interval_seconds < 1:
        raise ValueError("interval must be positive")
    collector = collector or collect_windows_events
    sleep = sleep or time.sleep
    lookback_minutes = max(
        failure_window_minutes + 1,
        math.ceil(interval_seconds / 60) + 1,
    )
    emitted: dict[tuple[str, datetime, str, str], datetime] = {}
    cycles = 0

    while max_cycles is None or cycles < max_cycles:
        cutoff = datetime.now(timezone.utc) - timedelta(hours=24)
        emitted = {
            fingerprint: timestamp
            for fingerprint, timestamp in emitted.items()
            if timestamp >= cutoff
        }
        events = collector(minutes=lookback_minutes, max_events=max_events)
        alerts = analyze_events(
            events,
            failure_threshold=failure_threshold,
            failure_window_minutes=failure_window_minutes,
            malicious_ips=malicious_ips,
        )
        new_alerts: list[Alert] = []
        for alert in alerts:
            fingerprint = (alert.rule, alert.timestamp, alert.username, alert.source_ip)
            if fingerprint not in emitted:
                emitted[fingerprint] = alert.timestamp
                new_alerts.append(alert)

        yield MonitorCycle(
            checked_at=datetime.now(timezone.utc),
            events_scanned=len(events),
            new_alerts=tuple(new_alerts),
        )
        cycles += 1
        if max_cycles is None or cycles < max_cycles:
            sleep(interval_seconds)


def append_alert_log(path: str | Path, alerts: tuple[Alert, ...]) -> None:
    """Append new alerts as JSONL for later investigation."""
    if not alerts:
        return
    with Path(path).open("a", encoding="utf-8") as handle:
        for alert in alerts:
            handle.write(json.dumps(alert.to_dict(), separators=(",", ":")) + "\n")


def notify_windows(alerts: tuple[Alert, ...]) -> bool:
    """Show a best-effort Windows notification without third-party packages."""
    if os.name != "nt" or not alerts:
        return False

    highest = max(alerts, key=lambda alert: alert.risk_score)
    title = f"AuthWatch: {len(alerts)} new security alert{'s' if len(alerts) != 1 else ''}"
    message = (
        f"{highest.severity} {highest.rule}: {highest.username} from {highest.source_ip}"
    )[:240]
    script = r"""
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
$notice = New-Object System.Windows.Forms.NotifyIcon
$notice.Icon = [System.Drawing.SystemIcons]::Warning
$notice.BalloonTipTitle = $args[0]
$notice.BalloonTipText = $args[1]
$notice.Visible = $true
$notice.ShowBalloonTip(5000)
Start-Sleep -Seconds 6
$notice.Dispose()
"""
    creation_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        subprocess.Popen(
            [
                "powershell.exe",
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
                script,
                title,
                message,
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=creation_flags,
        )
    except OSError:
        return False
    return True
