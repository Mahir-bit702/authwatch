"""Local-only HTTP dashboard for AuthWatch incident replay."""

from __future__ import annotations

import json
import threading
import webbrowser
from collections import Counter
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

from .analyzer import Alert
from .monitor import MonitorCycle
from .story import build_incidents


ASSET_ROOT = Path(__file__).with_name("dashboard_assets")
ASSETS = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/index.html": ("index.html", "text/html; charset=utf-8"),
    "/styles.css": ("styles.css", "text/css; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
    "/logo.svg": ("logo.svg", "image/svg+xml"),
}


class DashboardState:
    """Thread-safe snapshot shared by the monitor and local dashboard."""

    def __init__(self, *, mode: str, source: str) -> None:
        self.mode = mode
        self.source = source
        self.started_at = datetime.now(timezone.utc)
        self.last_checked: datetime | None = None
        self.events_scanned = 0
        self.total_checks = 0
        self.error: str | None = None
        self._alerts: dict[tuple[str, datetime, str, str], Alert] = {}
        self._lock = threading.RLock()

    def seed(self, *, events_scanned: int, alerts: list[Alert]) -> None:
        with self._lock:
            self.events_scanned = events_scanned
            self.total_checks = 1
            self.last_checked = datetime.now(timezone.utc)
            self._store(alerts)

    def apply_cycle(self, cycle: MonitorCycle) -> None:
        with self._lock:
            self.events_scanned = cycle.events_scanned
            self.total_checks += 1
            self.last_checked = cycle.checked_at
            self.error = None
            self._store(list(cycle.new_alerts))

    def set_error(self, message: str) -> None:
        with self._lock:
            self.error = message
            self.last_checked = datetime.now(timezone.utc)

    def snapshot(self) -> dict:
        with self._lock:
            alerts = sorted(self._alerts.values(), key=lambda alert: alert.timestamp, reverse=True)
            incidents = build_incidents(alerts)
            severity_counts = Counter(alert.severity for alert in alerts)
            rule_counts = Counter(alert.rule for alert in alerts)
            technique_ids = {
                technique["id"]
                for incident in incidents
                for technique in incident.techniques
            }
            highest_risk = max((incident.risk_score for incident in incidents), default=0)
            return {
                "product": "AuthWatch // Incident Cinema",
                "version": "2.0.0",
                "mode": self.mode,
                "source": self.source,
                "status": "ERROR" if self.error else ("LIVE" if self.mode == "live" else "REPLAY"),
                "error": self.error,
                "started_at": self.started_at.isoformat(),
                "last_checked": self.last_checked.isoformat() if self.last_checked else None,
                "events_scanned": self.events_scanned,
                "total_checks": self.total_checks,
                "highest_risk": highest_risk,
                "alert_count": len(alerts),
                "incident_count": len(incidents),
                "severity_counts": dict(severity_counts),
                "rule_counts": dict(rule_counts),
                "mitre_technique_count": len(technique_ids),
                "alerts": [alert.to_dict() for alert in alerts],
                "incidents": [incident.to_dict() for incident in incidents],
            }

    def _store(self, alerts: list[Alert]) -> None:
        for alert in alerts:
            key = (alert.rule, alert.timestamp, alert.username, alert.source_ip)
            self._alerts[key] = alert
        if len(self._alerts) > 500:
            newest = sorted(self._alerts.items(), key=lambda item: item[1].timestamp, reverse=True)[:500]
            self._alerts = dict(newest)


class DashboardRequestHandler(BaseHTTPRequestHandler):
    state: DashboardState
    asset_root: Path = ASSET_ROOT

    def do_GET(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler API
        path = urlsplit(self.path).path
        if path == "/api/state":
            self._send_json(self.state.snapshot())
            return
        if path == "/api/health":
            snapshot = self.state.snapshot()
            self._send_json({"status": snapshot["status"], "version": snapshot["version"]})
            return
        asset = ASSETS.get(path)
        if asset is None:
            self._send_bytes(b"Not found", "text/plain; charset=utf-8", status=404)
            return
        filename, content_type = asset
        try:
            payload = (self.asset_root / filename).read_bytes()
        except OSError:
            self._send_bytes(b"Dashboard asset unavailable", "text/plain; charset=utf-8", status=500)
            return
        self._send_bytes(payload, content_type)

    def _send_json(self, value: dict) -> None:
        payload = json.dumps(value, separators=(",", ":")).encode("utf-8")
        self._send_bytes(payload, "application/json; charset=utf-8")

    def _send_bytes(self, payload: bytes, content_type: str, *, status: int = 200) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data:; connect-src 'self'; object-src 'none'; "
            "base-uri 'none'; frame-ancestors 'none'",
        )
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, _format: str, *_args: object) -> None:
        return


def create_dashboard_server(state: DashboardState, *, port: int = 8765) -> ThreadingHTTPServer:
    """Create a localhost-only dashboard server."""
    handler = type(
        "BoundDashboardHandler",
        (DashboardRequestHandler,),
        {"state": state, "asset_root": ASSET_ROOT},
    )
    return ThreadingHTTPServer(("127.0.0.1", port), handler)


def serve_dashboard(
    state: DashboardState,
    *,
    port: int = 8765,
    open_browser: bool = True,
) -> int:
    """Serve until interrupted; the dashboard is never exposed beyond localhost."""
    server = create_dashboard_server(state, port=port)
    actual_port = server.server_address[1]
    url = f"http://127.0.0.1:{actual_port}"
    print("\nAuthWatch Incident Cinema")
    print("=" * 72)
    print(f"Local dashboard: {url}")
    print("Privacy boundary: localhost only — security data never leaves this device.")
    print("Press Ctrl+C to stop.")
    if open_browser:
        threading.Timer(0.35, lambda: webbrowser.open(url)).start()
    try:
        server.serve_forever(poll_interval=0.25)
    except KeyboardInterrupt:
        print("\nDashboard stopped.")
    finally:
        server.server_close()
    return 0
