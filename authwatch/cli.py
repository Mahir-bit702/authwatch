"""Command-line interface for AuthWatch."""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path

from .analyzer import analyze_events, load_events
from .monitor import append_alert_log, monitor_windows_events, notify_windows
from .windows import collect_windows_events


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="authwatch",
        description="Detect suspicious behavior in authentication logs.",
    )
    parser.add_argument("log_file", nargs="?", help="Path to a newline-delimited JSON log file")
    parser.add_argument(
        "--windows",
        action="store_true",
        help="Read real login events from the local Windows Security log",
    )
    parser.add_argument("--minutes", type=int, default=60, help="Windows history to scan")
    parser.add_argument("--max-events", type=int, default=5000, help="Maximum Windows events to read")
    parser.add_argument("--watch", action="store_true", help="Continuously monitor Windows logins")
    parser.add_argument("--interval", type=int, default=15, help="Watch interval in seconds")
    parser.add_argument("--notify", action="store_true", help="Show Windows desktop notifications")
    parser.add_argument(
        "--alert-log",
        default="authwatch-alerts.jsonl",
        help="JSONL file used to record new live alerts",
    )
    parser.add_argument("--json", action="store_true", help="Output machine-readable JSON")
    parser.add_argument("--blocklist", help="Optional file containing one malicious IP per line")
    parser.add_argument("--failure-threshold", type=int, default=5)
    parser.add_argument("--window", type=int, default=10, help="Failure window in minutes")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if (
        args.failure_threshold < 2
        or args.window < 1
        or args.minutes < 1
        or args.max_events < 1
        or args.interval < 1
    ):
        print("error: numeric options must be positive and threshold must be >= 2", file=sys.stderr)
        return 2
    if args.watch and not args.windows:
        print("error: --watch requires --windows", file=sys.stderr)
        return 2
    if args.notify and not args.watch:
        print("error: --notify requires --watch", file=sys.stderr)
        return 2
    if args.windows and args.log_file:
        print("error: choose either --windows or a JSONL log file, not both", file=sys.stderr)
        return 2
    if not args.windows and not args.log_file:
        print("error: provide a JSONL log file or use --windows", file=sys.stderr)
        return 2

    try:
        malicious_ips = _load_blocklist(args.blocklist)
        if args.watch:
            return _run_windows_monitor(args, malicious_ips)
        if args.windows:
            events = collect_windows_events(minutes=args.minutes, max_events=args.max_events)
            source = f"Windows Security log (last {args.minutes} minutes)"
        else:
            events = load_events(args.log_file)
            source = str(args.log_file)
        alerts = analyze_events(
            events,
            failure_threshold=args.failure_threshold,
            failure_window_minutes=args.window,
            malicious_ips=malicious_ips,
        )
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps({"events_analyzed": len(events), "alerts": [a.to_dict() for a in alerts]}, indent=2))
    else:
        _print_report(len(events), alerts, source=source)
    return 1 if alerts else 0


def _run_windows_monitor(args: argparse.Namespace, malicious_ips: set[str]) -> int:
    print("\nAuthWatch Live Windows Monitor")
    print("=" * 72)
    print(f"Scanning every {args.interval} seconds. Press Ctrl+C to stop.")
    print(f"New alerts will be recorded in: {args.alert_log}")
    print("-" * 72)
    try:
        cycles = monitor_windows_events(
            interval_seconds=args.interval,
            failure_threshold=args.failure_threshold,
            failure_window_minutes=args.window,
            max_events=args.max_events,
            malicious_ips=malicious_ips,
        )
        for cycle in cycles:
            timestamp = cycle.checked_at.astimezone().strftime("%Y-%m-%d %H:%M:%S")
            print(
                f"[{timestamp}] Checked {cycle.events_scanned} login events; "
                f"new alerts: {len(cycle.new_alerts)}"
            )
            if cycle.new_alerts:
                append_alert_log(args.alert_log, cycle.new_alerts)
                for alert in cycle.new_alerts:
                    _print_alert(alert)
                if args.notify:
                    notify_windows(cycle.new_alerts)
    except KeyboardInterrupt:
        print("\nMonitoring stopped.")
        return 0
    return 0


def _load_blocklist(path: str | None) -> set[str]:
    if not path:
        return set()
    return {
        line.strip()
        for line in Path(path).read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    }


def _print_report(event_count: int, alerts: list, *, source: str | None = None) -> None:
    counts = Counter(alert.severity for alert in alerts)
    print("\nAuthWatch Security Report")
    print("=" * 72)
    if source:
        print(f"Source: {source}")
    print(f"Events analyzed: {event_count} | Alerts: {len(alerts)} | "
          f"Critical: {counts['CRITICAL']} | High: {counts['HIGH']}")
    print("-" * 72)
    if not alerts:
        print("No suspicious activity detected.")
        return
    for alert in alerts:
        _print_alert(alert)


def _print_alert(alert) -> None:
    print(f"[{alert.severity:<8}] {alert.rule:<20} risk={alert.risk_score}")
    print(f"  {alert.timestamp.isoformat()} | {alert.username} | {alert.source_ip}")
    print(f"  {alert.description}")


if __name__ == "__main__":
    raise SystemExit(main())
