"""
Cyber Log Analyzer

Reads authentication logs from a CSV file and identifies suspicious login behavior.
"""

from __future__ import annotations

import argparse
import csv
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable


@dataclass
class LoginEvent:
    """Represents one authentication log event."""
    timestamp: str
    username: str
    ip_address: str
    status: str


def load_events(csv_path: str | Path) -> list[LoginEvent]:
    """Load login events from a CSV file."""
    path = Path(csv_path)

    if not path.exists():
        raise FileNotFoundError(f"File not found: {path}")

    events: list[LoginEvent] = []

    with path.open("r", encoding="utf-8", newline="") as file:
        reader = csv.DictReader(file)

        required_columns = {"timestamp", "username", "ip_address", "status"}
        missing_columns = required_columns - set(reader.fieldnames or [])

        if missing_columns:
            raise ValueError(f"Missing required columns: {', '.join(sorted(missing_columns))}")

        for row in reader:
            events.append(
                LoginEvent(
                    timestamp=row["timestamp"].strip(),
                    username=row["username"].strip(),
                    ip_address=row["ip_address"].strip(),
                    status=row["status"].strip().upper(),
                )
            )

    return events


def count_statuses(events: Iterable[LoginEvent]) -> Counter:
    """Count login events by status."""
    return Counter(event.status for event in events)


def failed_logins_by_ip(events: Iterable[LoginEvent]) -> Counter:
    """Count failed login attempts by IP address."""
    return Counter(
        event.ip_address
        for event in events
        if event.status == "FAILED"
    )


def failed_logins_by_user(events: Iterable[LoginEvent]) -> Counter:
    """Count failed login attempts by username."""
    return Counter(
        event.username
        for event in events
        if event.status == "FAILED"
    )


def find_suspicious_ips(events: Iterable[LoginEvent], threshold: int = 3) -> dict[str, int]:
    """Return IP addresses with failed login counts greater than or equal to the threshold."""
    failures = failed_logins_by_ip(events)
    return {
        ip_address: count
        for ip_address, count in failures.items()
        if count >= threshold
    }


def build_report(events: list[LoginEvent], threshold: int = 3) -> str:
    """Build a Markdown security summary report."""
    status_counts = count_statuses(events)
    ip_failures = failed_logins_by_ip(events)
    user_failures = failed_logins_by_user(events)
    suspicious_ips = find_suspicious_ips(events, threshold)

    lines = [
        "# Security Log Summary",
        "",
        f"Total attempts: **{len(events)}**",
        f"Successful logins: **{status_counts.get('SUCCESS', 0)}**",
        f"Failed logins: **{status_counts.get('FAILED', 0)}**",
        "",
        "## Suspicious IP Addresses",
        "",
    ]

    if suspicious_ips:
        for ip_address, count in sorted(suspicious_ips.items(), key=lambda item: item[1], reverse=True):
            lines.append(f"- `{ip_address}`: {count} failed attempts")
    else:
        lines.append("- No suspicious IP addresses found.")

    lines.extend(["", "## Failed Logins by IP", ""])

    for ip_address, count in ip_failures.most_common():
        lines.append(f"- `{ip_address}`: {count}")

    lines.extend(["", "## Failed Logins by User", ""])

    for username, count in user_failures.most_common():
        lines.append(f"- `{username}`: {count}")

    return "\n".join(lines)


def print_console_summary(events: list[LoginEvent], threshold: int) -> None:
    """Print a short summary to the terminal."""
    status_counts = count_statuses(events)
    suspicious_ips = find_suspicious_ips(events, threshold)

    print("Security Log Summary")
    print("--------------------")
    print(f"Total attempts: {len(events)}")
    print(f"Successful logins: {status_counts.get('SUCCESS', 0)}")
    print(f"Failed logins: {status_counts.get('FAILED', 0)}")
    print()

    print("Suspicious IPs:")
    if suspicious_ips:
        for ip_address, count in sorted(suspicious_ips.items(), key=lambda item: item[1], reverse=True):
            print(f"- {ip_address}: {count} failed attempts")
    else:
        print("- None found")


def main() -> None:
    parser = argparse.ArgumentParser(description="Analyze authentication logs for suspicious login activity.")
    parser.add_argument("csv_file", help="Path to the authentication log CSV file.")
    parser.add_argument("--threshold", type=int, default=3, help="Failed login threshold for suspicious IP detection.")
    parser.add_argument("--output", help="Optional path to save a Markdown report.")

    args = parser.parse_args()

    events = load_events(args.csv_file)
    print_console_summary(events, args.threshold)

    if args.output:
        report = build_report(events, args.threshold)
        output_path = Path(args.output)
        output_path.write_text(report, encoding="utf-8")
        print()
        print(f"Report saved to: {output_path}")


if __name__ == "__main__":
    main()
