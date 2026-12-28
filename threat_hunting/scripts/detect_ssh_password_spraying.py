import csv
import json

from pathlib import Path
from datetime import datetime, timedelta
from collections import defaultdict, deque

INPUT_FILE = Path("threat_hunting/openssh_parsed_events.jsonl")
OUTPUT_FILE = Path("threat_hunting/ssh_password_spraying_alerts.csv")

THRESHOLD = 10
WINDOW_MINUTES = 5
PLACEHOLDER_YEAR = 2016


def reconstruct_timestamps(events):
    """Reconstruct placeholder years across December-to-January transitions."""
    current_year = PLACEHOLDER_YEAR
    previous_timestamp = None
    reconstructed = []

    for event in events:
        parsed = datetime.strptime(
            f"{event['timestamp']} {PLACEHOLDER_YEAR}",
            "%b %d %H:%M:%S %Y"
        )

        if (
            previous_timestamp is not None
            and previous_timestamp.month == 12
            and parsed.month == 1
            and parsed.day < 15
        ):
            current_year += 1

        timestamp = parsed.replace(year=current_year)
        previous_timestamp = timestamp

        reconstructed.append({
            **event,
            "datetime": timestamp
        })

    return reconstructed


def detect_password_spraying(
    events,
    threshold=THRESHOLD,
    window_minutes=WINDOW_MINUTES
):
    """
    Detect source IPs targeting multiple distinct usernames
    within a rolling time window.
    """
    events_by_ip = defaultdict(list)

    for event in events:
        if event["event_type"] == "FAILED":
            events_by_ip[event["src_ip"]].append(event)

    alerts = []
    duration = timedelta(minutes=window_minutes)

    for src_ip, ip_events in events_by_ip.items():
        ip_events.sort(key=lambda event: event["datetime"])

        window = deque()
        username_counts = defaultdict(int)

        max_users = 0
        peak_start = None
        peak_end = None
        peak_event_count = 0
        peak_usernames = []

        for event in ip_events:
            timestamp = event["datetime"]
            username = event["username"]

            window.append(event)
            username_counts[username] += 1

            while (
                window
                and timestamp - window[0]["datetime"] > duration
            ):
                old_event = window.popleft()
                old_username = old_event["username"]

                username_counts[old_username] -= 1

                if username_counts[old_username] == 0:
                    del username_counts[old_username]

            distinct_users = len(username_counts)

            if distinct_users > max_users:
                max_users = distinct_users
                peak_start = window[0]["datetime"]
                peak_end = timestamp
                peak_event_count = len(window)
                peak_usernames = sorted(username_counts.keys())

        if max_users >= threshold:
            alerts.append({
                "source_ip": src_ip,
                "distinct_usernames": max_users,
                "failed_events_in_peak_window": peak_event_count,
                "usernames": ";".join(peak_usernames),
                "window_start": peak_start.isoformat(),
                "window_end": peak_end.isoformat(),
                "threshold": threshold,
                "window_minutes": window_minutes
            })

    alerts.sort(
        key=lambda alert: alert["distinct_usernames"],
        reverse=True
    )

    return alerts


def main():
    with INPUT_FILE.open(encoding="utf-8") as file:
        raw_events = [json.loads(line) for line in file]

    failed_events = [
        event for event in raw_events
        if event["event_type"] == "FAILED"
    ]

    reconstructed = reconstruct_timestamps(failed_events)
    alerts = detect_password_spraying(reconstructed)

    fieldnames = [
        "source_ip",
        "distinct_usernames",
        "failed_events_in_peak_window",
        "usernames",
        "window_start",
        "window_end",
        "threshold",
        "window_minutes"
    ]

    with OUTPUT_FILE.open(
        "w", newline="", encoding="utf-8"
    ) as file:
        writer = csv.DictWriter(file, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(alerts)

    print("Password-spraying detection completed.")
    print("Failed events:", len(failed_events))
    print("Unique source IPs:", len({
        event["src_ip"] for event in reconstructed
    }))
    print("IPs triggering threshold:", len(alerts))
    print("Threshold:", THRESHOLD, "distinct usernames in",
          WINDOW_MINUTES, "minutes")

    if alerts:
        print("\nTop 10 source IPs:")
        for alert in alerts[:10]:
            print(
                alert["source_ip"],
                "| Distinct usernames:", alert["distinct_usernames"],
                "| Failed events:", alert["failed_events_in_peak_window"]
            )

    print("\nOutput:", OUTPUT_FILE)


if __name__ == "__main__":
    main()
