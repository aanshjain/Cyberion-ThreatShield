
import csv
import json
from pathlib import Path
from datetime import datetime, timedelta
from collections import defaultdict, deque

INPUT_FILE = Path("threat_hunting/openssh_parsed_events.jsonl")
OUTPUT_FILE = Path("threat_hunting/ssh_bruteforce_alerts.csv")

THRESHOLD = 10
WINDOW_MINUTES = 5
PLACEHOLDER_YEAR = 2016


def reconstruct_timestamps(events, placeholder_year=PLACEHOLDER_YEAR):
    """Reconstruct placeholder years for December-to-January transitions."""
    current_year = placeholder_year
    previous_timestamp = None
    year_rollovers = 0
    out_of_order_records = 0
    reconstructed = []

    for event in events:
        parsed = datetime.strptime(
            f"{event['timestamp']} {placeholder_year}",
            "%b %d %H:%M:%S %Y"
        )

        if (
            previous_timestamp is not None
            and previous_timestamp.month == 12
            and parsed.month == 1
            and parsed.day < 15
        ):
            current_year += 1
            year_rollovers += 1

        timestamp = parsed.replace(year=current_year)

        if (
            previous_timestamp is not None
            and timestamp < previous_timestamp
        ):
            out_of_order_records += 1

        previous_timestamp = timestamp

        reconstructed.append({
            **event,
            "datetime": timestamp
        })

    return reconstructed, year_rollovers, out_of_order_records


def detect_bruteforce(events, threshold=THRESHOLD, window_minutes=WINDOW_MINUTES):
    """Detect source IPs exceeding a failed-login threshold in a rolling window."""
    events_by_ip = defaultdict(list)

    for event in events:
        if event["event_type"] != "FAILED":
            continue

        events_by_ip[event["src_ip"]].append(event)

    alerts = []
    window_duration = timedelta(minutes=window_minutes)

    for src_ip, ip_events in events_by_ip.items():
        ip_events.sort(key=lambda event: event["datetime"])

        window = deque()
        max_count = 0
        peak_start = None
        peak_end = None

        for event in ip_events:
            timestamp = event["datetime"]
            window.append(event)

            while (
                window
                and timestamp - window[0]["datetime"] > window_duration
            ):
                window.popleft()

            if len(window) > max_count:
                max_count = len(window)
                peak_start = window[0]["datetime"]
                peak_end = timestamp

        if max_count >= threshold:
            alerts.append({
                "source_ip": src_ip,
                "failed_attempts_in_peak_window": max_count,
                "window_start": peak_start.isoformat(),
                "window_end": peak_end.isoformat(),
                "threshold": threshold,
                "window_minutes": window_minutes
            })

    alerts.sort(
        key=lambda alert: alert["failed_attempts_in_peak_window"],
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

    reconstructed, rollovers, out_of_order = reconstruct_timestamps(
        failed_events
    )

    alerts = detect_bruteforce(reconstructed)

    with OUTPUT_FILE.open(
        "w", newline="", encoding="utf-8"
    ) as file:
        fieldnames = [
            "source_ip",
            "failed_attempts_in_peak_window",
            "window_start",
            "window_end",
            "threshold",
            "window_minutes"
        ]

        writer = csv.DictWriter(file, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(alerts)

    print("Detection completed.")
    print("Unique source IPs:", len({
        event["src_ip"] for event in reconstructed
    }))
    print("IPs triggering threshold:", len(alerts))
    print("Threshold:", THRESHOLD, "failures in", WINDOW_MINUTES, "minutes")
    print("December-to-January transitions:", rollovers)
    print("Out-of-order timestamps:", out_of_order)

    if alerts:
        print("\nTop 10 source IPs:")
        for alert in alerts[:10]:
            print(
                alert["source_ip"],
                "| Peak failures:", alert["failed_attempts_in_peak_window"],
                "| Window:", alert["window_start"], "to", alert["window_end"]
            )

    print("\nOutput:", OUTPUT_FILE)


if __name__ == "__main__":
    main()
