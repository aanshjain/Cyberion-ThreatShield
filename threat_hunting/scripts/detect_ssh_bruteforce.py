import json
import csv
from pathlib import Path
from datetime import datetime, timedelta
from collections import defaultdict, deque

INPUT_FILE = Path("threat_hunting/openssh_parsed_events.jsonl")
OUTPUT_FILE = Path("threat_hunting/ssh_bruteforce_alerts.csv")

THRESHOLD = 10
WINDOW_MINUTES = 5
PLACEHOLDER_YEAR = 2016

events_by_ip = defaultdict(list)

current_year = PLACEHOLDER_YEAR
previous_timestamp = None
year_rollovers = 0
out_of_order_records = 0

with INPUT_FILE.open(encoding="utf-8") as f:
    for line in f:
        event = json.loads(line)

        if event["event_type"] != "FAILED":
            continue

        timestamp_text = event["timestamp"]
        parsed = datetime.strptime(
            f"{timestamp_text} {PLACEHOLDER_YEAR}",
            "%b %d %H:%M:%S %Y"
        )

        # The dataset begins in December and crosses into January.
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

        events_by_ip[event["src_ip"]].append({
            "timestamp": timestamp,
            "username": event["username"]
        })

alerts = []

for src_ip, events in events_by_ip.items():
    events.sort(key=lambda x: x["timestamp"])

    window = deque()
    max_count = 0
    peak_start = None
    peak_end = None

    for event in events:
        timestamp = event["timestamp"]
        window.append(event)

        while (
            window
            and timestamp - window[0]["timestamp"]
            > timedelta(minutes=WINDOW_MINUTES)
        ):
            window.popleft()

        if len(window) > max_count:
            max_count = len(window)
            peak_start = window[0]["timestamp"]
            peak_end = timestamp

    if max_count >= THRESHOLD:
        alerts.append({
            "source_ip": src_ip,
            "failed_attempts_in_peak_window": max_count,
            "window_start": peak_start.isoformat(),
            "window_end": peak_end.isoformat(),
            "threshold": THRESHOLD,
            "window_minutes": WINDOW_MINUTES
        })

alerts.sort(
    key=lambda x: x["failed_attempts_in_peak_window"],
    reverse=True
)

fieldnames = [
    "source_ip",
    "failed_attempts_in_peak_window",
    "window_start",
    "window_end",
    "threshold",
    "window_minutes"
]

with OUTPUT_FILE.open("w", newline="", encoding="utf-8") as f:
    writer = csv.DictWriter(f, fieldnames=fieldnames)
    writer.writeheader()
    writer.writerows(alerts)

print("Detection completed.")
print("Unique source IPs:", len(events_by_ip))
print("IPs triggering threshold:", len(alerts))
print("Threshold:", THRESHOLD, "failures in", WINDOW_MINUTES, "minutes")
print("December-to-January transitions:", year_rollovers)
print("Out-of-order timestamps:", out_of_order_records)

if alerts:
    print("\nTop 10 source IPs:")
    for alert in alerts[:10]:
        print(
            alert["source_ip"],
            "| Peak failures:", alert["failed_attempts_in_peak_window"],
            "| Window:", alert["window_start"], "to", alert["window_end"]
        )

print("\nOutput:", OUTPUT_FILE)
