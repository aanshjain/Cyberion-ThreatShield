import json
from pathlib import Path
from collections import defaultdict
from datetime import datetime, timedelta

INPUT_FILE = Path("threat_hunting/openssh_parsed_events.jsonl")
PLACEHOLDER_YEAR = 2016
WINDOW = timedelta(minutes=5)


def reconstruct_timestamps(events):
    year = PLACEHOLDER_YEAR
    previous = None
    result = []

    for event in events:
        parsed = datetime.strptime(
            f"{event['timestamp']} {PLACEHOLDER_YEAR}",
            "%b %d %H:%M:%S %Y"
        )

        if (
            previous is not None
            and previous.month == 12
            and parsed.month == 1
            and parsed.day < 15
        ):
            year += 1

        timestamp = parsed.replace(year=year)
        previous = timestamp

        result.append({**event, "datetime": timestamp})

    return result


def main():
    with INPUT_FILE.open(encoding="utf-8") as file:
        events = [json.loads(line) for line in file]

    events = reconstruct_timestamps(events)
    events.sort(key=lambda e: e["datetime"])

    failed = defaultdict(list)
    successful = []

    for event in events:
        key = (event["src_ip"], event["username"])

        if event["event_type"] == "FAILED":
            failed[key].append(event["datetime"])
        elif event["event_type"] == "SUCCESS":
            successful.append(event)

    results = []

    for success in successful:
        key = (success["src_ip"], success["username"])
        start = success["datetime"] - WINDOW

        count = sum(
            start <= timestamp <= success["datetime"]
            for timestamp in failed[key]
        )

        if count:
            results.append({
                "ip": success["src_ip"],
                "username": success["username"],
                "failed_attempts": count,
                "success_time": success["datetime"]
            })

    results.sort(
        key=lambda item: item["failed_attempts"],
        reverse=True
    )

    print("Distinct successful events preceded by failures:", len(results))
    print("At least 3 failures:", sum(r["failed_attempts"] >= 3 for r in results))
    print("At least 5 failures:", sum(r["failed_attempts"] >= 5 for r in results))
    print("At least 10 failures:", sum(r["failed_attempts"] >= 10 for r in results))

    print("\nTop 20 successful logins preceded by failures:")
    for item in results[:20]:
        print(
            item["ip"],
            "| User:", item["username"],
            "| Previous failures:", item["failed_attempts"],
            "| Success:", item["success_time"]
        )


if __name__ == "__main__":
    main()
