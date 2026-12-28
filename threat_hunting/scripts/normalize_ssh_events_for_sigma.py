import json
from pathlib import Path
from datetime import datetime

INPUT_FILE = Path("threat_hunting/openssh_parsed_events.jsonl")
OUTPUT_FILE = Path("threat_hunting/openssh_sigma_events.jsonl")
PLACEHOLDER_YEAR = 2016


def main():
    current_year = PLACEHOLDER_YEAR
    previous_timestamp = None
    rollovers = 0
    out_of_order = 0
    processed = 0

    with INPUT_FILE.open(encoding="utf-8") as source, \
         OUTPUT_FILE.open("w", encoding="utf-8") as destination:

        for line in source:
            event = json.loads(line)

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
                rollovers += 1

            timestamp = parsed.replace(year=current_year)

            if (
                previous_timestamp is not None
                and timestamp < previous_timestamp
            ):
                out_of_order += 1

            previous_timestamp = timestamp

            normalized = {
                **event,
                "timestamp": timestamp.isoformat()
            }

            destination.write(json.dumps(normalized) + "\n")
            processed += 1

    print("Events normalized:", processed)
    print("Year rollovers:", rollovers)
    print("Out-of-order records:", out_of_order)
    print("Output:", OUTPUT_FILE)


if __name__ == "__main__":
    main()
