import re
import json
from pathlib import Path
from collections import Counter

INPUT_FILE = Path("datasets/openssh.log")
OUTPUT_FILE = Path("threat_hunting/openssh_parsed_events.jsonl")

PATTERNS = {
    "FAILED": re.compile(r"Failed password for (?:invalid user )?(?P<username>\S+) from (?P<src_ip>\S+) port \d+ ssh2"),
    "SUCCESS": re.compile(r"Accepted password for (?P<username>\S+) from (?P<src_ip>\S+) port \d+ ssh2"),
}

timestamp_pattern = re.compile(r"^(?P<timestamp>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})")

counts = Counter()
parsed = 0

with INPUT_FILE.open("r", encoding="utf-8", errors="replace") as source, OUTPUT_FILE.open("w", encoding="utf-8") as output:
    for line in source:
        timestamp_match = timestamp_pattern.search(line)
        if not timestamp_match:
            counts["unparsed"] += 1
            continue

        for event_type, pattern in PATTERNS.items():
            match = pattern.search(line)
            if match:
                event = {
                    "timestamp": timestamp_match.group("timestamp"),
                    "username": match.group("username"),
                    "src_ip": match.group("src_ip"),
                    "event_type": event_type,
                    "message": line.strip()
                }
                output.write(json.dumps(event) + "\n")
                parsed += 1
                counts[event_type] += 1
                break
        else:
            counts["other"] += 1

print("Parsing completed.")
print("Parsed events:", parsed)
print("Failed:", counts["FAILED"])
print("Successful:", counts["SUCCESS"])
print("Other records:", counts["other"])
print("Unparsed records:", counts["unparsed"])
print("Output:", OUTPUT_FILE)
