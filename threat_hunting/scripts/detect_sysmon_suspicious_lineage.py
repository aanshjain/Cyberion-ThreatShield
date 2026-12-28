import csv
import json

from pathlib import Path

INPUT_FILE = Path("datasets/UACME_59_Sysmon_structured.json")
OUTPUT_FILE = Path("threat_hunting/sysmon_suspicious_lineage_alerts.csv")


def detect_suspicious_lineage(records):
    """
    Identify process-creation events where the parent process
    executable path contains a known UACME/Akagi indicator.

    This is a contextual detection, not proof of UAC bypass.
    """
    alerts = []

    for record in records:
        if str(record.get("event_id")) != "1":
            continue

        data = record.get("event_data", {})
        parent_image = data.get("ParentImage") or ""

        if "akagi" not in parent_image.lower():
            continue

        alerts.append({
            "timestamp": record.get("timestamp", ""),
            "computer": record.get("computer", ""),
            "image": data.get("Image", ""),
            "command_line": data.get("CommandLine", ""),
            "parent_image": parent_image,
            "user": data.get("User", ""),
            "integrity_level": data.get("IntegrityLevel", ""),
            "process_guid": data.get("ProcessGuid", ""),
            "parent_process_guid": data.get("ParentProcessGuid", ""),
        })

    return alerts


def main():
    with INPUT_FILE.open(encoding="utf-8") as file:
        records = json.load(file)

    alerts = detect_suspicious_lineage(records)

    fieldnames = [
        "timestamp",
        "computer",
        "image",
        "command_line",
        "parent_image",
        "user",
        "integrity_level",
        "process_guid",
        "parent_process_guid",
    ]

    with OUTPUT_FILE.open(
        "w", newline="", encoding="utf-8"
    ) as file:
        writer = csv.DictWriter(file, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(alerts)

    print("Sysmon suspicious process-lineage detection completed.")
    print("Records analysed:", len(records))
    print("Process-lineage indicators:", len(alerts))

    for alert in alerts:
        print("\nTimestamp:", alert["timestamp"])
        print("Parent:", alert["parent_image"])
        print("Child:", alert["image"])
        print("User:", alert["user"])
        print("Integrity:", alert["integrity_level"])

    print("\nOutput:", OUTPUT_FILE)


if __name__ == "__main__":
    main()
