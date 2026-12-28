import csv
import json

from pathlib import Path
from urllib.parse import urlsplit

INPUT_FILE = Path("datasets/ctu13_neris_network_metadata.json")
OUTPUT_FILE = Path("threat_hunting/http_executable_disguise_alerts.csv")


def get_url_extension(uri):
    """Extract the URL path extension, ignoring query parameters."""
    path = urlsplit(uri).path
    filename = path.rsplit("/", 1)[-1]

    if "." not in filename:
        return ""

    return filename.rsplit(".", 1)[-1].lower()


def detect_executable_disguise(records, allowlisted_domains=None):
    """
    Identify records where file metadata identifies an executable
    but the requested URL does not have an .exe extension.
    """
    alerts = []
    allowlisted_domains = {
        domain.lower().split(":")[0].rstrip(".")
        for domain in (allowlisted_domains or set())
    }

    for record in records:
        if record.get("is_executable") != 1:
            continue

        domain = (record.get("domain") or "").lower().split(":")[0].rstrip(".")
        if domain in allowlisted_domains:
            continue

        url_extension = get_url_extension(record.get("uri", ""))
        detected_extension = (
            record.get("magic_extension") or ""
        ).lower()

        if detected_extension == "exe" and url_extension != "exe":
            alerts.append({
                "timestamp": record.get("timestamp", ""),
                "domain": record.get("domain", ""),
                "server_ip": record.get("server_ip", ""),
                "uri": record.get("uri", ""),
                "url_extension": url_extension,
                "detected_extension": detected_extension,
                "response_type": record.get("response_type", ""),
                "sha256": record.get("sha256", ""),
            })

    return alerts


def main():
    with INPUT_FILE.open(encoding="utf-8") as file:
        records = json.load(file)

    alerts = detect_executable_disguise(records)

    fieldnames = [
        "timestamp",
        "domain",
        "server_ip",
        "uri",
        "url_extension",
        "detected_extension",
        "response_type",
        "sha256",
    ]

    with OUTPUT_FILE.open(
        "w", newline="", encoding="utf-8"
    ) as file:
        writer = csv.DictWriter(file, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(alerts)

    print("HTTP executable-disguise detection completed.")
    print("Records analysed:", len(records))
    print("Executable disguise indicators:", len(alerts))

    print("\nFindings:")
    for alert in alerts:
        print(
            alert["domain"],
            "|", alert["uri"],
            "| URL extension:", alert["url_extension"] or "(none)",
            "| Detected:", alert["detected_extension"],
        )

    print("\nOutput:", OUTPUT_FILE)


if __name__ == "__main__":
    main()
