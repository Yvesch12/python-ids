import json
import os
import csv
from collections import Counter

JSON_LOG_FILE = "logs/ids_alerts.json"
CSV_LOG_FILE = "logs/ids_alerts.csv"

def generate_report():
    if not os.path.exists(JSON_LOG_FILE):
        print("No JSON log file found yet.")
        return

    severities = []
    sources = []
    messages = []
    entries = []

    with open(JSON_LOG_FILE, "r") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue

            data = json.loads(line)
            entries.append(data)
            severities.append(data["severity"])
            sources.append(data["source_ip"])
            messages.append(data["message"])

    # Export CSV
    with open(CSV_LOG_FILE, "w", newline="") as csvfile:
        writer = csv.DictWriter(csvfile, fieldnames=["timestamp", "severity", "source_ip", "message"])
        writer.writeheader()
        writer.writerows(entries)

    print("\n====== IDS REPORT ======")

    print("\nAttack Severity Count:")
    for severity, count in Counter(severities).items():
        print(f"{severity}: {count}")

    print("\nTop Attackers:")
    for source, count in Counter(sources).items():
        print(f"{source}: {count}")

    print("\nAlert Types:")
    for message, count in Counter(messages).items():
        print(f"{message}: {count}")

    print(f"\nCSV exported to: {CSV_LOG_FILE}")
    print("\n========================")

if __name__ == "__main__":
    generate_report()
