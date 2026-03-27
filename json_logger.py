import json
import os
from datetime import datetime

LOG_FILE = "logs/ids_alerts.json"

def log_json(severity, message, source):
    os.makedirs(os.path.dirname(LOG_FILE), exist_ok=True)

    entry = {
        "timestamp": datetime.now().isoformat(),
        "severity": severity,
        "source_ip": source,
        "message": message
    }

    with open(LOG_FILE, "a") as f:
        f.write(json.dumps(entry) + "\n")
