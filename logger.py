from datetime import datetime
import os
from config import LOG_FILE

def log_alert(severity, message):
    os.makedirs(os.path.dirname(LOG_FILE), exist_ok=True)

    log_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    line = f"{log_time} | {severity:<6} | {message}\n"

    with open(LOG_FILE, "a") as f:
        f.write(line)
