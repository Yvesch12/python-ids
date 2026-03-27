# ui.py

RED = "\033[91m"
YELLOW = "\033[93m"
GREEN = "\033[92m"
CYAN = "\033[96m"
RESET = "\033[0m"
BOLD = "\033[1m"

def print_banner(interface, target_ip):
    print(f"{CYAN}{BOLD}")
    print("========================================")
    print("     Lightweight Python IDS - v1.0      ")
    print("   Real-Time Network Intrusion Detection ")
    print("========================================")
    print(f"{RESET}", end="")
    print(f"Monitoring Interface: {interface}")
    print(f"Target Host: {target_ip}")
    print()

def print_info(message):
    print(f"{GREEN}ℹ {message}{RESET}")

def print_high_alert(message):
    print(f"{RED}🚨 HIGH ALERT: {message}{RESET}")

def print_medium_alert(message):
    print(f"{YELLOW}⚠ MEDIUM ALERT: {message}{RESET}")

def print_stats(total_alerts, high_alerts, medium_alerts):
    print()
    print(f"{BOLD}========== Alert Statistics =========={RESET}")
    print(f"Total Alerts : {total_alerts}")
    print(f"High Alerts  : {high_alerts}")
    print(f"Medium Alerts: {medium_alerts}")
    print(f"{BOLD}======================================{RESET}")
    print()
