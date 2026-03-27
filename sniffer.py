from scapy.all import sniff, IP, TCP
from datetime import datetime
import time

from config import (
    TARGET_IP,
    KALI_IP,
    FAST_WINDOW,
    FAST_THRESHOLD,
    SLOW_WINDOW,
    SLOW_THRESHOLD,
    SYN_WINDOW,
    SYN_THRESHOLD,
    SUSPICIOUS_PORTS,
    BRUTE_FORCE_PORTS,
    BRUTE_FORCE_WINDOW,
    BRUTE_FORCE_THRESHOLD,
    INTERFACE,
)
from logger import log_alert
from json_logger import log_json
from ui import print_banner, print_high_alert, print_medium_alert, print_stats

# Trackers
connection_tracker = {}
syn_tracker = {}
brute_tracker = {}

# Prevent repeated alerts
alerted_fast = set()
alerted_slow = set()
alerted_syn = set()
alerted_suspicious = set()
alerted_bruteforce = set()

# Attacker history
attacker_history = {}

# Counters
total_alerts = 0
high_alerts = 0
medium_alerts = 0


def get_service_name(port):
    common_ports = {
        20: "FTP-DATA",
        21: "FTP",
        22: "SSH",
        23: "TELNET",
        25: "SMTP",
        53: "DNS",
        67: "DHCP",
        68: "DHCP",
        80: "HTTP",
        110: "POP3",
        123: "NTP",
        135: "MSRPC",
        139: "NetBIOS-SSN",
        143: "IMAP",
        161: "SNMP",
        443: "HTTPS",
        445: "SMB",
        3389: "RDP",
        1900: "SSDP",
    }
    return common_ports.get(port, "Unknown")


def update_attacker_history(ip):
    if ip not in attacker_history:
        attacker_history[ip] = 0

    attacker_history[ip] += 1

    print()
    print("========== Top Attackers ==========")

    sorted_attackers = sorted(
        attacker_history.items(),
        key=lambda x: x[1],
        reverse=True
    )

    for attacker, count in sorted_attackers:
        print(f"{attacker} → {count} alerts")

    print("===================================")
    print()


def packet_callback(packet):
    global total_alerts, high_alerts, medium_alerts

    if not packet.haslayer(IP) or not packet.haslayer(TCP):
        return

    ip = packet[IP]
    tcp = packet[TCP]
    timestamp = datetime.now().strftime("%H:%M:%S")

    src = ip.src
    dst = ip.dst
    dst_port = tcp.dport
    current_time = time.time()

    # Only focus on traffic between Kali and Windows
    if {src, dst} != {KALI_IP, TARGET_IP}:
        return

    # Only inspect traffic going to the target
    if dst != TARGET_IP:
        return

    print(f"[{timestamp}] [TCP] {src}:{tcp.sport} -> {dst}:{dst_port} ({get_service_name(dst_port)})")

    # -----------------------------
    # Suspicious port detection
    # -----------------------------
    if dst_port in SUSPICIOUS_PORTS:
        alert_key = (src, dst_port)

        if alert_key not in alerted_suspicious:
            message = f"Suspicious port {dst_port} ({SUSPICIOUS_PORTS[dst_port]}) from {src}"
            print_medium_alert(message)
            log_alert("MEDIUM", message)
            log_json("MEDIUM", message, src)

            total_alerts += 1
            medium_alerts += 1
            print_stats(total_alerts, high_alerts, medium_alerts)
            update_attacker_history(src)

            alerted_suspicious.add(alert_key)

    # -----------------------------
    # Brute force detection
    # -----------------------------
    if dst_port in BRUTE_FORCE_PORTS:
        key = (src, dst_port)

        if key not in brute_tracker:
            brute_tracker[key] = []

        brute_tracker[key].append(current_time)

        brute_tracker[key] = [
            t for t in brute_tracker[key]
            if current_time - t <= BRUTE_FORCE_WINDOW
        ]

        if len(brute_tracker[key]) > BRUTE_FORCE_THRESHOLD:
            if key not in alerted_bruteforce:
                service = BRUTE_FORCE_PORTS[dst_port]
                message = f"{service} brute force detected from {src}"

                print_high_alert("CRITICAL: " + message)
                log_alert("CRITICAL", message)
                log_json("CRITICAL", message, src)

                total_alerts += 1
                high_alerts += 1
                print_stats(total_alerts, high_alerts, medium_alerts)
                update_attacker_history(src)

                alerted_bruteforce.add(key)

    # -----------------------------
    # TCP Connect / General Scan Tracking
    # -----------------------------
    if src not in connection_tracker:
        connection_tracker[src] = []

    connection_tracker[src].append((dst_port, current_time))

    connection_tracker[src] = [
        (p, t) for (p, t) in connection_tracker[src]
        if current_time - t <= SLOW_WINDOW
    ]

    fast_ports = set(
        p for (p, t) in connection_tracker[src]
        if current_time - t <= FAST_WINDOW
    )

    slow_ports = set(p for (p, _) in connection_tracker[src])

    # -----------------------------
    # SYN Scan Tracking
    # -----------------------------
    # SYN set, ACK not set
    if tcp.flags & 0x02 and not (tcp.flags & 0x10):
        if src not in syn_tracker:
            syn_tracker[src] = []

        syn_tracker[src].append((dst_port, current_time))

        syn_tracker[src] = [
            (p, t) for (p, t) in syn_tracker[src]
            if current_time - t <= SYN_WINDOW
        ]

        syn_ports = set(p for (p, _) in syn_tracker[src])

        if len(syn_ports) > SYN_THRESHOLD and src not in alerted_syn:
            message = f"SYN scan detected from {src}"
            print_high_alert(message)
            log_alert("HIGH", message)
            log_json("HIGH", message, src)

            total_alerts += 1
            high_alerts += 1
            print_stats(total_alerts, high_alerts, medium_alerts)
            update_attacker_history(src)

            alerted_syn.add(src)
            return

    # -----------------------------
    # Fast Scan Alert
    # -----------------------------
    if len(fast_ports) > FAST_THRESHOLD:
        if src not in alerted_fast:
            message = f"Fast port scan from {src}"
            print_high_alert(message)
            log_alert("HIGH", message)
            log_json("HIGH", message, src)

            total_alerts += 1
            high_alerts += 1
            print_stats(total_alerts, high_alerts, medium_alerts)
            update_attacker_history(src)

            alerted_fast.add(src)

    # -----------------------------
    # Slow Scan Alert
    # -----------------------------
    elif len(slow_ports) > SLOW_THRESHOLD:
        if src not in alerted_slow:
            message = f"Slow stealth scan from {src}"
            print_medium_alert(message)
            log_alert("MEDIUM", message)
            log_json("MEDIUM", message, src)

            total_alerts += 1
            medium_alerts += 1
            print_stats(total_alerts, high_alerts, medium_alerts)
            update_attacker_history(src)

            alerted_slow.add(src)


print_banner(INTERFACE, TARGET_IP)
sniff(iface=INTERFACE, prn=packet_callback, store=False)
