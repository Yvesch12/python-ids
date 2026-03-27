TARGET_IP = "192.168.10.130"
KALI_IP = "192.168.10.241"

FAST_WINDOW = 5
FAST_THRESHOLD = 10

SLOW_WINDOW = 60
SLOW_THRESHOLD = 10

SYN_WINDOW = 5
SYN_THRESHOLD = 10

SUSPICIOUS_PORTS = {
    4444: "Metasploit Shell",
    1337: "Backdoor",
    6667: "IRC Botnet",
    5555: "ADB / Malware",
    31337: "Elite Backdoor"
}

BRUTE_FORCE_PORTS = {
    22: "SSH",
    3389: "RDP",
    445: "SMB",
    21: "FTP",
    23: "TELNET"
}

BRUTE_FORCE_WINDOW = 10
BRUTE_FORCE_THRESHOLD = 4

LOG_FILE = "logs/ids_alerts.log"
INTERFACE = "eth0"
