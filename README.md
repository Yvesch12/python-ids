Lightweight Python IDS

Real-Time Network Intrusion Detection System built using Python and Scapy.

Overview

This project implements a lightweight Intrusion Detection System (IDS) capable of detecting common network attacks in real time. The system monitors network traffic and generates alerts for suspicious behavior such as port scans, brute-force attempts, and stealth reconnaissance.

Designed as a cybersecurity learning project, this IDS simulates a Security Operations Center (SOC) monitoring environment.

Features
Real-time packet inspection
Fast port scan detection
Slow stealth scan detection
SYN scan detection
Suspicious port detection
Brute-force detection (SSH / RDP / SMB / FTP / Telnet)
Severity classification (MEDIUM / HIGH / CRITICAL)
Attacker tracking
JSON structured logging
CSV export reporting
Attack summary generation


Detection Types
Attack Type	   Severity	Description
Fast Scan	   HIGH	        Rapid port scanning detection
Slow Scan	   MEDIUM	Stealth scan detection
SYN Scan           HIGH	        Half-open scanning detection
Suspicious Ports   MEDIUM	Known backdoor / malware ports
Brute Force	   CRITICAL	Repeated login attempts


Architecture
sniffer.py        → Packet capture and detection engine
config.py         → Detection thresholds and settings
logger.py         → Text logging system
json_logger.py    → JSON structured logging
report.py         → Attack summary + CSV export
ui.py             → Console UI and alerts
logs/             → Generated alert logs
Installation

Clone repository

git clone https://github.com/Yvesch12/python-ids.git
cd python-ids

Install dependencies

pip install scapy

Run IDS

sudo python3 sniffer.py

Generate report

python3 report.py
Example Alerts
HIGH ALERT: Fast port scan from 192.168.10.241
MEDIUM ALERT: Suspicious port 4444 (Metasploit Shell)
CRITICAL ALERT: SSH brute force detected
Example Report
====== IDS REPORT ======

Attack Severity Count:
HIGH: 5
MEDIUM: 3
CRITICAL: 2

Top Attackers:
192.168.10.241: 10

CSV exported to: logs/ids_alerts.csv
Project Structure
sniffer/
│
├── sniffer.py
├── config.py
├── logger.py
├── json_logger.py
├── report.py
├── ui.py
│
├── logs/
│   ├── ids_alerts.log
│   ├── ids_alerts.json
│   └── ids_alerts.csv
│
└── README.md
Technologies Used
Python
Scapy
Kali Linux
Network Security
TCP/IP Packet Analysis
Testing Environment

Attacker Machine: Kali Linux
Target Machine: Windows / Linux Host
Network: VirtualBox / VMware Lab Environment

Attacks simulated using:

Nmap
Netcat
Custom brute force scripts
Future Improvements
Machine learning anomaly detection
Web dashboard
Email alerts
Automatic IP blocking
SIEM integration
Learning Outcomes

This project demonstrates:

Intrusion Detection System design
Packet inspection techniques
Network attack detection
Security alerting systems
SOC-style monitoring

Author
Yves Chalhoub
Cybersecurity & Software Engineering Student
