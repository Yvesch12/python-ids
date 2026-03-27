Lightweight Python IDS

Real-Time Machine Learning Intrusion Detection System built using Python, Scapy, and Flask.

Overview

This project implements a lightweight Intrusion Detection System (IDS) capable of detecting common network attacks in real time. The system monitors network traffic and generates alerts for suspicious behavior such as port scans, brute-force attempts, stealth reconnaissance, and anomalous traffic patterns using machine learning.

Designed as a cybersecurity learning project, this IDS simulates a Security Operations Center (SOC) monitoring environment with live dashboard visualization.

Features:
Detection Engine:
Real-time packet inspection
Fast port scan detection
Slow stealth scan detection
SYN scan detection
Suspicious port detection
Brute-force detection (SSH / RDP / SMB / FTP / Telnet)

Intelligence Layer:
Machine learning anomaly detection (Isolation Forest)
Behavioral traffic analysis
Attacker tracking

Monitoring & Reporting:
Live web dashboard
Severity classification (MEDIUM / HIGH / CRITICAL)
JSON structured logging
CSV export reporting
Attack summary generation
Top attacker tracking


Detection Types:
Attack Type	    Severity	Description
Fast Scan	    HIGH	Rapid port scanning detection
Slow Scan 	    MEDIUM	Stealth scan detection
SYN Scan	    HIGH	Half-open scanning detection
Suspicious Ports    MEDIUM	Known backdoor / malware ports
Brute Force	    CRITICAL	Repeated login attempts
ML Anomaly	    MEDIUM	Machine learning anomaly detection


Architecture:
sniffer.py        → Packet capture and detection engine
config.py         → Detection thresholds and settings
logger.py         → Text logging system
json_logger.py    → JSON structured logging
ml_detector.py    → Machine learning anomaly detection
dashboard.py      → Live web dashboard
report.py         → Attack summary + CSV export
ui.py             → Console UI and alerts
logs/             → Generated alert logs


Installation
Clone repository:
git clone https://github.com/Yvesch12/python-ids.git
cd python-ids

Create virtual environment (Recommended):
python3 -m venv venv
source venv/bin/activate

Install dependencies:
pip install scapy flask scikit-learn numpy

Run IDS
sudo venv/bin/python sniffer.py

Run Dashboard
In another terminal:

venv/bin/python dashboard.py

Open browser:

http://127.0.0.1:5000

Generate Report
python3 report.py


Example Alerts:
HIGH ALERT: Fast port scan from 192.168.10.241
MEDIUM ALERT: Suspicious port 4444 (Metasploit Shell)
CRITICAL ALERT: SSH brute force detected
MEDIUM ALERT: ML anomaly detected from 192.168.10.241

Example Dashboard:
Live monitoring dashboard includes:
Total alerts counter
Severity breakdown
Top attacker identification
Recent alerts table
Real-time refresh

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
python-ids/
│
├── sniffer.py
├── config.py
├── logger.py
├── json_logger.py
├── ml_detector.py
├── dashboard.py
├── report.py
├── ui.py
│
├── logs/
│   ├── ids_alerts.log
│   ├── ids_alerts.json
│   └── ids_alerts.csv
│
└── README.md


Technologies Used:
Python
Scapy
Flask
Scikit-learn
Machine Learning (Isolation Forest)
Kali Linux
TCP/IP Packet Analysis
Network Security


Testing Environment:

Attacker Machine:

Kali Linux

Target Machine:

Windows / Linux Host

Network:

VirtualBox / VMware Lab Environment


Attacks Simulated:
Nmap scans
Netcat connections
Brute force simulations
Suspicious port probing
Stealth reconnaissance


Future Improvements:
Email alerts
Automatic IP blocking
SIEM integration
Threat scoring system
Attack timeline graphs
Docker deployment
Learning Outcomes

This project demonstrates:

Intrusion Detection System design
Packet inspection techniques
Network attack detection
Machine learning anomaly detection
SOC-style monitoring
Security alerting systems


Author

Yves Chalhoub
Cybersecurity & Software Engineering Student
