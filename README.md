# Network Traffic Analyzer
A Python-based network traffic analyzer built using Scapy on Ubuntu Linux.

## Topics
`cybersecurity` `networking` `blue-team` `SOC` `packet-capture` `python` `scapy` `linux`

## What it does
- Captures live network packets in real time
- Identifies source IP, destination IP, protocol (TCP/UDP), and port
- Detects suspicious activity when an IP exceeds 15 packets (brute force/DDoS pattern)
- Generates a timestamped CSV report of all captured traffic

## Tools Used
- Python 3
- Scapy
- Ubuntu Linux (VirtualBox VM)
- VS Code

## How to run
```bash
sudo python3 analyzer.py
```

## Sample Output
![alt text](<Screenshot from 2026-07-03 01-07-37.png>)

## What I learned
- How packets travel across a network
- TCP vs UDP differences and common ports (443, 53, 22)
- How SOC analysts detect anomalies through packet volume thresholds
- How to log security events to structured CSV reports

## Installation
```bash
pip3 install scapy pandas
```
Run with sudo (required for packet capture):
```bash
sudo python3 analyzer.py
```

## Author
Nikita | B.Sc Computer Science, University of Delhi
