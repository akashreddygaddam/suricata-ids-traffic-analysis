# Suricata Network IDS & Traffic Analysis

A home-lab Network Intrusion Detection System built with **Suricata**, deployed to detect and analyze reconnaissance, scanning, and brute-force traffic across an isolated VMware lab network. Includes a custom **Python tool** for parsing raw Suricata alert logs into a readable summary report, CSV export, and visual charts.

![Python](https://img.shields.io/badge/python-3.12-blue)
![Suricata](https://img.shields.io/badge/IDS-Suricata%207.0.3-orange)
![License](https://img.shields.io/badge/license-MIT-green)
![Category](https://img.shields.io/badge/Blue%20Team-Detection%20Engineering-red)

## Overview

This project simulates a small enterprise network segment monitored by a Suricata sensor. An attacker machine (Kali Linux) was used to generate real reconnaissance, scanning, and brute-force traffic against a target host, while Suricata — loaded with the full Emerging Threats Open ruleset (~52,000 signatures) — inspected traffic live and generated alerts. A Python script then parses those alerts into attacker summaries, signature breakdowns, and timeline charts.

**Why this project:** Standing up detection tooling and understanding *why* alerts do or don't fire is core Tier 1 SOC work — this project focuses on that detection-and-triage side, complementing my [Cowrie SSH Honeypot project](https://github.com/akashreddygaddam/cowrie-ssh-honeypot), which focuses on deception and attacker behavior capture.

## Architecture
┌─────────────────┐ ┌──────────────────────┐
│ Kali Linux │ ───► │ Ubuntu Sensor VM │
│ (Attacker) │ │ Suricata IDS │
│ 192.168.50.20 │ │ 192.168.50.10 │
└─────────────────┘ │ Interface: ens33 │
│ Ruleset: ET Open │
│ (52,000+ signatures) │
└──────────┬───────────┘
│
▼
/var/log/suricata/eve.json
│
▼
suricata_report.py (Python)
│
┌─────────────┼─────────────┐
▼ ▼ ▼
alerts_report.csv top_signatures.png alert_timeline.png

All VMs run on an isolated VMware **Host-only network (VMnet2, 192.168.50.0/24)** — no traffic leaves the lab, and the Sensor uses a second NAT-connected adapter solely for rule updates.

## Attack Scenarios Tested

| Attack Type | Tool | Signature Triggered |
|---|---|---|
| TCP SYN scan | `nmap -sS` | ET SCAN Potential SSH Scan |
| NULL / Xmas scan | `nmap -sN` / `-sX` | (evasion technique — see Lessons Learned) |
| OS & service detection | `nmap -sV -O` | SURICATA ICMPv4 unknown code |
| Vulnerability scan | `nmap --script vuln` | ET SCAN Suspicious inbound to MySQL/PostgreSQL/MSSQL/Oracle SQL, ET SCAN Potential VNC Scan |
| SSH brute-force | `hydra` (8 parallel threads) | ET SCAN Potential SSH Scan |
| Host fingerprinting | Kali DHCP request | ET INFO Possible Kali Linux hostname in DHCP Request Packet |

## Sample Output
============================================================
SURICATA ALERT SUMMARY REPORT

Total alerts analyzed: 44

Top Attacking IPs:
192.168.50.20 31 alerts
0.0.0.0 9 alerts
192.168.50.10 4 alerts

Top Signatures Triggered:
[12] GPL ICMP PING *NIX
[9] ET INFO Possible Kali Linux hostname in DHCP Request Packet
[8] SURICATA ICMPv4 unknown code
[5] ET SCAN Potential SSH Scan
[2] ET SCAN Suspicious inbound to mySQL port 3306
[2] ET SCAN Suspicious inbound to Oracle SQL port 1521
[2] ET SCAN Potential VNC Scan 5800-5820
[2] ET SCAN Suspicious inbound to MSSQL port 1433
[2] ET SCAN Suspicious inbound to PostgreSQL port 5432

Alerts by Severity:
Severity 1: 9 alerts
Severity 2: 15 alerts
Severity 3: 20 alerts

![Top Signatures](output/top_signatures.png)
![Alert Timeline](output/alert_timeline.png)

## Key Findings / What I Learned

- **HOME_NET misconfiguration silently breaks detection.** My first several attack runs produced *zero* alerts even though traffic was clearly reaching the sensor. The root cause: Suricata's default `HOME_NET` covered the entire `/24` subnet — including the attacker's own IP — so rules requiring traffic to originate from `$EXTERNAL_NET` never matched. Narrowing `HOME_NET` to just the protected host (`/32`) immediately fixed detection. This is a very common real-world misconfiguration.
- **Not every attack tool triggers every signature.** A signature specifically written for `libssh`-based brute-force tools never fired against Hydra/OpenSSH traffic, since the client banner didn't match — a good reminder that signature-based detection is pattern-specific, not universal.
- **Threshold-based rules need enough volume to fire.** The "ET SCAN Potential SSH Scan" rule requires 5 new connections within 120 seconds from one source; a handful of scattered login attempts didn't cross that bar until traffic was consolidated into rapid, parallel connections.
- **Leftover configuration from other projects can silently break a new one.** An old NAT redirect rule (from a separate SSH honeypot project) was still active on the same VM and was quietly redirecting all SSH traffic away from port 22 — causing "connection refused" errors that looked like a Suricata problem but were actually an nftables leftover.

## How to Run This

1. Set up two VMs on an isolated host-only network (VMware or VirtualBox).
2. Install Suricata on the sensor: `sudo apt install suricata`
3. Set `HOME_NET` in `/etc/suricata/suricata.yaml` to the protected host only (see `suricata.yaml.example`).
4. Update rules: `sudo suricata-update`
5. Run Suricata: `sudo suricata -c /etc/suricata/suricata.yaml -i <interface> -D`
6. Generate traffic from an attacker VM (Nmap, Hydra, etc.)
7. Parse the results:
```bash
   pip install -r requirements.txt
   python3 suricata_report.py
```

## Skills Demonstrated

- Suricata deployment, configuration, and rule tuning
- Network segmentation and isolated lab design (VMware host-only networking)
- Signature-based detection concepts (HOME_NET/EXTERNAL_NET, thresholds, rule categories)
- Attack simulation (reconnaissance, scanning, brute-force) using industry-standard tools
- Python log parsing, data aggregation, and visualization (pandas, matplotlib)
- Root-cause troubleshooting of networking and detection misconfigurations

## Repo Structure

suricata-ids-traffic-analysis/
├── README.md
├── suricata_report.py
├── requirements.txt
├── suricata.yaml.example
├── sample_logs/
│ └── eve.json.sample
└── output/
├── alerts_report.csv
├── top_signatures.png
└── alert_timeline.png
