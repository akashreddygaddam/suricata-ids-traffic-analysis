# Suricata Network IDS & Traffic Analysis

<div align="center">

![Python](https://img.shields.io/badge/Python-3.12-3776AB?style=flat-square&logo=python&logoColor=white)
![Suricata](https://img.shields.io/badge/Suricata-7.0.3-orange?style=flat-square&logo=shield&logoColor=white)
![License](https://img.shields.io/badge/License-MIT-green?style=flat-square)
![Focus](https://img.shields.io/badge/Focus-Detection%20Engineering-red?style=flat-square)

</div>

> A home-lab **Network Intrusion Detection System** built with Suricata — deployed to detect and analyze reconnaissance, scanning, and brute-force traffic across an isolated VMware lab network. Includes a custom **Python analysis tool** that turns raw Suricata alerts into a readable summary report, CSV export, and visual charts.

<div align="center">

| 🎯 Attacks Simulated | 🚨 Alerts Captured | 🔍 Signature Types | 🐍 Analysis Tool |
|:---:|:---:|:---:|:---:|
| 6 | 44 | 6+ | Python |

</div>

**Related project:** [Cowrie SSH Honeypot](https://github.com/akashreddygaddam/cowrie-ssh-honeypot) — deception & attacker behavior capture (this project covers the detection side)

---

## Background & Approach

<div align="center">

# 🛡️ Suricata Network IDS & Traffic Analysis

**A home-lab Network Intrusion Detection System built with Suricata — detecting and analyzing reconnaissance, scanning, and brute-force traffic, with a custom Python tool for alert triage and reporting.**

![Python](https://img.shields.io/badge/Python-3.12-3776AB?style=for-the-badge&logo=python&logoColor=white)
![Suricata](https://img.shields.io/badge/Suricata-7.0.3-orange?style=for-the-badge)
![License](https://img.shields.io/badge/License-MIT-green?style=for-the-badge)
![Category](https://img.shields.io/badge/Blue%20Team-Detection%20Engineering-red?style=for-the-badge)

[View Sample Report](output/alerts_report.csv) · [See Screenshots](#evidence) · [Cowrie Honeypot Project](https://github.com/akashreddygaddam/cowrie-ssh-honeypot)

</div>

---

## Overview

This project simulates a small network segment monitored by a Suricata sensor. An attacker machine (Kali Linux) generated real reconnaissance, scanning, and brute-force traffic against a target host, while Suricata — loaded with the full Emerging Threats Open ruleset (~52,000 signatures) — inspected traffic live and generated alerts. A Python script then parses those alerts into attacker summaries, signature breakdowns, and timeline charts.

**Why this project:** understanding *why* alerts do or don't fire is core Tier 1 SOC work — this project focuses on that detection-and-triage side, complementing my [Cowrie SSH Honeypot project](https://github.com/akashreddygaddam/cowrie-ssh-honeypot), which focuses on deception and attacker behavior capture.

## Architecture

![Architecture Diagram](architecture-diagram.svg)

The lab runs on an isolated VMware host-only network — no traffic leaves the segment.

- **Kali Linux (attacker)** — `192.168.50.20` — runs Nmap scans and Hydra brute-force attempts
- **Ubuntu Sensor VM** — `192.168.50.10` — runs Suricata on interface `ens33`, `HOME_NET` scoped to itself (`/32`), 52,000+ Emerging Threats signatures loaded
- Suricata writes alerts to `/var/log/suricata/eve.json`
- `suricata_report.py` parses that log into a CSV report and two charts (top signatures, alert timeline)

The Sensor also has a second NAT-connected adapter (not part of the lab traffic) used only for downloading rule updates.

## Attack Scenarios Tested

| # | Attack Type | Tool | Signature Triggered |
|---|---|---|---|
| 1 | TCP SYN scan | `nmap -sS` | ET SCAN Potential SSH Scan |
| 2 | NULL / Xmas scan | `nmap -sN` / `-sX` | Evasion technique — see Key Findings |
| 3 | OS & service detection | `nmap -sV -O` | SURICATA ICMPv4 unknown code |
| 4 | Vulnerability scan | `nmap --script vuln` | ET SCAN Suspicious inbound to MySQL / PostgreSQL / MSSQL / Oracle SQL, ET SCAN Potential VNC Scan |
| 5 | SSH brute-force | `hydra` (8 parallel threads) | ET SCAN Potential SSH Scan |
| 6 | Host fingerprinting | Kali DHCP request | ET INFO Possible Kali Linux hostname in DHCP Request Packet |

## Evidence

**Suricata installed and confirmed running (7.0.3, 52,000+ signatures):**
![Suricata Installed](screenshots/01-suricata-installed.png)

**Root-causing a HOME_NET misconfiguration that was silently blocking detection:**
![HOME_NET Fix](screenshots/02-homenet-fix-confirmed.png)

**First confirmed detection — a real SSH scan alert from the attacker VM:**
![First SSH Scan Alert](screenshots/03-first-ssh-scan-alert.png)

**Vulnerability scan triggering multiple database-probe signatures:**
![Multi-Signature Detection](screenshots/04-multi-signature-detection.png)

**Python report tool summarizing all captured alerts:**
![Python Report Output](screenshots/05-python-report-output.png)

## Sample Output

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

- **HOME_NET misconfiguration silently breaks detection.** My first several attack runs produced zero alerts even though traffic was clearly reaching the sensor. The root cause: Suricata's default `HOME_NET` covered the entire `/24` subnet — including the attacker's own IP — so rules requiring traffic to originate from `$EXTERNAL_NET` never matched. Narrowing `HOME_NET` to just the protected host (`/32`) immediately fixed detection.
- **Not every attack tool triggers every signature.** A signature written specifically for `libssh`-based brute-force tools never fired against Hydra/OpenSSH traffic, since the client banner didn't match — a reminder that signature-based detection is pattern-specific, not universal.
- **Threshold-based rules need enough volume to fire.** The SSH scan rule requires 5 new connections within 120 seconds from one source; scattered login attempts didn't cross that bar until traffic was consolidated into rapid, parallel connections.
- **Leftover configuration from other projects can silently break a new one.** An old NAT redirect rule (from a separate SSH honeypot project on the same VM) was quietly redirecting all SSH traffic away from port 22, producing "connection refused" errors that looked like a Suricata problem but were actually an nftables leftover.

## How to Run This

1. Set up two VMs on an isolated host-only network (VMware or VirtualBox).
2. Install Suricata on the sensor:
```bash
   sudo apt install suricata
```
3. Set `HOME_NET` in `/etc/suricata/suricata.yaml` to the protected host only (see `suricata.yaml.example`).
4. Update rules:
```bash
   sudo suricata-update
```
5. Run Suricata:
```bash
   sudo suricata -c /etc/suricata/suricata.yaml -i <interface> -D
```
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

## Future Improvements

- Ship alerts into an ELK stack (Elasticsearch/Logstash/Kibana) for dashboard-based triage instead of static CSV/PNG output
- Add a Metasploitable2 victim VM to capture real exploitation traffic, not just scanning
- Write custom Suricata rules for scenarios the default ET Open ruleset doesn't cover
- Automate the attack + report pipeline with a shell script for one-command lab resets

## Acknowledgments

Built using the free **Emerging Threats Open** ruleset from Proofpoint, and the open-source **Suricata** IDS engine. Lab design and attack scenarios developed independently as a self-directed learning project.

## License

This project is licensed under the MIT License — see the [LICENSE](LICENSE) file for details.

## Repo Structure

suricata-ids-traffic-analysis/
├── README.md
├── suricata_report.py
├── requirements.txt
├── suricata.yaml.example
├── screenshots/
│ ├── 01-suricata-installed.png
│ ├── 02-homenet-fix-confirmed.png
│ ├── 03-first-ssh-scan-alert.png
│ ├── 04-multi-signature-detection.png
│ └── 05-python-report-output.png
├── sample_logs/
│ └── eve.json.sample
└── output/
├── alerts_report.csv
├── top_signatures.png
└── alert_timeline.png

