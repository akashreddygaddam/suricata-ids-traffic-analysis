#!/usr/bin/env python3
"""
Suricata Alert Report Generator
Parses eve.json alert events and produces a summary report,
CSV export, and charts for top signatures and alert timeline.
"""

import json
import csv
from collections import Counter
from datetime import datetime
import matplotlib
matplotlib.use('Agg')  # no GUI needed, just saves image files
import matplotlib.pyplot as plt

INPUT_FILE = "eve_sample.json"
CSV_OUTPUT = "alerts_report.csv"
SIG_CHART = "top_signatures.png"
TIMELINE_CHART = "alert_timeline.png"

def load_alerts(filepath):
    """Read eve.json (JSON-lines) and return only alert events."""
    alerts = []
    with open(filepath, "r") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                continue
            if event.get("event_type") == "alert":
                alerts.append(event)
    return alerts

def summarize(alerts):
    src_ip_counter = Counter()
    signature_counter = Counter()
    severity_counter = Counter()

    for a in alerts:
        src_ip_counter[a.get("src_ip", "unknown")] += 1
        sig = a.get("alert", {}).get("signature", "unknown")
        signature_counter[sig] += 1
        sev = a.get("alert", {}).get("severity", "unknown")
        severity_counter[sev] += 1

    return src_ip_counter, signature_counter, severity_counter

def export_csv(alerts, filepath):
    with open(filepath, "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["timestamp", "src_ip", "dest_ip", "dest_port", "signature", "severity"])
        for a in alerts:
            writer.writerow([
                a.get("timestamp", ""),
                a.get("src_ip", ""),
                a.get("dest_ip", ""),
                a.get("dest_port", ""),
                a.get("alert", {}).get("signature", ""),
                a.get("alert", {}).get("severity", ""),
            ])

def plot_top_signatures(signature_counter, filepath, top_n=10):
    top = signature_counter.most_common(top_n)
    if not top:
        return
    labels = [s[:40] for s, _ in top]  # truncate long names
    counts = [c for _, c in top]

    plt.figure(figsize=(10, 6))
    plt.barh(labels[::-1], counts[::-1], color="#4C72B0")
    plt.xlabel("Alert Count")
    plt.title("Top Suricata Signatures Triggered")
    plt.tight_layout()
    plt.savefig(filepath)
    plt.close()

def plot_timeline(alerts, filepath):
    if not alerts:
        return
    times = []
    for a in alerts:
        ts = a.get("timestamp", "")
        try:
            # Suricata timestamps look like 2026-07-30T07:03:30.605355-0500
            dt = datetime.strptime(ts[:19], "%Y-%m-%dT%H:%M:%S")
            times.append(dt)
        except ValueError:
            continue

    if not times:
        return

    times.sort()
    # Bucket by minute
    buckets = Counter([t.strftime("%Y-%m-%d %H:%M") for t in times])
    sorted_keys = sorted(buckets.keys())
    counts = [buckets[k] for k in sorted_keys]

    plt.figure(figsize=(12, 5))
    plt.plot(sorted_keys, counts, marker="o", color="#C44E52")
    plt.xticks(rotation=45, ha="right")
    plt.ylabel("Alerts per Minute")
    plt.title("Alert Timeline")
    plt.tight_layout()
    plt.savefig(filepath)
    plt.close()

def print_report(src_ip_counter, signature_counter, severity_counter, total):
    print("=" * 60)
    print("SURICATA ALERT SUMMARY REPORT")
    print("=" * 60)
    print(f"Total alerts analyzed: {total}\n")

    print("Top Attacking IPs:")
    for ip, count in src_ip_counter.most_common(10):
        print(f"  {ip:<20} {count} alerts")

    print("\nTop Signatures Triggered:")
    for sig, count in signature_counter.most_common(10):
        print(f"  [{count}] {sig}")

    print("\nAlerts by Severity:")
    for sev, count in sorted(severity_counter.items()):
        print(f"  Severity {sev}: {count} alerts")

    print("=" * 60)

def main():
    alerts = load_alerts(INPUT_FILE)
    if not alerts:
        print(f"No alerts found in {INPUT_FILE}. Check the file path and content.")
        return

    src_ip_counter, signature_counter, severity_counter = summarize(alerts)

    print_report(src_ip_counter, signature_counter, severity_counter, len(alerts))

    export_csv(alerts, CSV_OUTPUT)
    print(f"\nCSV report saved to: {CSV_OUTPUT}")

    plot_top_signatures(signature_counter, SIG_CHART)
    print(f"Chart saved to: {SIG_CHART}")

    plot_timeline(alerts, TIMELINE_CHART)
    print(f"Chart saved to: {TIMELINE_CHART}")

if __name__ == "__main__":
    main()
