# Intelligent Network Traffic Monitor & Automated IDS

An advanced, real-time network traffic sniffer and intrusion detection system (IDS). This application intercepts raw network frames asynchronously, logs metrics to an optimized SQLite database layer, dynamically detects malicious activities (such as fast-cadence port scanning), and deploys instant host-isolation mitigation rules natively via the Windows Firewall kernel.

## Features

- **Asynchronous Capture Engine:** Powered by Python threads and Scapy to handle high-throughput packet streams cleanly without dropping frames.
- **Dynamic Port Scan Detection:** Implements a sliding time-window frequency tracking matrix to flag active probes targeting local hosts.
- **Automated Active Containment:** Instantly spawns automated `netsh` firewall block commands to neutralize threats upon detection.
- **High-Contrast Dark Mode Dashboard:** Web portal using Chart.js lines/doughnuts and high-visibility Bootstrap cards featuring live-updating alerts.
- **On-Demand Forensic Reporting:** Generates clean, corporate-ready downloadable PDF security audits natively through ReportLab.

## Repository Structure

```text
Intelligent-Traffic-Monitor/
├── database/
│   ├── db_setup.py          # Absolute Database setup schema compiler
│   └── traffic.db           # SQLite Database file (Auto-generated)
├── backend/
│   ├── app.py               # Flask Web Server & Core API Engine
│   ├── capture.py           # Multi-threaded Scapy Packet Sniffer
│   ├── parser.py            # Layer 3 / Layer 4 Header Dissector
│   └── detection.py         # Anomaly Threat Analyzer & Firewall Blocker
├── frontend/
│   ├── templates/
│   │   └── index.html       # Dynamic Dashboard UI Layout
│   └── static/js/
│       └── dashboard.js     # Real-time AJAX Polling Matrix & Chart Engine
└── simulate_scan.py         # Evaluation Simulation Testing Utility
```
