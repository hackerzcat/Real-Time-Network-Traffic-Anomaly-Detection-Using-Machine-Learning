# traffic_sniffer

A **Linux-only** network traffic sniffer and real-time anomaly detection system that combines **Nmap** subnet discovery, **TShark** live packet capture, **5-second time-window feature engineering**, and an unsupervised **Isolation Forest** machine learning model communicating over **TCP sockets** using **JSON**.

---

## Table of Contents
- [Architecture Overview](#architecture-overview)
- [Key Features](#key-features)
- [Project Structure](#project-structure)
- [Time-Window Feature Engineering](#time-window-feature-engineering)
- [Prerequisites & Installation (Linux)](#prerequisites--installation-linux)
- [Usage](#usage)
- [Automated Testing & CI](#automated-testing--ci)
- [Screenshots](#screenshots)

---

## Architecture Overview

The project consists of three cooperating Python modules:

1. **`sniffer.py`** (Linux Network Sniffer & Capture Client)
   - Enumerates all available network interfaces using `netifaces` and Linux kernel interfaces (`/sys/class/net/<iface>/wireless`, `phy80211`, `device/uevent`, `/proc/net/wireless`, `iw`, and `iwconfig`).
   - Distinguishes **Wi-Fi (Wireless)**, **Ethernet**, **Loopback**, and **Virtual/Other** interfaces without hardcoding `wlan0` (supporting `wlan1`, `wlx...`, `wlp...`, etc.).
   - Presents an interactive numbered selection menu, validates interface state and IPv4 configuration, requires explicit user confirmation, and never silently falls back to Ethernet if Wi-Fi selection fails.
   - Calculates the interface's IPv4 CIDR subnet, runs an **Nmap** scan (`-sS -T4`, falling back to `-sT -T4` if unprivileged), and launches **TShark** on the same confirmed interface with optional interactive capture filters.
   - Buffers captured packets into **5-second time windows** via `TimeWindowAggregator`, extracts 14 numerical features, saves raw capture output to `captured_data/capture-<timestamp>.csv`, and streams window feature JSON payloads over a TCP socket to the ML detector.

2. **`features.py`** (Shared Time-Window Feature Extractor)
   - Defines `PacketRecord`, `extract_window_features()`, and `TimeWindowAggregator`.
   - Guarantees **100% identical feature extraction** for both synthetic training/evaluation data and live TShark packet streams.

3. **`ml_detector.py`** (Isolation Forest Training, Evaluation & Real-Time Socket Server)
   - Generates synthetic **normal** traffic (web browsing over HTTP/HTTPS, DNS queries, background UDP/QUIC/NTP) and synthetic **anomalous** traffic (high-rate bursts, port-scan patterns, ICMP/UDP floods, bulk/jumbo transfers) without using real traffic for initial training.
   - Trains an unsupervised `StandardScaler` + `IsolationForest` pipeline (`1` = Normal, `-1` = Anomalous) with configurable `--contamination`.
   - Evaluates on a separate synthetic test dataset using ground-truth labels (for evaluation only, never passed to `fit()`), reporting accuracy, precision, recall, F1-score, confusion matrix, and sample anomaly scores.
   - Persists and reloads the trained model via **Joblib** (`models/isolation_forest_model.joblib`).
   - Runs a TCP socket server (`--serve`) that receives JSON window features (or raw packet JSON) from `sniffer.py` and prints real-time anomaly predictions and scores.
   - Explicitly notes that an anomaly (`-1`) indicates a statistical deviation from baseline traffic—which can be caused by legitimate traffic spikes, software updates, backups, unusual application behavior, or potentially malicious activity.

---

## Key Features

- **Manual Wi-Fi Interface Selection (`getinter()`)**: Displays all interfaces with index, name, type, IPv4 address, and UP/DOWN status; suggests a single Wi-Fi interface when detected while still requiring manual selection and confirmation.
- **Linux-Native Wireless Detection**: Inspects `/sys/class/net/<interface>/wireless`, `/sys/class/net/<interface>/phy80211`, `device/uevent` (`DEVTYPE=wlan`), `/proc/net/wireless`, `iw`, and `iwconfig`.
- **Interactive TShark Capture Filtering**: Filter by service categories (File Sharing, Remote Access & Management, VoIP, Web & Application, Email, Infrastructure), specific protocols, custom ports, or specific IP addresses.
- **5-Second Window Aggregation**: Aggregates packets over configurable time windows (default `5.0` seconds) instead of classifying isolated packets.
- **Unsupervised ML Pipeline**: Uses `sklearn.ensemble.IsolationForest` with `StandardScaler` and `joblib` persistence.

---

## Project Structure

```text
traffic_sniffer/
├── features.py                  # Shared 5-second window feature extraction & PacketRecord
├── sniffer.py                   # Linux sniffer: interface selection, Nmap scan, TShark capture, socket client
├── ml_detector.py               # Synthetic data generator, Isolation Forest trainer/evaluator, Joblib & TCP server
├── requirements.txt             # Python dependencies
├── tests/
│   └── test_pipeline.py         # Unit & socket integration tests (synthetic + mocked interfaces)
├── .github/
│   └── workflows/
│       └── ci.yml               # GitHub Actions workflow for syntax, ML training/eval, and pytest
├── screenshots/                 # Execution screenshots
├── models/                      # Saved Joblib model artifacts (gitignored)
└── captured_data/               # Live TShark CSV captures (gitignored)
```

---

## Time-Window Feature Engineering

Each 5-second window is converted into the following 14 numerical features in `features.py`:

| Feature | Description |
|---|---|
| `total_packets` | Total number of packets captured in the window |
| `total_bytes` | Total bytes transferred across all packets in the window |
| `packets_per_sec` | Packet rate (`total_packets / window_seconds`) |
| `bytes_per_sec` | Byte rate (`total_bytes / window_seconds`) |
| `avg_packet_size` | Mean packet size in bytes |
| `max_packet_size` | Maximum packet size in bytes |
| `min_packet_size` | Minimum packet size in bytes |
| `tcp_count` | Count of TCP-based packets (TCP, HTTP, HTTPS, SSH, etc.) |
| `udp_count` | Count of UDP-based packets (UDP, DNS, QUIC, NTP, etc.) |
| `icmp_count` | Count of ICMP / ICMPv6 packets |
| `unique_src_ips` | Number of distinct source IP addresses |
| `unique_dst_ips` | Number of distinct destination IP addresses |
| `unique_dst_ports` | Number of distinct destination ports |
| `new_conn_freq` | Unique `(src_ip, dst_ip, dst_port, transport)` flows per second |

---

## Prerequisites & Installation (Linux)

1. **Install system tools (Debian/Ubuntu):**
   ```bash
   sudo apt-get update
   sudo apt-get install -y python3 python3-pip python3-venv nmap tshark iw wireless-tools
   ```

2. **Create a virtual environment and install Python dependencies:**
   ```bash
   python3 -m venv .venv
   source .venv/bin/activate
   pip install -r requirements.txt
   ```

---

## Usage

### 1. Train and Evaluate the Isolation Forest Model
Generates synthetic normal and anomalous traffic windows, trains the Isolation Forest model, evaluates it on a separate synthetic test set, and saves it to `models/isolation_forest_model.joblib`:
```bash
python3 ml_detector.py --train --evaluate --window 5.0 --contamination 0.13
```

### 2. Start the Real-Time ML Detector Server
Loads the saved Joblib model and listens on `127.0.0.1:9999` (configurable via `--host` and `--port`):
```bash
python3 ml_detector.py --serve --host 127.0.0.1 --port 9999
```

### 3. Run the Network Sniffer
Run in a second terminal with root privileges (required for Nmap SYN scans and TShark live packet capture):
```bash
sudo -E .venv/bin/python3 sniffer.py
```
Follow the interactive prompts to:
1. Select and confirm your wireless interface by number.
2. Review the Nmap subnet scan results.
3. Optionally configure TShark service/port/IP capture filters.
4. Observe live packet capture and 5-second window transmissions to `ml_detector.py`.
5. Press `Ctrl+C` to flush the final window, save the CSV capture, and exit cleanly.

---

## Automated Testing & CI

Run the non-hardware-dependent unit and socket integration tests:
```bash
python3 -m pytest -v tests/test_pipeline.py
```
GitHub Actions (`.github/workflows/ci.yml`) automatically runs Python syntax validation, synthetic Isolation Forest training/evaluation, and `pytest` on `ubuntu-latest`.

---

## Screenshots

### 1. Interface Detection & Nmap Subnet Scan
![Interface Detection and Nmap Scan](screenshots/01_nmap_interface_scan.jpg)

### 2. Nmap Port Scan Results & Interactive Capture Filter Menu
![Nmap Results and Filter Menu](screenshots/02_nmap_results_and_filter_menu.png)

### 3. Live TShark Packet Capture
![Live TShark Packet Capture](screenshots/03_tshark_live_capture.png)

### 4. TShark Capture Completion & Saved CSV Output
![TShark Capture Saved](screenshots/04_tshark_capture_saved.png)

### 5. Synthetic Anomaly Traffic Injection Test
![Anomaly Traffic Generator](screenshots/05_anomaly_traffic_generator.png)

### 6. ML Detector Startup, Sanity Check & Initial Anomaly Detection
![ML Detector Listening](screenshots/06_ml_detector_listening.png)

### 7. ML Anomaly Detection Output (Payload Length 300)
![ML Anomaly Detection Length 300](screenshots/07_ml_anomaly_detection_len300.png)

### 8. ML Anomaly Detection Output (Payload Length 5) & Clean Shutdown
![ML Anomaly Detection Length 5 and Shutdown](screenshots/08_ml_anomaly_detection_len5_shutdown.png)
