# Real-Time Network Traffic Anomaly Detection Using Machine Learning

A **Linux-based** network traffic sniffer and real-time anomaly detection system that combines **Nmap** subnet discovery, **TShark** live packet capture, **5-second time-window aggregation** and an unsupervised **Isolation Forest** machine learning model communicating over **TCP sockets** using **JSON**.

---

## Overview

**Real-Time Network Traffic Anomaly Detector** is an end-to-end Linux network monitoring and real-time anomaly detection system that combines active network discovery, live packet capture, time-windowed feature engineering, and unsupervised machine learning:

- **Targeted Wireless Discovery & Capture**: On Linux, the sniffer inspects kernel network metadata (`/sys/class/net/<interface>/wireless`, `phy80211`, `/proc/net/wireless` and `iw`/`iwconfig`) to clearly distinguish wireless interfaces (including `wlan1`, `wlx...`, etc.) from Ethernet and virtual adapters. After manual selection and confirmation, it computes the interface's IPv4 subnet, scans active hosts and open ports with **Nmap** and starts **TShark** packet capture on that same interface with optional protocol, port and IP filters.
- **Why 5-Second Time-Window Aggregation**: Classifying individual packets in isolation often produces noisy predictions because a single packet lacks behavioral context. Instead, this system groups captured packets into **5-second time windows** and computes aggregate statistics—such as packet rate, byte rate, packet size distribution, protocol counts (TCP/UDP/ICMP), unique source/destination IPs, unique destination ports, and new connection frequency—so both synthetic training and live inference operate on the exact same behavioral representation.
- **Real-Time Socket Streaming & Unsupervised Detection**: As each 5-second window closes, the sniffer serializes the extracted features as **JSON** and streams them over a **TCP socket** to the ML detector server. The detector loads a **Joblib**-persisted **Isolation Forest** pipeline (trained on synthetic normal and anomalous traffic windows) and outputs real-time classifications (`1` for Normal, `-1` for Anomalous) along with anomaly scores.
- **Practical Interpretation & Testing**: Anomalous predictions (`-1`) highlight statistical deviations from normal traffic baselines—which may stem from legitimate traffic spikes, software updates, backups, unusual application activity, or potentially malicious behavior. The included `anomaly.py` utility lets you inject controlled Layer 2 test traffic on Linux to verify the full capture-to-detection pipeline end to end.

---

## Screenshots

### 1. Running the Network Sniffer (`sniffer.py`)
Interface detection, Nmap subnet scanning, interactive capture filter selection, live TShark packet capture, and CSV export on exit:

![Interface Detection and Nmap Scan](screenshots/01_nmap_interface_scan.jpg)
![Nmap Results and Filter Menu](screenshots/02_nmap_results_and_filter_menu.png)
![Live TShark Packet Capture](screenshots/03_tshark_live_capture.png)
![TShark Capture Saved](screenshots/04_tshark_capture_saved.png)

### 2. Injecting Test Anomaly Traffic (`anomaly.py`)
Sending synthetic anomalous Layer 2 payloads over the selected wireless interface to verify real-time detection:

![Anomaly Traffic Generator](screenshots/05_anomaly_traffic_generator.png)

### 3. Running the ML Anomaly Detector (`ml_detector.py`)
Model sanity check, TCP socket listener startup, real-time JSON anomaly detection (payload lengths 300 and 5), and clean shutdown:

![ML Detector Listening](screenshots/06_ml_detector_listening.png)
![ML Anomaly Detection Length 300](screenshots/07_ml_anomaly_detection_len300.png)
![ML Anomaly Detection Length 5 and Shutdown](screenshots/08_ml_anomaly_detection_len5_shutdown.png)

---

## Architecture Overview

The project consists of three cooperating Python modules (see [Project Structure](Project_Structure.md) for the directory layout):

1. **`sniffer.py`** (Linux Network Sniffer & Capture Client)
   - Enumerates all available network interfaces using `netifaces` and Linux kernel interfaces (`/sys/class/net/<iface>/wireless`, `phy80211`, `device/uevent`, `/proc/net/wireless`, `iw` and `iwconfig`).
   - Distinguishes **Wi-Fi (Wireless)**, **Ethernet**, **Loopback** and **Virtual/Other** interfaces without hardcoding `wlan0` (supporting `wlan1`, `wlx...`, `wlp...`, etc.).
   - Presents an interactive numbered selection menu, validates interface state and IPv4 configuration, requires explicit user confirmation and never silently falls back to Ethernet if Wi-Fi selection fails.
   - Calculates the interface's IPv4 CIDR subnet, runs an **Nmap** scan (`-sS -T4`, falling back to `-sT -T4` if unprivileged) and launches **TShark** on the same confirmed interface with optional interactive capture filters.
   - Buffers captured packets into **5-second time windows**, saves raw capture output to `captured_data/capture-<timestamp>.csv` and streams extracted window feature JSON payloads over a TCP socket to the ML detector.

2. **`features.py`** (Shared Time-Window Feature Extractor)
   - Defines `PacketRecord`, `extract_window_features()` and `TimeWindowAggregator`.
   - Guarantees identical feature extraction for both synthetic training/evaluation data and live TShark packet streams.

3. **`ml_detector.py`** (Isolation Forest Training, Evaluation & Real-Time Socket Server)
   - Generates synthetic **normal** traffic (web browsing over HTTP/HTTPS, DNS queries, background UDP/QUIC/NTP) and synthetic **anomalous** traffic (high-rate bursts, port-scan patterns, ICMP/UDP floods, bulk/jumbo transfers) without using real traffic for initial training.
   - Trains an unsupervised `StandardScaler` + `IsolationForest` pipeline (`1` = Normal, `-1` = Anomalous) with configurable `--contamination`.
   - Evaluates on a separate synthetic test dataset using ground-truth labels (for evaluation only, never passed to `fit()`), reporting accuracy, precision, recall, F1-score, confusion matrix and sample anomaly scores.
   - Persists and reloads the trained model via **Joblib** (`models/isolation_forest_model.joblib`).
   - Runs a TCP socket server (`--serve`) that receives JSON window features (or raw packet JSON) from `sniffer.py` and prints real-time anomaly predictions and scores.
   - Explicitly notes that an anomaly (`-1`) indicates a statistical deviation from baseline traffic—which can be caused by legitimate traffic spikes, software updates, backups, unusual application behavior, or potentially malicious activity.

4. **`anomaly.py`** (Layer 2 Test Anomaly Generator)
   - Uses `getinter()` from `sniffer.py` (or `-i <interface>`) to select the Linux wireless interface and resolve its IPv4 address.
   - Injects 10 Layer 2 TCP packets via Scapy (`sendp`) with anomalous payload lengths of `5` or `300` bytes (`b"X" * length`) at 1-second intervals so you can verify live capture and ML detection end-to-end.

---

## Key Features

- **Manual Wi-Fi Interface Selection (`getinter()`)**: Displays all interfaces with index, name, type, IPv4 address and UP/DOWN status; suggests a single Wi-Fi interface when detected while still requiring manual selection and confirmation.
- **Linux-Native Wireless Detection**: Inspects `/sys/class/net/<interface>/wireless`, `/sys/class/net/<interface>/phy80211`, `device/uevent` (`DEVTYPE=wlan`), `/proc/net/wireless`, `iw`, and `iwconfig`.
- **Interactive TShark Capture Filtering**: Filter by service categories (File Sharing, Remote Access & Management, VoIP, Web & Application, Email, Infrastructure), specific protocols, custom ports, or specific IP addresses.
- **5-Second Window Aggregation**: Aggregates packets over configurable time windows (default `5.0` seconds) instead of classifying isolated packets.
- **Unsupervised ML Pipeline**: Uses `sklearn.ensemble.IsolationForest` with `StandardScaler` and `joblib` persistence.

---

## Prerequisites & Installation

### Supported Operating System
- **Linux** (Ubuntu / Debian-based distributions recommended; requires Linux `/sys/class/net` wireless detection, `nmap` and `tshark`).

### Installation Steps
1. **Install required Linux system packages:**
   ```bash
   sudo apt-get update
   sudo apt-get install -y python3 python3-pip python3-venv nmap tshark iw wireless-tools
   ```

2. **Create a Python virtual environment and install dependencies:**
   ```bash
   python3 -m venv .venv
   source .venv/bin/activate
   pip install -r requirements.txt
   ```

---

## Training and Running the Detector and Sniffer

### 1. Train and Evaluate the Isolation Forest Model
Generates synthetic normal and anomalous traffic windows, trains the Isolation Forest model, evaluates it on a separate synthetic test set and saves it to `models/isolation_forest_model.joblib`:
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
5. Press `Ctrl+C` to flush the final window, save the CSV capture and exit cleanly.

### 4. Inject Test Anomaly Traffic (Optional)
While `ml_detector.py --serve` and `sniffer.py` are running, run `anomaly.py` in a third terminal to send 10 Layer 2 test packets over the selected interface:
```bash
sudo -E .venv/bin/python3 anomaly.py
```
You can also specify the interface directly without the interactive prompt:
```bash
sudo -E .venv/bin/python3 anomaly.py -i <wireless_interface>
```

---

## Legal Disclaimer

This project is intended strictly for **educational purposes**, **authorized security testing** and **network monitoring on networks that you own or have explicit written permission to monitor**.

- Running active network scans (`nmap`), packet capture (`tshark`), or Layer 2 packet injection (`anomaly.py`) on networks without prior authorization may violate applicable laws, organizational policies, or terms of service.
- You are solely responsible for ensuring that your use of this software complies with all local, state, national and international laws.
- The authors and contributors provide this software "as is" without warranty of any kind and assume no liability for any misuse or damage resulting from its use.
