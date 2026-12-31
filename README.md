# Network Traffic Sniffer & Isolation Forest Anomaly Detector

## Overview
- **`features.py`**: Shared 5-second time-window feature extractor (14 numerical features) used identically for synthetic training/evaluation and live TShark capture.
- **`sniffer.py`**: Interactive network sniffer with manual Wi-Fi USB dongle selection (using Linux `/sys/class/net/<iface>/wireless`, `phy80211`, `/proc/net/wireless`, and `iw`/`iwconfig`), Nmap subnet scanning, TShark live packet capture, 5-second window aggregation, and JSON streaming over TCP sockets.
- **`ml_detector.py`**: Unsupervised `IsolationForest` anomaly detector trained on synthetic normal and anomalous traffic windows, evaluated on separate synthetic test data, persisted via `joblib`, and served over a TCP socket for real-time inference.

## Setup
```bash
pip install -r requirements.txt
```
For local Linux live capture, also install `nmap` and `tshark`:
```bash
sudo apt-get update && sudo apt-get install -y nmap tshark wireless-tools iw
```

## Running

### 1. Train and Evaluate the ML Model (Synthetic Data)
```bash
python ml_detector.py --train --evaluate --window 5.0 --contamination 0.13
```

### 2. Integrated Local Execution (Linux with Wi-Fi USB Dongle)
Terminal 1 (start ML socket server):
```bash
python ml_detector.py --serve --host 127.0.0.1 --port 9999
```
Terminal 2 (start Sniffer, manually select Wi-Fi interface):
```bash
sudo -E python3 sniffer.py
```

### 3. Automated Tests (Non-Hardware / Synthetic)
```bash
pytest -v tests/test_pipeline.py
```

## Screenshots
Save genuine execution screenshots in `screenshots/` (separated into local hardware testing and GitHub-hosted synthetic testing).
