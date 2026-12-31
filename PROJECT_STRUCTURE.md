# Project Structure

```text
traffic_sniffer/
├── features.py                  # Shared 5-second window feature extraction & PacketRecord
├── sniffer.py                   # Linux sniffer: interface selection, Nmap scan, TShark capture, socket client
├── ml_detector.py               # Synthetic data generator, Isolation Forest trainer/evaluator, Joblib & TCP server
├── anomaly.py                   # Layer 2 Scapy anomaly packet generator for end-to-end testing
├── requirements.txt             # Python dependencies
├── PROJECT_STRUCTURE.md         # Repository directory layout
├── README.md                    # Main documentation and execution screenshots
├── tests/
│   └── test_pipeline.py         # Unit & socket integration tests (synthetic + mocked interfaces)
├── .github/
│   └── workflows/
│       └── ci.yml               # GitHub Actions workflow for syntax, ML training/eval, and pytest
├── screenshots/                 # Execution screenshots
├── models/                      # Saved Joblib model artifacts (gitignored)
└── captured_data/               # Live TShark CSV captures (gitignored)
```

## Module Summary

- **`features.py`**: Normalizes packet records (`PacketRecord`), aggregates packets into fixed time windows (`TimeWindowAggregator`), and extracts numerical features consistently across synthetic training data and live traffic.
- **`sniffer.py`**: Performs Linux wireless interface detection and manual selection (`getinter()`), subnet calculation (`get_interface_ipv4_and_subnet()`), Nmap scanning (`nmapscan()`), TShark packet capture (`snifftraffic()`), and TCP JSON streaming to the ML detector.
- **`ml_detector.py`**: Generates synthetic normal and anomalous traffic windows, trains and evaluates the unsupervised `IsolationForest` pipeline, persists models using `joblib`, and serves real-time predictions over a TCP socket (`--serve`).
- **`anomaly.py`**: Sends Layer 2 TCP test packets with anomalous payload lengths (5 or 300 bytes) via Scapy `sendp` over the selected Linux wireless interface to verify live capture and ML detection.
