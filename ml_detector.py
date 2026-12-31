"""
Machine Learning Anomaly Detector using Isolation Forest and Time-Window Features.

Supports:
1. Synthetic normal & anomalous network traffic generation (without using real traffic).
2. Time-window feature extraction (shared with sniffer.py via features.py).
3. Unsupervised Isolation Forest training with configurable contamination.
4. Evaluation on separate synthetic test data using known labels (for evaluation only).
5. Model persistence with Joblib (save/load).
6. Real-time TCP socket server for live inference with sniffer.py.
"""

from __future__ import annotations

import argparse
import json
import os
import random
import signal
import socket
import sys
import threading
from typing import Any, Dict, List, Optional, Tuple

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

from features import (
    DEFAULT_WINDOW_SECONDS,
    FEATURE_NAMES,
    PacketRecord,
    TimeWindowAggregator,
    extract_window_features,
    feature_dicts_to_matrix,
    features_dict_to_vector,
)


DEFAULT_MODEL_PATH = os.path.join(os.getcwd(), "models", "isolation_forest_model.joblib")
DEFAULT_HOST = os.environ.get("ML_HOST", "127.0.0.1")
DEFAULT_PORT = int(os.environ.get("ML_PORT", "9999"))


def _generate_normal_window(
    rng: random.Random,
    window_start: float,
    window_seconds: float,
) -> List[PacketRecord]:
    """Generate a single synthetic window of normal network traffic."""
    packets: List[PacketRecord] = []
    # Ordinary browsing, DNS, and background UDP/TCP traffic (~15-160 packets per 5s)
    num_packets = rng.randint(15, 160)
    local_ips = [f"192.168.1.{rng.randint(10, 14)}" for _ in range(rng.randint(1, 3))]
    remote_ips = [f"93.184.216.{rng.randint(10, 50)}" for _ in range(rng.randint(2, 8))]
    dns_server = "8.8.8.8"

    for i in range(num_packets):
        ts = window_start + rng.uniform(0.0, window_seconds)
        src_ip = rng.choice(local_ips)
        traffic_kind = rng.random()

        if traffic_kind < 0.65:
            # Regular HTTPS/HTTP web browsing
            proto = rng.choice(["HTTPS", "TCP", "HTTP"])
            dst_ip = rng.choice(remote_ips)
            dst_port = rng.choice([443, 80, 8080])
            src_port = rng.randint(49152, 65000)
            size = rng.randint(120, 1460)
        elif traffic_kind < 0.85:
            # Normal DNS requests
            proto = "DNS"
            dst_ip = dns_server
            dst_port = 53
            src_port = rng.randint(49152, 65000)
            size = rng.randint(60, 190)
        else:
            # Normal UDP / QUIC / NTP background
            proto = rng.choice(["UDP", "QUIC", "NTP"])
            dst_ip = rng.choice(remote_ips)
            dst_port = rng.choice([443, 123, 5353])
            src_port = rng.randint(49152, 65000)
            size = rng.randint(70, 900)

        packets.append(
            PacketRecord(
                timestamp=ts,
                src_ip=src_ip,
                dst_ip=dst_ip,
                protocol=proto,
                size=size,
                src_port=src_port,
                dst_port=dst_port,
            )
        )
    return packets


def _generate_anomalous_window(
    rng: random.Random,
    window_start: float,
    window_seconds: float,
) -> List[PacketRecord]:
    """
    Generate a single synthetic window of anomalous network traffic.

    Covers multiple anomaly patterns (high packet/byte bursts, unusual packet sizes,
    many unique destination ports, unusual protocol distributions, and unexpected
    source/destination patterns).
    """
    packets: List[PacketRecord] = []
    anomaly_mode = rng.choice(
        ["high_rate_burst", "port_scan_pattern", "icmp_udp_flood", "jumbo_transfer"]
    )

    if anomaly_mode == "high_rate_burst":
        num_packets = rng.randint(500, 1200)
        src_pool = [f"10.0.{rng.randint(1, 5)}.{rng.randint(1, 250)}" for _ in range(rng.randint(15, 45))]
        dst_ip = "192.168.1.10"
        for _ in range(num_packets):
            packets.append(
                PacketRecord(
                    timestamp=window_start + rng.uniform(0.0, window_seconds),
                    src_ip=rng.choice(src_pool),
                    dst_ip=dst_ip,
                    protocol=rng.choice(["TCP", "UDP"]),
                    size=rng.randint(40, 120),
                    src_port=rng.randint(1024, 65535),
                    dst_port=rng.choice([80, 443]),
                )
            )
    elif anomaly_mode == "port_scan_pattern":
        num_packets = rng.randint(250, 600)
        src_ip = "192.168.1.99"
        dst_ips = [f"192.168.1.{rng.randint(1, 60)}" for _ in range(rng.randint(10, 30))]
        for _ in range(num_packets):
            packets.append(
                PacketRecord(
                    timestamp=window_start + rng.uniform(0.0, window_seconds),
                    src_ip=src_ip,
                    dst_ip=rng.choice(dst_ips),
                    protocol="TCP",
                    size=rng.randint(44, 74),
                    src_port=rng.randint(30000, 60000),
                    dst_port=rng.randint(1, 10000),
                )
            )
    elif anomaly_mode == "icmp_udp_flood":
        num_packets = rng.randint(450, 1000)
        src_pool = [f"172.16.{rng.randint(0, 10)}.{rng.randint(1, 200)}" for _ in range(rng.randint(10, 35))]
        for _ in range(num_packets):
            proto = rng.choice(["ICMP", "UDP"])
            packets.append(
                PacketRecord(
                    timestamp=window_start + rng.uniform(0.0, window_seconds),
                    src_ip=rng.choice(src_pool),
                    dst_ip="192.168.1.10",
                    protocol=proto,
                    size=rng.randint(500, 1480),
                    src_port=None if proto == "ICMP" else rng.randint(1024, 65535),
                    dst_port=None if proto == "ICMP" else rng.randint(1, 65535),
                )
            )
    else:  # jumbo_transfer (e.g., large backup / update / unexpected bulk exfiltration)
        num_packets = rng.randint(350, 800)
        for _ in range(num_packets):
            packets.append(
                PacketRecord(
                    timestamp=window_start + rng.uniform(0.0, window_seconds),
                    src_ip="192.168.1.12",
                    dst_ip=f"198.51.100.{rng.randint(1, 20)}",
                    protocol="TCP",
                    size=rng.randint(1400, 9000),
                    src_port=rng.randint(40000, 65000),
                    dst_port=rng.choice([443, 8443, 9000]),
                )
            )

    return packets


def generate_synthetic_dataset(
    n_normal: int = 200,
    n_anomalous: int = 30,
    window_seconds: float = DEFAULT_WINDOW_SECONDS,
    seed: int = 42,
) -> Tuple[np.ndarray, np.ndarray, List[Dict[str, float]]]:
    """
    Generate synthetic time-windowed traffic features and ground-truth evaluation labels.

    Labels follow Isolation Forest convention:
      1 = Normal traffic
     -1 = Anomalous traffic
    """
    rng = random.Random(seed)
    feature_dicts: List[Dict[str, float]] = []
    labels: List[int] = []

    current_ts = 1_700_000_000.0
    for _ in range(n_normal):
        pkts = _generate_normal_window(rng, current_ts, window_seconds)
        feature_dicts.append(extract_window_features(pkts, window_seconds=window_seconds))
        labels.append(1)
        current_ts += window_seconds

    for _ in range(n_anomalous):
        pkts = _generate_anomalous_window(rng, current_ts, window_seconds)
        feature_dicts.append(extract_window_features(pkts, window_seconds=window_seconds))
        labels.append(-1)
        current_ts += window_seconds

    # Shuffle order deterministically
    combined = list(zip(feature_dicts, labels))
    rng.shuffle(combined)
    shuffled_dicts = [item[0] for item in combined]
    shuffled_labels = np.array([item[1] for item in combined], dtype=np.int64)

    X = feature_dicts_to_matrix(shuffled_dicts)
    return X, shuffled_labels, shuffled_dicts


def train_isolation_forest(
    X_train: np.ndarray,
    contamination: float = 0.13,
    random_state: int = 42,
) -> Pipeline:
    """
    Train an unsupervised StandardScaler + IsolationForest pipeline.

    Note: Isolation Forest is unsupervised; no labels are passed to fit().
    """
    pipeline = Pipeline(
        [
            ("scaler", StandardScaler()),
            (
                "model",
                IsolationForest(
                    n_estimators=200,
                    contamination=contamination,
                    random_state=random_state,
                    n_jobs=-1,
                ),
            ),
        ]
    )
    pipeline.fit(X_train)
    return pipeline


def evaluate_model(
    pipeline: Pipeline,
    X_test: np.ndarray,
    y_test: np.ndarray,
    sample_count: int = 6,
) -> Dict[str, Any]:
    """Evaluate Isolation Forest predictions against known synthetic test labels."""
    preds = pipeline.predict(X_test)
    scores = pipeline.decision_function(X_test)

    acc = float(accuracy_score(y_test, preds))
    # Treat -1 (Anomalous) as the positive class for anomaly detection metrics
    prec = float(precision_score(y_test, preds, pos_label=-1, zero_division=0))
    rec = float(recall_score(y_test, preds, pos_label=-1, zero_division=0))
    f1 = float(f1_score(y_test, preds, pos_label=-1, zero_division=0))
    cm = confusion_matrix(y_test, preds, labels=[1, -1])

    print("\n" + "=" * 70)
    print("Isolation Forest Evaluation on Separate Synthetic Test Data")
    print("=" * 70)
    print(f"Total Test Windows : {len(y_test)} (Normal=1: {int(np.sum(y_test == 1))}, Anomalous=-1: {int(np.sum(y_test == -1))})")
    print(f"Accuracy           : {acc:.4f}")
    print(f"Anomaly Precision  : {prec:.4f}")
    print(f"Anomaly Recall     : {rec:.4f}")
    print(f"Anomaly F1-Score   : {f1:.4f}")
    print("\nConfusion Matrix (rows=true [1, -1], cols=pred [1, -1]):")
    print(cm)
    print("\nClassification Report:")
    print(classification_report(y_test, preds, labels=[1, -1], target_names=["Normal (1)", "Anomalous (-1)"], zero_division=0))

    print("Sample Predictions & Anomaly Scores:")
    for i in range(min(sample_count, len(y_test))):
        label_str = "NORMAL (1)" if preds[i] == 1 else "ANOMALOUS (-1)"
        true_str = "NORMAL (1)" if y_test[i] == 1 else "ANOMALOUS (-1)"
        print(
            f"  Window #{i + 1}: Pred={label_str:<15} | True={true_str:<15} | Score={scores[i]:+.4f}"
        )
    print(
        "\n[Note] Anomalous predictions (-1) indicate statistical deviations from normal\n"
        "       traffic baselines. Possible causes include legitimate traffic spikes,\n"
        "       software updates, backups, unusual application activity, or potentially\n"
        "       malicious activity."
    )
    print("=" * 70)

    return {
        "accuracy": acc,
        "precision": prec,
        "recall": rec,
        "f1": f1,
        "confusion_matrix": cm.tolist(),
    }


def save_model(
    pipeline: Pipeline,
    model_path: str = DEFAULT_MODEL_PATH,
    window_seconds: float = DEFAULT_WINDOW_SECONDS,
    contamination: float = 0.13,
) -> str:
    """Persist the trained pipeline and metadata using Joblib."""
    os.makedirs(os.path.dirname(os.path.abspath(model_path)), exist_ok=True)
    artifact = {
        "pipeline": pipeline,
        "feature_names": FEATURE_NAMES,
        "window_seconds": window_seconds,
        "contamination": contamination,
    }
    joblib.dump(artifact, model_path)
    print(f"[+] Model saved to: {model_path}")
    return model_path


def load_model(model_path: str = DEFAULT_MODEL_PATH) -> Dict[str, Any]:
    """Load a previously saved Isolation Forest artifact using Joblib."""
    if not os.path.exists(model_path):
        raise FileNotFoundError(
            f"Model file not found at '{model_path}'. Run training first (--train)."
        )
    artifact = joblib.load(model_path)
    return artifact


def predict_window(pipeline: Pipeline, feature_dict: Dict[str, float]) -> Tuple[int, float]:
    """Run real-time inference on a single window feature dictionary."""
    vec = features_dict_to_vector(feature_dict).reshape(1, -1)
    pred = int(pipeline.predict(vec)[0])
    score = float(pipeline.decision_function(vec)[0])
    return pred, score


def _format_prediction_line(
    window_idx: int,
    pred: int,
    score: float,
    features: Dict[str, float],
) -> str:
    """Format a human-readable prediction log line."""
    status = "NORMAL (1)" if pred == 1 else "ANOMALOUS (-1)"
    base = (
        f"[Window #{window_idx}] {status} | score={score:+.4f} | "
        f"pkts={int(features.get('total_packets', 0))} | "
        f"pkt/s={features.get('packets_per_sec', 0.0):.1f} | "
        f"bytes/s={features.get('bytes_per_sec', 0.0):.1f} | "
        f"dst_ports={int(features.get('unique_dst_ports', 0))}"
    )
    if pred == -1:
        base += " -> Unusual traffic pattern (could be spike, update, backup, or suspicious activity)"
    return base


def serve_detector(
    model_path: str = DEFAULT_MODEL_PATH,
    host: str = DEFAULT_HOST,
    port: int = DEFAULT_PORT,
    window_seconds: float = DEFAULT_WINDOW_SECONDS,
) -> None:
    """
    Start a TCP socket server that receives JSON window features (or raw packet JSON)
    from sniffer.py and outputs real-time Isolation Forest predictions.
    """
    artifact = load_model(model_path)
    pipeline: Pipeline = artifact["pipeline"]
    model_window = float(artifact.get("window_seconds", window_seconds))

    running = True

    def _handle_signal(signum: int, frame: Any) -> None:
        nonlocal running
        running = False

    if threading.current_thread() is threading.main_thread():
        signal.signal(signal.SIGINT, _handle_signal)
        if hasattr(signal, "SIGTERM"):
            signal.signal(signal.SIGTERM, _handle_signal)

    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.settimeout(1.0)
    server.bind((host, port))
    server.listen(5)

    print(f"[+] ML Detector loaded model from: {model_path}")
    print(f"[+] Listening on {host}:{port} (window={model_window}s). Press Ctrl+C to stop.")

    window_idx = 0
    try:
        while running:
            try:
                conn, addr = server.accept()
            except socket.timeout:
                continue

            print(f"[+] Sniffer connected from {addr[0]}:{addr[1]}")
            aggregator = TimeWindowAggregator(window_seconds=model_window)
            buffer = ""

            with conn:
                conn.settimeout(1.0)
                while running:
                    try:
                        chunk = conn.recv(4096)
                    except socket.timeout:
                        continue
                    if not chunk:
                        break

                    buffer += chunk.decode("utf-8", errors="ignore")
                    while "\n" in buffer:
                        line, buffer = buffer.split("\n", 1)
                        line = line.strip()
                        if not line:
                            continue

                        try:
                            payload = json.loads(line)
                        except json.JSONDecodeError as exc:
                            print(f"[!] Invalid JSON received: {exc}")
                            continue

                        if payload.get("type") == "window_features" and "features" in payload:
                            features = payload["features"]
                            window_idx += 1
                            pred, score = predict_window(pipeline, features)
                            print(_format_prediction_line(window_idx, pred, score, features))
                        else:
                            pkt = PacketRecord.from_dict(payload)
                            completed = aggregator.add_packet(pkt)
                            if completed:
                                features = completed["features"]
                                window_idx += 1
                                pred, score = predict_window(pipeline, features)
                                print(_format_prediction_line(window_idx, pred, score, features))

                final_window = aggregator.flush()
                if final_window:
                    features = final_window["features"]
                    window_idx += 1
                    pred, score = predict_window(pipeline, features)
                    print(_format_prediction_line(window_idx, pred, score, features))

            print(f"[*] Connection closed from {addr[0]}:{addr[1]}")
    finally:
        server.close()
        print("[+] ML Detector terminated cleanly.")


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Isolation Forest Network Traffic Anomaly Detector"
    )
    parser.add_argument("--train", action="store_true", help="Train on synthetic data and save model")
    parser.add_argument("--evaluate", action="store_true", help="Evaluate model on separate synthetic test data")
    parser.add_argument("--serve", action="store_true", help="Run real-time TCP socket inference server")
    parser.add_argument("--model-path", default=DEFAULT_MODEL_PATH, help="Path to Joblib model file")
    parser.add_argument("--contamination", type=float, default=0.13, help="Isolation Forest contamination")
    parser.add_argument("--window", type=float, default=DEFAULT_WINDOW_SECONDS, help="Time window in seconds")
    parser.add_argument("--host", default=DEFAULT_HOST, help="Socket server bind host")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT, help="Socket server bind port")
    args = parser.parse_args()

    # Default behavior: train + evaluate if no action flag is provided
    if not (args.train or args.evaluate or args.serve):
        args.train = True
        args.evaluate = True

    if args.train:
        print(
            f"[+] Generating synthetic training data (window={args.window}s, contamination={args.contamination})..."
        )
        X_train, _, _ = generate_synthetic_dataset(
            n_normal=220, n_anomalous=33, window_seconds=args.window, seed=42
        )
        pipeline = train_isolation_forest(X_train, contamination=args.contamination, random_state=42)
        save_model(
            pipeline,
            model_path=args.model_path,
            window_seconds=args.window,
            contamination=args.contamination,
        )

    if args.evaluate:
        artifact = load_model(args.model_path)
        pipeline = artifact["pipeline"]
        X_test, y_test, _ = generate_synthetic_dataset(
            n_normal=120, n_anomalous=25, window_seconds=args.window, seed=999
        )
        evaluate_model(pipeline, X_test, y_test)

    if args.serve:
        serve_detector(
            model_path=args.model_path,
            host=args.host,
            port=args.port,
            window_seconds=args.window,
        )


if __name__ == "__main__":
    main()
