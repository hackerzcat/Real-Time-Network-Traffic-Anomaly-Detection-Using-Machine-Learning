"""
Automated tests for non-hardware-dependent sniffer logic, time-window feature
extraction, Isolation Forest training/evaluation, Joblib persistence, and
TCP socket communication.
"""

from __future__ import annotations

import json
import os
import socket
import sys
import threading
import time
from unittest import mock

import pytest

# Ensure project root is importable
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from features import (
    FEATURE_NAMES,
    PacketRecord,
    TimeWindowAggregator,
    extract_window_features,
)
from ml_detector import (
    evaluate_model,
    generate_synthetic_dataset,
    load_model,
    predict_window,
    save_model,
    serve_detector,
    train_isolation_forest,
)


def test_time_window_feature_extraction_consistency():
    packets = [
        PacketRecord(100.0, "192.168.1.10", "93.184.216.34", "HTTPS", 1200, 50001, 443),
        PacketRecord(101.0, "192.168.1.10", "8.8.8.8", "DNS", 80, 50002, 53),
        PacketRecord(102.0, "192.168.1.11", "93.184.216.34", "ICMP", 64, None, None),
    ]
    feats = extract_window_features(packets, window_seconds=5.0)
    assert list(feats.keys()) == FEATURE_NAMES
    assert feats["total_packets"] == 3.0
    assert feats["total_bytes"] == 1344.0
    assert feats["tcp_count"] == 1.0
    assert feats["udp_count"] == 1.0
    assert feats["icmp_count"] == 1.0
    assert feats["unique_src_ips"] == 2.0
    assert feats["unique_dst_ips"] == 2.0
    assert feats["unique_dst_ports"] == 2.0
    assert feats["max_packet_size"] == 1200.0
    assert feats["min_packet_size"] == 64.0


def test_streaming_aggregator_emits_5s_windows():
    agg = TimeWindowAggregator(window_seconds=5.0)
    assert agg.add_packet(PacketRecord(10.0, "10.0.0.1", "10.0.0.2", "TCP", 100, 1234, 80)) is None
    assert agg.add_packet(PacketRecord(14.9, "10.0.0.1", "10.0.0.2", "TCP", 200, 1234, 80)) is None
    window = agg.add_packet(PacketRecord(15.1, "10.0.0.1", "10.0.0.2", "UDP", 50, 1235, 53))
    assert window is not None
    assert window["type"] == "window_features"
    assert window["packet_count"] == 2
    assert window["features"]["total_bytes"] == 300.0
    final_win = agg.flush()
    assert final_win is not None
    assert final_win["packet_count"] == 1


def test_isolation_forest_train_eval_save_load(tmp_path):
    X_train, _, _ = generate_synthetic_dataset(n_normal=150, n_anomalous=22, window_seconds=5.0, seed=42)
    pipeline = train_isolation_forest(X_train, contamination=0.13, random_state=42)

    model_file = str(tmp_path / "if_model.joblib")
    save_model(pipeline, model_path=model_file, window_seconds=5.0, contamination=0.13)
    loaded = load_model(model_file)

    X_test, y_test, test_dicts = generate_synthetic_dataset(n_normal=80, n_anomalous=20, window_seconds=5.0, seed=777)
    metrics = evaluate_model(loaded["pipeline"], X_test, y_test)
    assert metrics["accuracy"] >= 0.85
    assert metrics["recall"] >= 0.80

    # Verify individual predictions return valid Isolation Forest labels (1 or -1)
    for fd in test_dicts[:5]:
        pred, score = predict_window(loaded["pipeline"], fd)
        assert pred in (1, -1)
        assert isinstance(score, float)


def test_socket_communication_with_synthetic_traffic(tmp_path):
    X_train, _, _ = generate_synthetic_dataset(n_normal=120, n_anomalous=18, window_seconds=5.0, seed=42)
    pipeline = train_isolation_forest(X_train, contamination=0.13, random_state=42)
    model_file = str(tmp_path / "socket_model.joblib")
    save_model(pipeline, model_path=model_file, window_seconds=5.0, contamination=0.13)

    # Pick a free ephemeral port
    probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    probe.bind(("127.0.0.1", 0))
    port = probe.getsockname()[1]
    probe.close()

    server_thread = threading.Thread(
        target=serve_detector,
        kwargs={"model_path": model_file, "host": "127.0.0.1", "port": port, "window_seconds": 5.0},
        daemon=True,
    )
    server_thread.start()
    time.sleep(0.4)

    _, _, sample_dicts = generate_synthetic_dataset(n_normal=2, n_anomalous=2, window_seconds=5.0, seed=123)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as client:
        client.connect(("127.0.0.1", port))
        for fd in sample_dicts:
            payload = {"type": "window_features", "window_seconds": 5.0, "packet_count": int(fd["total_packets"]), "features": fd}
            client.sendall((json.dumps(payload) + "\n").encode("utf-8"))
        time.sleep(0.3)

    assert server_thread.is_alive()


def test_sniffer_interface_selection_and_validation(monkeypatch):
    netifaces_mock = mock.MagicMock()
    nmap_mock = mock.MagicMock()
    monkeypatch.setitem(sys.modules, "netifaces", netifaces_mock)
    monkeypatch.setitem(sys.modules, "nmap", nmap_mock)

    import importlib
    import sniffer
    importlib.reload(sniffer)

    netifaces_mock.AF_INET = 2
    netifaces_mock.interfaces.return_value = ["lo", "enp3s0", "wlx00c0ca987654"]
    netifaces_mock.ifaddresses.side_effect = lambda iface: {
        "lo": {2: [{"addr": "127.0.0.1", "netmask": "255.0.0.0"}]},
        "enp3s0": {2: [{"addr": "192.168.1.50", "netmask": "255.255.255.0"}]},
        "wlx00c0ca987654": {2: [{"addr": "192.168.1.88", "netmask": "255.255.255.0"}]},
    }[iface]

    # Mock user selecting invalid choice, then Ethernet (declined), then Wi-Fi (confirmed)
    inputs = iter(["99", "2", "n", "3", "y"])
    monkeypatch.setattr("builtins.input", lambda _: next(inputs))

    chosen = sniffer.getinter(require_wifi=True)
    assert chosen == "wlx00c0ca987654"
    ip, subnet = sniffer.get_interface_ipv4_and_subnet(chosen)
    assert ip == "192.168.1.88"
    assert subnet == "192.168.1.0/24"
