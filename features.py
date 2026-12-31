"""
Shared time-window feature engineering for synthetic and live network traffic.

Both the synthetic traffic generator/ML detector and the live TShark sniffer
use this module so training and inference share identical feature extraction.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple
import numpy as np


DEFAULT_WINDOW_SECONDS: float = 5.0

FEATURE_NAMES: List[str] = [
    "total_packets",
    "total_bytes",
    "packets_per_sec",
    "bytes_per_sec",
    "avg_packet_size",
    "max_packet_size",
    "min_packet_size",
    "tcp_count",
    "udp_count",
    "icmp_count",
    "unique_src_ips",
    "unique_dst_ips",
    "unique_dst_ports",
    "new_conn_freq",
]


@dataclass
class PacketRecord:
    """Normalized representation of a single network packet."""

    timestamp: float
    src_ip: str
    dst_ip: str
    protocol: str
    size: int
    src_port: Optional[int] = None
    dst_port: Optional[int] = None

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "PacketRecord":
        """Create a PacketRecord from a JSON/dict payload."""
        ts = float(data.get("timestamp", data.get("frame.time_epoch", 0.0)) or 0.0)
        src_ip = str(data.get("src_ip", data.get("ip.src", "")) or "").strip()
        dst_ip = str(data.get("dst_ip", data.get("ip.dst", "")) or "").strip()
        proto = str(
            data.get("protocol", data.get("_ws.col.Protocol", "OTHER")) or "OTHER"
        ).strip().upper()
        size_raw = data.get("size", data.get("frame.len", 0))
        try:
            size = int(size_raw) if size_raw not in (None, "") else 0
        except (TypeError, ValueError):
            size = 0

        def _parse_port(val: Any) -> Optional[int]:
            if val in (None, "", "-1"):
                return None
            try:
                p = int(str(val).split(",")[0].strip())
                return p if 0 <= p <= 65535 else None
            except (TypeError, ValueError):
                return None

        src_port = _parse_port(data.get("src_port"))
        dst_port = _parse_port(data.get("dst_port"))
        return cls(
            timestamp=ts,
            src_ip=src_ip,
            dst_ip=dst_ip,
            protocol=proto,
            size=max(0, size),
            src_port=src_port,
            dst_port=dst_port,
        )


def _classify_transport(protocol: str) -> str:
    """Map application/wire protocol names to TCP, UDP, ICMP, or OTHER."""
    p = protocol.upper()
    if p in {"TCP", "HTTP", "HTTPS", "TLS", "TLSv1.2", "TLSv1.3", "SSH", "FTP", "SMTP", "IMAP", "POP3", "SMB", "RDP", "TELNET"}:
        return "TCP"
    if p in {"UDP", "DNS", "QUIC", "DHCP", "NTP", "SNMP", "RTP", "RTCP", "SIP", "MDNS", "SSDP"}:
        return "UDP"
    if p in {"ICMP", "ICMPV6"}:
        return "ICMP"
    if "TCP" in p:
        return "TCP"
    if "UDP" in p:
        return "UDP"
    if "ICMP" in p:
        return "ICMP"
    return "OTHER"


def extract_window_features(
    packets: Sequence[PacketRecord],
    window_seconds: float = DEFAULT_WINDOW_SECONDS,
) -> Dict[str, float]:
    """
    Aggregate a sequence of PacketRecord objects into numerical window features.

    Args:
        packets: Packets belonging to a single time window.
        window_seconds: Duration of the aggregation window in seconds.

    Returns:
        Dictionary mapping each name in FEATURE_NAMES to its float value.
    """
    duration = max(float(window_seconds), 1e-6)
    total_packets = len(packets)

    if total_packets == 0:
        return {name: 0.0 for name in FEATURE_NAMES}

    sizes = [p.size for p in packets]
    total_bytes = sum(sizes)
    avg_size = total_bytes / total_packets
    max_size = max(sizes)
    min_size = min(sizes)

    tcp_count = 0
    udp_count = 0
    icmp_count = 0
    src_ips = set()
    dst_ips = set()
    dst_ports = set()
    connections = set()

    for pkt in packets:
        transport = _classify_transport(pkt.protocol)
        if transport == "TCP":
            tcp_count += 1
        elif transport == "UDP":
            udp_count += 1
        elif transport == "ICMP":
            icmp_count += 1

        if pkt.src_ip:
            src_ips.add(pkt.src_ip)
        if pkt.dst_ip:
            dst_ips.add(pkt.dst_ip)
        if pkt.dst_port is not None:
            dst_ports.add(pkt.dst_port)

        connections.add((pkt.src_ip, pkt.dst_ip, pkt.dst_port, transport))

    return {
        "total_packets": float(total_packets),
        "total_bytes": float(total_bytes),
        "packets_per_sec": float(total_packets / duration),
        "bytes_per_sec": float(total_bytes / duration),
        "avg_packet_size": float(avg_size),
        "max_packet_size": float(max_size),
        "min_packet_size": float(min_size),
        "tcp_count": float(tcp_count),
        "udp_count": float(udp_count),
        "icmp_count": float(icmp_count),
        "unique_src_ips": float(len(src_ips)),
        "unique_dst_ips": float(len(dst_ips)),
        "unique_dst_ports": float(len(dst_ports)),
        "new_conn_freq": float(len(connections) / duration),
    }


def features_dict_to_vector(feature_dict: Dict[str, float]) -> np.ndarray:
    """Convert a feature dictionary into a 1D numpy float64 vector in FEATURE_NAMES order."""
    return np.array([float(feature_dict.get(name, 0.0)) for name in FEATURE_NAMES], dtype=np.float64)


def feature_dicts_to_matrix(feature_dicts: Iterable[Dict[str, float]]) -> np.ndarray:
    """Convert an iterable of feature dictionaries into a 2D numpy float64 matrix."""
    rows = [features_dict_to_vector(fd) for fd in feature_dicts]
    if not rows:
        return np.empty((0, len(FEATURE_NAMES)), dtype=np.float64)
    return np.vstack(rows)


@dataclass
class TimeWindowAggregator:
    """
    Stateful streaming aggregator that buckets incoming PacketRecord objects
    into fixed-duration time windows and emits feature dictionaries.
    """

    window_seconds: float = DEFAULT_WINDOW_SECONDS
    _window_start: Optional[float] = field(default=None, init=False)
    _buffer: List[PacketRecord] = field(default_factory=list, init=False)

    def add_packet(self, packet: PacketRecord) -> Optional[Dict[str, Any]]:
        """
        Add a packet to the current window.

        Returns:
            A completed window payload dict if the packet crossed the window boundary,
            otherwise None.
        """
        if self._window_start is None:
            self._window_start = packet.timestamp

        completed: Optional[Dict[str, Any]] = None
        if packet.timestamp - self._window_start >= self.window_seconds:
            completed = self.flush()
            self._window_start = packet.timestamp

        self._buffer.append(packet)
        return completed

    def flush(self) -> Optional[Dict[str, Any]]:
        """Emit features for the currently buffered packets and reset the buffer."""
        if not self._buffer:
            return None

        features = extract_window_features(self._buffer, window_seconds=self.window_seconds)
        window_start = self._window_start if self._window_start is not None else self._buffer[0].timestamp
        window_end = window_start + self.window_seconds
        payload = {
            "type": "window_features",
            "window_start": window_start,
            "window_end": window_end,
            "window_seconds": self.window_seconds,
            "packet_count": len(self._buffer),
            "features": features,
        }
        self._buffer.clear()
        self._window_start = None
        return payload
