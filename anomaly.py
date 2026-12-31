"""
Layer 2 synthetic anomaly packet generator for testing traffic_sniffer on Linux.

Sends 10 TCP packets with anomalous payload lengths (5 or 300 bytes of 'X')
over the selected network interface using Scapy Layer 2 injection (`sendp`).
"""

from __future__ import annotations

import argparse
import random
import sys
import time
from typing import Optional

from sniffer import get_interface_ipv4_and_subnet, getinter

try:
    from scapy.all import Ether, IP, Raw, TCP, sendp  # type: ignore
except ImportError:
    Ether = IP = Raw = TCP = sendp = None  # type: ignore


def send_anomalous_packets(
    interface: str,
    count: int = 10,
    interval: float = 1.0,
    dst_ip: Optional[str] = None,
) -> None:
    """Send Layer 2 TCP packets with anomalous payload lengths (5 or 300 bytes)."""
    if sendp is None:
        raise RuntimeError(
            "Scapy is required for Layer 2 packet injection. Install it with: pip install scapy"
        )

    src_ip, _ = get_interface_ipv4_and_subnet(interface)
    target_ip = dst_ip or src_ip

    print(f"[+] Sending Layer 2 packets via interface: {interface}")
    for idx in range(1, count + 1):
        payload_len = random.choice([5, 300])
        payload = b"X" * payload_len
        pkt = (
            Ether()
            / IP(src=src_ip, dst=target_ip)
            / TCP(sport=random.randint(1024, 65535), dport=80, flags="PA")
            / Raw(load=payload)
        )
        sendp(pkt, iface=interface, verbose=False)
        print(f"[+] Sent anomaly #{idx} | Payload length: {payload_len}")
        if idx < count and interval > 0:
            time.sleep(interval)


def main() -> None:
    if not sys.platform.startswith("linux"):
        raise RuntimeError("anomaly.py is supported on Linux only (requires Layer 2 AF_PACKET).")

    parser = argparse.ArgumentParser(description="Send Layer 2 anomaly test packets")
    parser.add_argument("-i", "--interface", help="Network interface to send packets on")
    parser.add_argument("-c", "--count", type=int, default=10, help="Number of packets to send")
    parser.add_argument("--interval", type=float, default=1.0, help="Seconds between packets")
    parser.add_argument("--dst-ip", default=None, help="Destination IP (defaults to interface IP)")
    args = parser.parse_args()

    interface = args.interface if args.interface else getinter(require_wifi=True)
    send_anomalous_packets(
        interface=interface,
        count=args.count,
        interval=args.interval,
        dst_ip=args.dst_ip,
    )


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n[+] Interrupted by user.")
        sys.exit(0)
    except Exception as exc:
        print(f"[!] Error: {exc}")
        sys.exit(1)
