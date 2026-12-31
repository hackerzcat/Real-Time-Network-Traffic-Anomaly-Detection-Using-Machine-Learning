"""
Network Sniffer with Manual Wi-Fi Interface Selection, Nmap Scanning,
TShark Live Capture, 5-Second Time-Window Aggregation, and ML Socket Streaming.
"""

from __future__ import annotations

import datetime
import ipaddress
import json
import os
import shutil
import socket
import subprocess
import sys
import time
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

import netifaces
import nmap

from features import DEFAULT_WINDOW_SECONDS, PacketRecord, TimeWindowAggregator


DEFAULT_ML_HOST = os.environ.get("ML_HOST", "127.0.0.1")
DEFAULT_ML_PORT = int(os.environ.get("ML_PORT", "9999"))
DEFAULT_CAPTURE_DIR = os.environ.get(
    "CAPTURE_DIR", os.path.join(os.getcwd(), "captured_data")
)


@dataclass
class InterfaceInfo:
    """Metadata describing a detected network interface."""

    name: str
    iface_type: str  # "Wi-Fi (Wireless)", "Ethernet", "Loopback", "Virtual/Other"
    is_wireless: bool
    is_ethernet: bool
    ipv4: Optional[str]
    netmask: Optional[str]
    subnet: Optional[str]
    is_up: bool


def question(prompt: str) -> str:
    """Prompt the user for a Y/N answer until valid input is received."""
    while True:
        ans = input(prompt).strip()
        if ans in ("y", "Y", "n", "N"):
            return ans
        print("[!] Please enter valid input. [Y/N]")


def _read_text_file(path: str) -> Optional[str]:
    """Safely read a small sysfs/procfs text file, returning None if unavailable."""
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            return f.read().strip()
    except OSError:
        return None


def _check_iw_wireless(interface: str) -> Optional[bool]:
    """Use `iw` or `iwconfig` if available to check whether an interface is wireless."""
    iw_bin = shutil.which("iw")
    if iw_bin:
        res = subprocess.run(
            [iw_bin, "dev", interface, "info"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )
        if res.returncode == 0:
            return True

    iwconfig_bin = shutil.which("iwconfig")
    if iwconfig_bin:
        res = subprocess.run(
            [iwconfig_bin, interface],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=False,
        )
        if res.returncode == 0 and "no wireless extensions" not in res.stderr.lower():
            return True
        if "no wireless extensions" in res.stderr.lower():
            return False

    return None


def detect_interface_type(interface: str) -> Tuple[str, bool, bool]:
    """
    Classify a network interface as Wi-Fi (Wireless), Ethernet, Loopback, or Virtual/Other.

    Uses Linux sysfs (`/sys/class/net/<iface>/wireless`, `phy80211`, `device/uevent`,
    `/proc/net/wireless`), plus `iw`/`iwconfig` where available, without assuming
    the interface name is always `wlan0`.
    """
    if interface == "lo" or interface.startswith("lo"):
        return ("Loopback", False, False)

    sys_net = f"/sys/class/net/{interface}"
    if os.path.isdir(sys_net):
        # 1. Primary Linux wireless detection: /sys/class/net/<iface>/wireless or phy80211
        if os.path.exists(os.path.join(sys_net, "wireless")) or os.path.exists(
            os.path.join(sys_net, "phy80211")
        ):
            return ("Wi-Fi (Wireless)", True, False)

        # 2. Check device/uevent for DEVTYPE=wlan
        uevent = _read_text_file(os.path.join(sys_net, "device", "uevent"))
        if uevent and "DEVTYPE=wlan" in uevent:
            return ("Wi-Fi (Wireless)", True, False)

        # 3. Check /proc/net/wireless
        proc_wireless = _read_text_file("/proc/net/wireless")
        if proc_wireless:
            for line in proc_wireless.splitlines()[2:]:
                iface_col = line.split(":", 1)[0].strip()
                if iface_col == interface:
                    return ("Wi-Fi (Wireless)", True, False)

        # 4. Check iw / iwconfig
        iw_result = _check_iw_wireless(interface)
        if iw_result is True:
            return ("Wi-Fi (Wireless)", True, False)

        # 5. Virtual interfaces typically lack a backing hardware device symlink
        has_device = os.path.exists(os.path.join(sys_net, "device"))
        arp_type = _read_text_file(os.path.join(sys_net, "type"))
        if has_device and arp_type == "1":
            return ("Ethernet", False, True)

        if interface.startswith(("docker", "br-", "veth", "virbr", "tun", "tap", "wg")):
            return ("Virtual/Other", False, False)

        if arp_type == "1":
            return ("Virtual/Other", False, False)

    # Fallback when sysfs is not present (e.g. non-Linux test environments)
    iw_result = _check_iw_wireless(interface)
    if iw_result is True:
        return ("Wi-Fi (Wireless)", True, False)

    lower = interface.lower()
    if lower.startswith(("wlan", "wlx", "wlp", "wifi", "wi-fi")):
        return ("Wi-Fi (Wireless)", True, False)
    if lower.startswith(("eth", "enp", "eno", "ens", "enx", "ethernet")):
        return ("Ethernet", False, True)
    return ("Virtual/Other", False, False)


def _is_interface_up(interface: str) -> bool:
    """Check whether the interface is operationally up (if detectable via sysfs)."""
    operstate = _read_text_file(f"/sys/class/net/{interface}/operstate")
    if operstate is not None:
        return operstate.lower() in {"up", "unknown"}
    return True


def list_network_interfaces() -> List[InterfaceInfo]:
    """Enumerate all available network interfaces with type and IPv4 metadata."""
    interfaces: List[InterfaceInfo] = []
    for iface in netifaces.interfaces():
        iface_type, is_wireless, is_ethernet = detect_interface_type(iface)
        addrs = netifaces.ifaddresses(iface)
        ipv4 = None
        netmask = None
        subnet = None

        if netifaces.AF_INET in addrs and addrs[netifaces.AF_INET]:
            ipinfo = addrs[netifaces.AF_INET][0]
            ipv4 = ipinfo.get("addr")
            netmask = ipinfo.get("netmask")
            if ipv4 and netmask:
                try:
                    subnet = str(
                        ipaddress.IPv4Network(f"{ipv4}/{netmask}", strict=False)
                    )
                except ValueError:
                    subnet = None

        interfaces.append(
            InterfaceInfo(
                name=iface,
                iface_type=iface_type,
                is_wireless=is_wireless,
                is_ethernet=is_ethernet,
                ipv4=ipv4,
                netmask=netmask,
                subnet=subnet,
                is_up=_is_interface_up(iface),
            )
        )
    return interfaces


def display_interfaces(interfaces: List[InterfaceInfo]) -> None:
    """Print a formatted table of all detected network interfaces."""
    print("\n" + "=" * 78)
    print("Available Network Interfaces:")
    print("-" * 78)
    print(f"{'#':<4} {'Interface':<18} {'Type':<20} {'IPv4 Address':<17} {'Status'}")
    print("-" * 78)
    for idx, info in enumerate(interfaces, start=1):
        ip_str = info.ipv4 if info.ipv4 else "No IPv4"
        status = "UP" if info.is_up else "DOWN"
        marker = " [Wi-Fi]" if info.is_wireless else ""
        print(f"{idx:<4} {info.name:<18} {info.iface_type:<20} {ip_str:<17} {status}{marker}")
    print("=" * 78)


def getinter(require_wifi: bool = True) -> str:
    """
    Display all network interfaces and allow manual selection by number.

    - Distinguishes Wi-Fi interfaces from Ethernet and virtual interfaces.
    - Suggests the Wi-Fi interface when only one is detected, while still requiring
      manual selection/confirmation.
    - Never silently falls back to Ethernet if Wi-Fi selection fails.
    - Validates availability, IPv4 assignment, and confirms before returning.
    """
    interfaces = list_network_interfaces()
    if not interfaces:
        raise RuntimeError("No network interfaces found on this system.")

    wifi_indices = [i for i, info in enumerate(interfaces, start=1) if info.is_wireless]

    while True:
        display_interfaces(interfaces)

        if len(wifi_indices) == 1:
            suggested = interfaces[wifi_indices[0] - 1]
            print(
                f"[*] Single Wi-Fi interface detected: [{wifi_indices[0]}] "
                f"{suggested.name} (IPv4: {suggested.ipv4 or 'No IPv4'})"
            )
        elif len(wifi_indices) == 0:
            print(
                "[!] Warning: No wireless (Wi-Fi) interface detected via Linux wireless checks."
            )
            print(
                "[!] Please verify your Wi-Fi USB dongle is connected and recognized."
            )

        choice = input(
            "\n[?] Enter the number of the interface to use (or 'q' to quit): "
        ).strip()

        if choice.lower() == "q":
            raise RuntimeError("Interface selection cancelled by user.")

        if not choice.isdigit():
            print("[!] Invalid input. Please enter a valid interface number.")
            continue

        idx = int(choice)
        if idx < 1 or idx > len(interfaces):
            print(f"[!] Selection out of range. Choose between 1 and {len(interfaces)}.")
            continue

        selected = interfaces[idx - 1]

        if selected.name not in netifaces.interfaces():
            print(f"[!] Error: Interface '{selected.name}' is no longer available.")
            interfaces = list_network_interfaces()
            continue

        if not selected.is_up:
            print(
                f"[!] Error: Selected interface '{selected.name}' is DOWN/unavailable."
            )
            continue

        if not selected.ipv4 or not selected.subnet:
            print(
                f"[!] Error: Selected interface '{selected.name}' has no IPv4 address assigned."
            )
            continue

        if require_wifi and not selected.is_wireless:
            print(
                f"[!] Warning: '{selected.name}' is classified as '{selected.iface_type}', NOT Wi-Fi."
            )
            if selected.is_ethernet:
                print("[!] Ethernet will NOT be selected automatically for Wi-Fi capture.")
            proceed_non_wifi = question(
                f"[?] Are you sure you want to use non-Wi-Fi interface '{selected.name}'? [Y/N]: "
            )
            if proceed_non_wifi in ("n", "N"):
                continue

        print(
            f"\n[+] Selected Interface: {selected.name}\n"
            f"    Type   : {selected.iface_type}\n"
            f"    IPv4   : {selected.ipv4}\n"
            f"    Subnet : {selected.subnet}"
        )
        confirm = question(f"[?] Confirm using '{selected.name}' for Nmap and TShark? [Y/N]: ")
        if confirm in ("y", "Y"):
            return selected.name

        print("[*] Selection cancelled. Please choose an interface again.")


def get_interface_ipv4_and_subnet(interface: str) -> Tuple[str, str]:
    """Return (ipv4_address, cidr_subnet) for the given interface."""
    if interface not in netifaces.interfaces():
        raise RuntimeError(f"Selected interface '{interface}' is unavailable.")

    addrs = netifaces.ifaddresses(interface)
    if netifaces.AF_INET not in addrs or not addrs[netifaces.AF_INET]:
        raise RuntimeError(f"Interface '{interface}' does not have an IPv4 address.")

    ipinfo = addrs[netifaces.AF_INET][0]
    ip = ipinfo["addr"]
    netmask = ipinfo["netmask"]
    network = ipaddress.IPv4Network(f"{ip}/{netmask}", strict=False)
    return ip, str(network)


def getip(interface: str) -> str:
    """Return the CIDR network subnet for the given interface."""
    _, subnet = get_interface_ipv4_and_subnet(interface)
    return subnet


def nmapscan(target: str) -> None:
    """Run an Nmap scan on the target subnet."""
    print(f"[+] Scanning target subnet: {target}")
    scanner = nmap.PortScanner()
    try:
        scanner.scan(hosts=target, arguments="-sS -T4")
    except nmap.PortScannerError as exc:
        print(f"[!] SYN scan failed ({exc}). Falling back to TCP connect scan (-sT)...")
        scanner.scan(hosts=target, arguments="-sT -T4")

    hosts = scanner.all_hosts()
    if not hosts:
        print("[!] No active hosts discovered in subnet.")
        return

    for host in hosts:
        hostname = scanner[host].hostname() or "unknown"
        print(f"Host: {host} ({hostname})")
        print(f"State: {scanner[host].state()}")
        for proto in scanner[host].all_protocols():
            print(f"Protocol: {proto}")
            ports = scanner[host][proto].keys()
            for port in sorted(ports):
                state = scanner[host][proto][port]["state"]
                print(f"  Port: {port}\tState: {state}")


def gethost() -> str:
    """Return the local host IP address, defaulting to 127.0.0.1 if offline."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect(("10.255.255.255", 1))
        ip = sock.getsockname()[0]
    except Exception:
        ip = "127.0.0.1"
    finally:
        sock.close()
    return ip


def build_capture_filter() -> Optional[str]:
    """Interactively build a TShark capture filter string."""
    filterparts: List[str] = []
    typeof: Dict[str, Dict[str, Any]] = {
        "1": {
            "name": "File Sharing",
            "protocols": {
                "1": ("FTP", "(port 20 or port 21)"),
                "2": ("FTPS/SFTP", "(port 990 or port 22)"),
                "3": ("SMB", "(port 139 or port 445)"),
                "4": ("NFS", "port 2049"),
            },
        },
        "2": {
            "name": "Remote Access & Management",
            "protocols": {
                "1": ("RDP", "port 3389"),
                "2": ("SSH", "port 22"),
                "3": ("Telnet", "port 23"),
                "4": ("VNC", "port >= 5900"),
            },
        },
        "3": {
            "name": "VoIP",
            "protocols": {
                "1": ("RTMP", "port 1935"),
                "2": ("RTP/RTCP", "portrange 10000-20000"),
                "3": ("SIP", "(port 5060 or port 5061)"),
                "4": ("HLS/DASH", "(port 80 or port 443)"),
            },
        },
        "4": {
            "name": "Web & Application",
            "protocols": {
                "1": ("HTTP", "port 80"),
                "2": ("HTTPS", "port 443"),
                "3": ("QUIC", "udp port 443"),
            },
        },
        "5": {
            "name": "Email",
            "protocols": {
                "1": ("SMTP", "(port 25 or port 465 or port 587)"),
                "2": ("POP3", "port 110"),
                "3": ("IMAP", "(port 143 or port 993)"),
            },
        },
        "6": {
            "name": "Infrastructure",
            "protocols": {
                "1": ("DNS", "port 53"),
                "2": ("DHCP", "(port 67 or port 68)"),
                "3": ("SNMP", "(port 161 or port 162)"),
                "4": ("NTP", "port 123"),
            },
        },
    }

    applyfilter = question("[?] Do you want to filter the capture? [Y/N]: ")
    if applyfilter in ("y", "Y"):
        print("\n[+] Types of services: ")
        for key, val in typeof.items():
            print(f"  {key}. {val['name']}")
        typeofinput = input(
            "[?] Choose a service(s) (comma separated) or press Enter to skip: "
        ).strip()
        selected = [t.strip() for t in typeofinput.split(",") if t.strip().isdigit()]
        valid = [t for t in selected if t in typeof]
        if not valid:
            print("[!] Valid service not selected. Skipping.")
        else:
            for sel in valid:
                typ = typeof[sel]
                print(f"\n[+] Selected: {typ['name']}")
                particular = question(
                    f"[?] Do you want any specific protocol under {typ['name']}? [Y/N]: "
                )
                selectedproto: List[str] = []
                if particular in ("y", "Y"):
                    for protono, (protoname, _) in typ["protocols"].items():
                        print(f"  {protono}. {protoname}")
                    picked = input(
                        "[?] Enter protocol number(s) (comma separated) or press Enter to skip: "
                    ).split(",")
                    for p in picked:
                        p_clean = p.strip()
                        if not p_clean:
                            continue
                        proto = typ["protocols"].get(p_clean)
                        if proto:
                            selectedproto.append(proto[1])
                        else:
                            print(f"[!] Please select a valid protocol: {p_clean}")
                else:
                    selectedproto = [proto[1] for proto in typ["protocols"].values()]
                if selectedproto:
                    filterparts.append("(" + " or ".join(selectedproto) + ")")

        portques = question("[?] Do you want to capture any other specific port? [Y/N]: ")
        if portques in ("y", "Y"):
            port_input = input(
                "[?] Enter port number (if more than 1, separate with comma) or press Enter: "
            ).strip()
            ports = [p.strip() for p in port_input.split(",") if p.strip().isdigit()]
            if ports:
                portfilter = " or ".join([f"port {p}" for p in ports])
                filterparts.append(f"({portfilter})")

    ipques = question("[?] Do you want to capture a particular IP? [Y/N]: ")
    if ipques in ("y", "Y"):
        raw_ips = input("[?] Enter IP(s) (comma separated): ").strip().split(",")
        valid_ips = [ip.strip() for ip in raw_ips if ip.strip()]
        if valid_ips:
            ipfilter = " or ".join([f"host {ip}" for ip in valid_ips])
            filterparts.append(f"({ipfilter})")
        else:
            print("[!] Enter a valid IP.")

    return " and ".join(filterparts) if filterparts else None


def parse_tshark_line(line: str) -> Optional[PacketRecord]:
    """
    Parse a tab-delimited TShark line into a PacketRecord.

    Expected fields:
      0: frame.time_epoch
      1: frame.len
      2: ip.src
      3: ip.dst
      4: _ws.col.Protocol
      5: tcp.srcport
      6: udp.srcport
      7: tcp.dstport
      8: udp.dstport
    """
    fields = line.rstrip("\r\n").split("\t")
    if len(fields) < 5:
        return None

    while len(fields) < 9:
        fields.append("")

    ts_raw, len_raw, ip_src, ip_dst, proto, tcp_sp, udp_sp, tcp_dp, udp_dp = fields[:9]
    try:
        ts = float(ts_raw) if ts_raw else time.time()
    except ValueError:
        ts = time.time()

    src_port = tcp_sp or udp_sp or None
    dst_port = tcp_dp or udp_dp or None

    return PacketRecord.from_dict(
        {
            "timestamp": ts,
            "size": len_raw,
            "src_ip": ip_src,
            "dst_ip": ip_dst,
            "protocol": proto or "OTHER",
            "src_port": src_port,
            "dst_port": dst_port,
        }
    )


def snifftraffic(
    interface: str,
    ml_host: str = DEFAULT_ML_HOST,
    ml_port: int = DEFAULT_ML_PORT,
    window_seconds: float = DEFAULT_WINDOW_SECONDS,
    capture_dir: str = DEFAULT_CAPTURE_DIR,
) -> Optional[str]:
    """
    Capture live traffic with TShark on `interface`, aggregate into time windows,
    and stream extracted features as JSON to the ML anomaly detector.
    """
    if interface not in netifaces.interfaces():
        raise RuntimeError(f"Interface '{interface}' is unavailable for TShark capture.")

    os.makedirs(capture_dir, exist_ok=True)
    timestamp = datetime.datetime.now().strftime("%d%m%Y-%H%M%S")
    capturefile = os.path.join(capture_dir, f"capture-{timestamp}.csv")

    capfilter = build_capture_filter()
    print(f"[+] Starting TShark capture on '{interface}' ({window_seconds}s windows). Press Ctrl+C to exit.")

    tsharkcmd = [
        "tshark",
        "-i",
        interface,
        "-l",
        "-T",
        "fields",
        "-e",
        "frame.time_epoch",
        "-e",
        "frame.len",
        "-e",
        "ip.src",
        "-e",
        "ip.dst",
        "-e",
        "_ws.col.Protocol",
        "-e",
        "tcp.srcport",
        "-e",
        "udp.srcport",
        "-e",
        "tcp.dstport",
        "-e",
        "udp.dstport",
    ]
    if capfilter:
        tsharkcmd.extend(["-f", capfilter])
        print(f"[+] Applying capture filter: {capfilter}")
    else:
        print("[+] Capturing all traffic on selected interface...")

    aggregator = TimeWindowAggregator(window_seconds=window_seconds)
    sock: Optional[socket.socket] = None
    tshark: Optional[subprocess.Popen[str]] = None

    try:
        with open(capturefile, "w", encoding="utf-8") as f:
            tshark = subprocess.Popen(
                tsharkcmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(5.0)
                sock.connect((ml_host, ml_port))
                print(f"[+] Connected to ML detector at {ml_host}:{ml_port}")
            except Exception as exc:
                print(f"[!] Not able to connect to ML model at {ml_host}:{ml_port}: {exc}")
                sock = None

            try:
                assert tshark.stdout is not None
                while True:
                    output = tshark.stdout.readline()
                    if not output and tshark.poll() is not None:
                        break
                    if not output:
                        continue

                    f.write(output)
                    f.flush()
                    print(output, end="")

                    pkt = parse_tshark_line(output)
                    if pkt is None:
                        continue

                    window_payload = aggregator.add_packet(pkt)
                    if window_payload and sock:
                        try:
                            sock.sendall((json.dumps(window_payload) + "\n").encode("utf-8"))
                            print(
                                f"[+] Sent {window_seconds}s window ({window_payload['packet_count']} pkts) to ML model."
                            )
                        except Exception as exc:
                            print(f"[!] Not able to communicate with the ML model: {exc}")
            except KeyboardInterrupt:
                print("\n[+] Capture interrupted by user. Flushing final window...")
                final_payload = aggregator.flush()
                if final_payload and sock:
                    try:
                        sock.sendall((json.dumps(final_payload) + "\n").encode("utf-8"))
                    except Exception:
                        pass
            finally:
                if tshark and tshark.poll() is None:
                    tshark.terminate()
                    tshark.wait(timeout=5)
                if sock:
                    sock.close()
    except FileNotFoundError:
        print("[!] Error: 'tshark' executable not found. Please install tshark.")
        return None
    except Exception as exc:
        print(f"[!] Error during capture: {exc}")
        return None

    if os.path.exists(capturefile) and os.path.getsize(capturefile) > 0:
        print(f"[+] Capture saved. Open {capturefile} to view.")
        return capturefile

    print("[!] Capture file is empty.")
    return None


if __name__ == "__main__":
    try:
        if not sys.platform.startswith("linux"):
            raise RuntimeError(
                "traffic_sniffer is supported on Linux only (requires /sys/class/net, Nmap, and TShark)."
            )

        selected_interface = getinter(require_wifi=True)
        ipv4_addr, target_subnet = get_interface_ipv4_and_subnet(selected_interface)

        print(f"\n[+] Confirmed Interface : {selected_interface}")
        print(f"[+] Interface IPv4      : {ipv4_addr}")
        print(f"[+] Target Subnet       : {target_subnet}")

        print("\n[+] Running Nmap scan....")
        nmapscan(target_subnet)

        snifftraffic(selected_interface)
        print("[+] Done.")
    except KeyboardInterrupt:
        print("\n[+] Exiting cleanly.")
        sys.exit(0)
    except Exception as exc:
        print(f"[!] Error: {exc}")
        sys.exit(1)
