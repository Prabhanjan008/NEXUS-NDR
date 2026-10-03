"""
NEXUS-NDR — Real Python Packet Capture Service (Phase 4)
Captures real network packets using Scapy and Windows Packet Capture (Npcap/Win10Pcap).
Extracts packet metadata in real time without storing raw packets in memory.
"""

import sys
import os
import time
import datetime
import threading
import logging
from collections import deque
from typing import Dict, List, Optional, Any, Callable

# Configure module logger
logger = logging.getLogger("nexus.packet_capture")
if not logger.handlers:
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(logging.Formatter("[%(asctime)s] [%(levelname)s] %(message)s"))
    logger.addHandler(handler)
    logger.setLevel(logging.INFO)

# 1. Scapy import and environment inspection
SCAPY_INSTALLED = False
try:
    import scapy.all as scapy
    from scapy.config import conf
    SCAPY_INSTALLED = True
except ImportError:
    scapy = None
    conf = None


def check_pcap_environment() -> Dict[str, Any]:
    """
    Checks Scapy installation and Windows packet capture driver availability.
    """
    scapy_ver = getattr(conf, "version", None) if SCAPY_INSTALLED else None
    result = {
        "scapy_installed": SCAPY_INSTALLED,
        "scapy_version": scapy_ver,
        "pcap_available": False,
        "provider": "NONE",
        "npcap_installed": False,
        "winpcap_installed": False,
        "wpcap_dll_path": None,
        "detail": ""
    }

    if not SCAPY_INSTALLED:
        result["detail"] = "Scapy is not installed in the Python environment. Run: pip install scapy"
        return result

    # Check Windows DLL locations
    wpcap_sys32 = r"C:\Windows\System32\wpcap.dll"
    wpcap_syswow64 = r"C:\Windows\SysWOW64\wpcap.dll"
    npcap_dir = r"C:\Windows\System32\Npcap"

    if os.path.exists(npcap_dir) or os.path.exists(os.path.join(npcap_dir, "wpcap.dll")):
        result["npcap_installed"] = True
        result["provider"] = "NPCAP"

    if os.path.exists(wpcap_sys32):
        result["wpcap_dll_path"] = wpcap_sys32
        result["winpcap_installed"] = True
        if result["provider"] == "NONE":
            result["provider"] = "WINPCAP/WIN10PCAP"
    elif os.path.exists(wpcap_syswow64):
        result["wpcap_dll_path"] = wpcap_syswow64
        result["winpcap_installed"] = True
        if result["provider"] == "NONE":
            result["provider"] = "WINPCAP/WIN10PCAP"

    # Check Scapy's internal flag
    if conf and getattr(conf, "use_pcap", False):
        result["pcap_available"] = True
        result["detail"] = f"Packet capture ready via {result['provider']} driver."
    elif result["winpcap_installed"] or result["npcap_installed"]:
        result["pcap_available"] = True
        result["detail"] = f"Packet capture driver detected ({result['provider']})."
    else:
        result["pcap_available"] = False
        result["detail"] = (
            "No packet capture driver found on Windows. "
            "Please install Npcap (https://npcap.com/) with WinPcap API-compatibility mode."
        )

    return result


def list_network_interfaces() -> List[Dict[str, Any]]:
    """
    Detects and returns all available network interfaces on the host.
    Identifies active IP addresses and highlights primary interfaces.
    """
    interfaces = []
    if not SCAPY_INSTALLED:
        return interfaces

    try:
        from scapy.arch.windows import get_windows_if_list
        raw_list = get_windows_if_list()

        for item in raw_list:
            name = item.get("name", "")
            desc = item.get("description", "")
            ips = item.get("ips", [])
            mac = item.get("mac", "")
            guid = item.get("guid", "")

            # Filter out virtual miniports/filters unless they have IPs
            has_valid_ip = any(
                ip for ip in ips 
                if not ip.startswith("169.254") and ip != "::1"
            )
            is_loopback = "loopback" in desc.lower() or "127.0.0.1" in ips

            # Determine priority/active status
            is_active = bool(ips) and (has_valid_ip or is_loopback)

            interfaces.append({
                "name": name,
                "description": desc,
                "ips": ips,
                "mac": mac,
                "guid": guid,
                "is_active": is_active,
                "is_loopback": is_loopback,
            })

        # Sort so active interfaces come first
        interfaces.sort(key=lambda x: (not x["is_active"], x["is_loopback"], x["name"]))
    except Exception as e:
        logger.warning(f"Error enumerating interfaces via Scapy: {e}")
        # Fallback to get_if_list()
        try:
            from scapy.all import get_if_list
            for iface_name in get_if_list():
                interfaces.append({
                    "name": iface_name,
                    "description": iface_name,
                    "ips": [],
                    "mac": "",
                    "guid": "",
                    "is_active": True,
                    "is_loopback": "lo" in iface_name.lower(),
                })
        except Exception:
            pass

    return interfaces


def get_default_interface() -> Optional[str]:
    """Finds the most suitable active interface (e.g. Wi-Fi or active Ethernet)."""
    ifaces = list_network_interfaces()
    # 1. Prefer physical Wi-Fi or Ethernet (avoid VirtualBox, loopback, virtual adapters)
    for iface in ifaces:
        desc = (iface.get("description") or "").lower()
        name = (iface.get("name") or "").lower()
        if any(bad in desc or bad in name for bad in ["virtual", "host-only", "loopback", "pseudo", "filter", "direct", "vmware", "hyper-v"]):
            continue
        if iface["is_active"]:
            for ip in iface["ips"]:
                if "." in ip and not ip.startswith("169.254") and not ip.startswith("127."):
                    return iface["name"]

    # 2. Prefer any physical Wi-Fi or Ethernet with valid IP
    for iface in ifaces:
        desc = (iface.get("description") or "").lower()
        if ("wi-fi" in desc or "wireless" in desc or "ethernet" in desc) and "virtual" not in desc:
            if iface["is_active"]:
                return iface["name"]

    # 3. Prefer active non-loopback interface
    for iface in ifaces:
        if iface["is_active"] and not iface["is_loopback"]:
            for ip in iface["ips"]:
                if "." in ip and not ip.startswith("169.254") and not ip.startswith("127."):
                    return iface["name"]

    # 4. Fallback to any active interface
    for iface in ifaces:
        if iface["is_active"]:
            return iface["name"]
    return ifaces[0]["name"] if ifaces else None


class PacketCaptureService:
    """
    Dedicated Packet Capture Service using Scapy.
    Executes sniff(..., store=False) on an authorized network interface.
    Extracts basic metadata without persisting raw packets into memory or the database.
    """

    def __init__(self):
        self._is_running = False
        self._thread: Optional[threading.Thread] = None
        self._stop_event = threading.Event()
        self._lock = threading.Lock()

        # Capture telemetry
        self.selected_interface: Optional[str] = None
        self.packets_captured: int = 0
        self.started_at: Optional[datetime.datetime] = None
        self.stopped_at: Optional[datetime.datetime] = None
        self.last_error: Optional[str] = None
        self.recent_packets: deque = deque(maxlen=100)  # bounded stream buffer

        # Protocol numbers mapping
        self._proto_map = {
            1: "ICMP",
            2: "IGMP",
            6: "TCP",
            17: "UDP",
            47: "GRE",
            50: "ESP",
            58: "ICMPv6",
            89: "OSPF",
        }

    @property
    def is_running(self) -> bool:
        return self._is_running

    def get_status(self) -> Dict[str, Any]:
        """Returns the current state and statistics of the packet capture engine."""
        env = check_pcap_environment()
        duration_sec = 0.0
        if self.started_at:
            end_time = self.stopped_at or datetime.datetime.utcnow()
            duration_sec = round((end_time - self.started_at).total_seconds(), 1)

        return {
            "is_running": self._is_running,
            "selected_interface": self.selected_interface,
            "packets_captured": self.packets_captured,
            "started_at": self.started_at.isoformat() if self.started_at else None,
            "stopped_at": self.stopped_at.isoformat() if self.stopped_at else None,
            "duration_sec": duration_sec,
            "last_error": self.last_error,
            "environment": env,
            "recent_packets": list(self.recent_packets)[-25:],
        }

    def _extract_packet_metadata(self, pkt) -> Optional[Dict[str, Any]]:
        """
        Extracts only required metadata from an IP or IPv6 packet:
        timestamp, source IP, dest IP, protocol, length, source port, dest port.
        """
        now = datetime.datetime.now()
        time_str = now.strftime("%H:%M:%S")

        src_ip = None
        dst_ip = None
        proto = "OTHER"
        src_port = None
        dst_port = None
        pkt_len = len(pkt)

        # Inspect IPv4
        if pkt.haslayer(scapy.IP):
            ip_layer = pkt[scapy.IP]
            src_ip = ip_layer.src
            dst_ip = ip_layer.dst
            proto = self._proto_map.get(ip_layer.proto, f"IP-{ip_layer.proto}")
        # Inspect IPv6
        elif pkt.haslayer(scapy.IPv6):
            ip6_layer = pkt[scapy.IPv6]
            src_ip = ip6_layer.src
            dst_ip = ip6_layer.dst
            proto = self._proto_map.get(ip6_layer.nh, f"IPv6-{ip6_layer.nh}")
        # ARP or non-IP frame
        elif pkt.haslayer(scapy.ARP):
            arp = pkt[scapy.ARP]
            src_ip = arp.psrc
            dst_ip = arp.pdst
            proto = "ARP"
        else:
            return None

        # Inspect Transport Ports if available
        if pkt.haslayer(scapy.TCP):
            tcp = pkt[scapy.TCP]
            src_port = tcp.sport
            dst_port = tcp.dport
            proto = "TCP"
        elif pkt.haslayer(scapy.UDP):
            udp = pkt[scapy.UDP]
            src_port = udp.sport
            dst_port = udp.dport
            proto = "UDP"
        elif pkt.haslayer(scapy.ICMP):
            proto = "ICMP"

        src_endpoint = f"{src_ip}:{src_port}" if src_port else str(src_ip)
        dst_endpoint = f"{dst_ip}:{dst_port}" if dst_port else str(dst_ip)
        log_line = f"{time_str} {proto:<4} {src_endpoint} -> {dst_endpoint}  Len={pkt_len}"

        return {
            "timestamp": time_str,
            "iso_timestamp": now.isoformat(),
            "protocol": proto,
            "source_ip": src_ip,
            "destination_ip": dst_ip,
            "source_port": src_port,
            "destination_port": dst_port,
            "length": pkt_len,
            "display": log_line
        }

    def _worker(
        self,
        iface: str,
        count: int,
        timeout: Optional[int],
        callback: Optional[Callable[[Dict[str, Any]], None]],
    ):
        """Worker thread executing scapy.sniff with store=False."""
        logger.info("PACKET CAPTURE STARTED")
        logger.info(f"PACKET CAPTURE ACTIVE (Interface: {iface}, Count limit: {count or 'Unlimited'})")
        print("\n[NEXUS CAPTURE] Live packet stream initialized:")

        def packet_handler(pkt):
            if self._stop_event.is_set():
                return

            metadata = self._extract_packet_metadata(pkt)
            if not metadata:
                return

            with self._lock:
                self.packets_captured += 1
                self.recent_packets.append(metadata["display"])

            # Live terminal output formatted according to specification
            print(f"[NEXUS CAPTURE] {metadata['display']}")

            if callback:
                try:
                    callback(metadata)
                except Exception as cb_err:
                    logger.debug(f"Callback error: {cb_err}")

        try:
            # scapy.sniff with store=False ensures no raw packets are accumulated in RAM
            scapy.sniff(
                iface=iface,
                prn=packet_handler,
                store=False,
                count=count if count > 0 else 0,
                timeout=timeout,
                stop_filter=lambda p: self._stop_event.is_set(),
            )
        except PermissionError as pe:
            self.last_error = f"Permission denied accessing interface '{iface}': {pe}"
            logger.error(self.last_error)
        except OSError as oe:
            self.last_error = f"OS/Driver error on interface '{iface}': {oe}"
            logger.error(self.last_error)
        except Exception as e:
            self.last_error = f"Capture exception on interface '{iface}': {e}"
            logger.error(self.last_error)
        finally:
            with self._lock:
                self._is_running = False
                self.stopped_at = datetime.datetime.utcnow()

            logger.info(f"PACKETS CAPTURED: {self.packets_captured}")
            logger.info("PACKET CAPTURE STOPPED")
            print(f"[NEXUS CAPTURE] Capture session finished. Total packets captured: {self.packets_captured}\n")

    def start_capture(
        self,
        iface: Optional[str] = None,
        count: int = 0,
        timeout: Optional[int] = None,
        callback: Optional[Callable[[Dict[str, Any]], None]] = None,
        blocking: bool = False,
    ) -> Dict[str, Any]:
        """
        Starts packet capture on the specified or auto-detected network interface.
        """
        env = check_pcap_environment()
        if not env["scapy_installed"]:
            raise RuntimeError("Scapy is not installed. Run: pip install scapy")
        if not env["pcap_available"]:
            raise RuntimeError(
                f"Windows packet capture driver not available: {env['detail']}"
            )

        if self._is_running:
            return {
                "status": "ALREADY_RUNNING",
                "interface": self.selected_interface,
                "packets_captured": self.packets_captured,
            }

        # Resolve interface
        target_iface = iface or get_default_interface()
        if not target_iface:
            raise ValueError("No valid network interface found for packet capture.")

        # Reset session metrics
        with self._lock:
            self.selected_interface = target_iface
            self.packets_captured = 0
            self.started_at = datetime.datetime.utcnow()
            self.stopped_at = None
            self.last_error = None
            self.recent_packets.clear()
            self._stop_event.clear()
            self._is_running = True

        if blocking:
            self._worker(target_iface, count, timeout, callback)
            return self.get_status()
        else:
            self._thread = threading.Thread(
                target=self._worker,
                args=(target_iface, count, timeout, callback),
                daemon=True,
                name="nexus-packet-capture-worker",
            )
            self._thread.start()
            return {
                "status": "STARTED",
                "interface": target_iface,
                "count_limit": count,
                "timeout": timeout,
            }

    def stop_capture(self) -> Dict[str, Any]:
        """Signals the packet capture worker to gracefully stop."""
        if not self._is_running:
            return {"status": "NOT_RUNNING", "packets_captured": self.packets_captured}

        self._stop_event.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=2.0)

        with self._lock:
            self._is_running = False
            if not self.stopped_at:
                self.stopped_at = datetime.datetime.utcnow()

        return {
            "status": "STOPPED",
            "interface": self.selected_interface,
            "packets_captured": self.packets_captured,
        }


# Singleton service instance
capture_service = PacketCaptureService()


# Standalone CLI entrypoint
if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(
        description="NEXUS-NDR Phase 4 Real Python Packet Capture"
    )
    parser.add_argument("-l", "--list-interfaces", action="store_true", help="List all available network interfaces")
    parser.add_argument("-i", "--iface", type=str, default=None, help="Target network interface name (e.g. Wi-Fi, Ethernet)")
    parser.add_argument("-c", "--count", type=int, default=20, help="Number of packets to capture (0 = infinite)")
    parser.add_argument("-t", "--timeout", type=int, default=None, help="Capture timeout in seconds")

    args = parser.parse_args()

    env_info = check_pcap_environment()
    print("=" * 65)
    print("NEXUS-NDR — REAL PYTHON PACKET CAPTURE (PHASE 4)")
    print("=" * 65)
    print(f"Scapy Installed : {env_info['scapy_installed']} (v{env_info.get('scapy_version')})")
    print(f"Packet Driver   : {env_info['provider']} (Available: {env_info['pcap_available']})")
    print(f"Driver Detail   : {env_info['detail']}")
    print("=" * 65)

    if args.list_interfaces:
        ifaces = list_network_interfaces()
        print(f"\nDetected Interfaces ({len(ifaces)} total):")
        for idx, ifc in enumerate(ifaces, 1):
            status_tag = "[ACTIVE]" if ifc["is_active"] else "[INACTIVE]"
            ips_str = ", ".join(ifc["ips"]) if ifc["ips"] else "No IP"
            print(f"{idx:2d}. {status_tag} {ifc['name']}")
            print(f"    Description : {ifc['description']}")
            print(f"    Addresses   : {ips_str}")
        sys.exit(0)

    target_interface = args.iface or get_default_interface()
    print(f"\nSelected Interface: {target_interface}")
    print(f"Packet Target     : {args.count if args.count > 0 else 'Continuous'} packets")
    print(f"Timeout           : {args.timeout or 'None'} seconds")
    print("Press Ctrl+C to terminate capture gracefully.\n")

    try:
        service = PacketCaptureService()
        service.start_capture(
            iface=target_interface,
            count=args.count,
            timeout=args.timeout,
            blocking=True,
        )
    except KeyboardInterrupt:
        print("\n[!] Ctrl+C detected. Halting capture gracefully...")
        service.stop_capture()
    except Exception as err:
        print(f"\n[ERROR] Capture failed: {err}")
        sys.exit(1)
