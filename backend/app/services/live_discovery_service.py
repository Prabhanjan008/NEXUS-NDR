"""
NEXUS-NDR — Live Windows App & Website Scanner + Home Wi-Fi Device/Intruder Scanner

1. GlassWire-style Live App Monitor:
   Maps real active network sockets (netstat -ano) to running Windows applications
   (tasklist) and enriches remote endpoints with website/org names & port services.

2. Home Wi-Fi Device & Intruder Scanner:
   Discovers all active devices on the user's local Wi-Fi subnet via ARP cache +
   optional fast parallel subnet probe, identifies device brand from MAC OUI prefix
   (including randomized iPhone/Android private MACs), detects router & this laptop,
   and cross-references user TRUSTED / BLOCKED IP policies to spot unknown intruders.
"""

import csv
import io
import ipaddress
import re
import socket
import subprocess
import time
import logging
from concurrent.futures import ThreadPoolExecutor
from typing import Dict, Any, List, Optional, Tuple

from sqlalchemy.orm import Session

from app.models.response_policy import IPPolicy
from app.services.threat_intel_service import threat_intel_service

logger = logging.getLogger("nexus.live_discovery")


# Friendly display names & categories for common Windows processes
APP_CATALOG: Dict[str, Tuple[str, str]] = {
    "chrome.exe": ("Google Chrome", "Browser"),
    "msedge.exe": ("Microsoft Edge", "Browser"),
    "firefox.exe": ("Mozilla Firefox", "Browser"),
    "brave.exe": ("Brave Browser", "Browser"),
    "opera.exe": ("Opera Browser", "Browser"),
    "onedrive.exe": ("Microsoft OneDrive", "Cloud Sync"),
    "googledrivefs.exe": ("Google Drive", "Cloud Sync"),
    "dropbox.exe": ("Dropbox", "Cloud Sync"),
    "code.exe": ("VS Code", "Developer"),
    "agy.exe": ("Antigravity CLI", "Developer"),
    "antigravity.exe": ("Antigravity IDE", "Developer"),
    "python.exe": ("Python / NEXUS", "Developer"),
    "node.exe": ("Node.js", "Developer"),
    "git.exe": ("Git", "Developer"),
    "whatsapp.exe": ("WhatsApp", "Messaging"),
    "discord.exe": ("Discord", "Messaging"),
    "telegram.exe": ("Telegram", "Messaging"),
    "teams.exe": ("Microsoft Teams", "Messaging"),
    "ms-teams.exe": ("Microsoft Teams", "Messaging"),
    "slack.exe": ("Slack", "Messaging"),
    "zoom.exe": ("Zoom", "Messaging"),
    "spotify.exe": ("Spotify", "Media"),
    "vlc.exe": ("VLC Media Player", "Media"),
    "steam.exe": ("Steam", "Gaming"),
    "svchost.exe": ("Windows Background Services", "System"),
    "system": ("Windows Kernel", "System"),
    "searchhost.exe": ("Windows Search", "System"),
    "widgets.exe": ("Windows Widgets", "System"),
    "smartscreen.exe": ("Windows Defender", "System"),
    "msmpeng.exe": ("Windows Defender", "System"),
}

# Common MAC OUI prefixes (first 6 hex chars) -> Vendor & likely device type
MAC_OUI_DB: Dict[str, Tuple[str, str]] = {
    "001A11": ("Google", "Phone / Smart Device"),
    "3C5AB4": ("Google", "Phone / Smart Device"),
    "F4F5D8": ("Google Nest", "Smart / IoT Device"),
    "A483E7": ("Apple", "iPhone / MacBook"),
    "3C22FB": ("Apple", "iPhone / MacBook"),
    "F01898": ("Apple", "iPhone / MacBook"),
    "28CFE9": ("Apple", "iPhone / MacBook"),
    "ACBC32": ("Apple", "iPhone / MacBook"),
    "D0034B": ("Apple", "iPhone / MacBook"),
    "BC926B": ("Apple", "iPhone / MacBook"),
    "00163E": ("Virtual Machine", "Virtual Host"),
    "080027": ("VirtualBox", "Virtual Host"),
    "005056": ("VMware", "Virtual Host"),
    "00155D": ("Microsoft Hyper-V", "Virtual Host"),
    "DC5360": ("Intel Wi-Fi", "Laptop / PC"),
    "8C8CAA": ("Intel Wi-Fi", "Laptop / PC"),
    "A0C589": ("Intel Wi-Fi", "Laptop / PC"),
    "34E12D": ("Intel Wi-Fi", "Laptop / PC"),
    "4851B7": ("Intel Wi-Fi", "Laptop / PC"),
    "00E04C": ("Realtek", "Laptop / PC"),
    "54E1AD": ("Lenovo", "Laptop / PC"),
    "F8CA63": ("Dell", "Laptop / PC"),
    "1866DA": ("Dell", "Laptop / PC"),
    "3C5282": ("HP", "Laptop / PC"),
    "D481D7": ("Dell", "Laptop / PC"),
    "50C7BF": ("TP-Link", "Wi-Fi Router"),
    "C025E9": ("TP-Link", "Wi-Fi Router"),
    "EC086B": ("TP-Link", "Wi-Fi Router"),
    "B0BE76": ("TP-Link", "Wi-Fi Router"),
    "20E52A": ("Netgear", "Wi-Fi Router"),
    "A040A0": ("Netgear", "Wi-Fi Router"),
    "04D4C4": ("ASUS", "Wi-Fi Router"),
    "2CFDA1": ("ASUS", "Wi-Fi Router"),
    "B827EB": ("Raspberry Pi", "IoT / Linux Device"),
    "DCA632": ("Raspberry Pi", "IoT / Linux Device"),
    "E45F01": ("Raspberry Pi", "IoT / Linux Device"),
    "246F28": ("Espressif", "Smart / IoT Device"),
    "30AEA4": ("Espressif", "Smart / IoT Device"),
    "84F3EB": ("Espressif", "Smart / IoT Device"),
    "FC64BA": ("Xiaomi", "Android Phone"),
    "64B473": ("Xiaomi", "Android Phone"),
    "286C07": ("Xiaomi", "Android Phone"),
    "508F4C": ("Xiaomi", "Android Phone"),
    "9C2EA1": ("Samsung", "Samsung Phone / TV"),
    "B4EF39": ("Samsung", "Samsung Phone / TV"),
    "CC07AB": ("Samsung", "Samsung Phone / TV"),
    "D022BE": ("Samsung", "Samsung Phone / TV"),
    "88329B": ("Samsung", "Samsung Phone / TV"),
    "94652D": ("OnePlus", "Android Phone"),
    "C0EEFB": ("OnePlus", "Android Phone"),
    "A45046": ("Xiaomi / Poco", "Android Phone"),
    "4C49E3": ("Xiaomi / Redmi", "Android Phone"),
    "F4F5E8": ("Google", "Smart / IoT Device"),
    "44650D": ("Amazon", "Echo / Fire TV"),
    "FC65DE": ("Amazon", "Echo / Fire TV"),
    "001B63": ("Apple", "iPhone / MacBook"),
}


def _lookup_mac_vendor(mac: str) -> Tuple[str, str]:
    clean = re.sub(r"[^0-9A-Fa-f]", "", mac or "").upper()
    if len(clean) < 6:
        return ("Unknown Vendor", "Network Device")

    oui = clean[:6]
    if oui in MAC_OUI_DB:
        return MAC_OUI_DB[oui]

    # Check IEEE locally administered bit (bit 1 of first byte: 2, 6, A, E)
    # Modern iOS 14+ and Android 10+ devices use Private/Randomized Wi-Fi MAC addresses!
    second_nibble = clean[1]
    if second_nibble in ("2", "6", "A", "E"):
        return ("Private MAC (iPhone / Android)", "Smartphone / Mobile")

    return ("Unknown Manufacturer", "Network Device")


def _get_local_ip_and_gateway() -> Tuple[str, Optional[str]]:
    local_ip = "127.0.0.1"
    gateway_ip = None

    # Reliable local outbound IP detection
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(0.5)
        s.connect(("8.8.8.8", 80))
        local_ip = s.getsockname()[0]
        s.close()
    except Exception:
        pass

    # Parse Windows ipconfig for default gateway matching the local IP subnet
    try:
        out = subprocess.check_output(["ipconfig"], text=True, errors="ignore", timeout=4)
        gw_matches = re.findall(r"Default Gateway[^\r\n:]*:\s*([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)", out)
        local_prefix = ".".join(local_ip.split(".")[:3]) + "."
        for gw in gw_matches:
            if gw.startswith(local_prefix):
                gateway_ip = gw
                break
        if not gateway_ip and gw_matches:
            gateway_ip = gw_matches[0]
    except Exception:
        pass

    if not gateway_ip and local_ip != "127.0.0.1":
        parts = local_ip.split(".")
        if len(parts) == 4:
            gateway_ip = f"{parts[0]}.{parts[1]}.{parts[2]}.1"

    return local_ip, gateway_ip


def _get_connected_network_name() -> str:
    """Reads the currently connected Windows Wi-Fi SSID via netsh (or falls back cleanly)."""
    try:
        out = subprocess.check_output(
            ["netsh", "wlan", "show", "interfaces"],
            text=True,
            errors="ignore",
            timeout=3,
        )
        for line in out.splitlines():
            # Match 'SSID' but not 'BSSID'
            m = re.match(r"^\s*SSID\s*:\s*(.+)$", line)
            if m:
                ssid = m.group(1).strip()
                if ssid:
                    return ssid
    except Exception:
        pass
    return "Local Network (Ethernet / Wi-Fi)"


def _probe_subnet_fast(local_ip: str) -> None:
    """
    Sends lightweight non-blocking UDP packets across the /24 subnet to trigger
    OS ARP resolution so awake Wi-Fi devices appear in `arp -a` within ~1 second.
    """
    parts = local_ip.split(".")
    if len(parts) != 4:
        return
    prefix = f"{parts[0]}.{parts[1]}.{parts[2]}"

    def _poke(host_num: int):
        ip = f"{prefix}.{host_num}"
        if ip == local_ip:
            return
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(0.05)
            sock.sendto(b"", (ip, 5353))
            sock.close()
        except Exception:
            pass

    with ThreadPoolExecutor(max_workers=64) as pool:
        list(pool.map(_poke, range(1, 255)))
    time.sleep(0.35)


class LiveDiscoveryService:
    """Fast, cached Windows Live App Scanner + Home Wi-Fi Device Scanner."""

    def __init__(self):
        self._apps_cache: Optional[Dict[str, Any]] = None
        self._apps_cache_ts: float = 0.0
        self._wifi_cache: Optional[Dict[str, Any]] = None
        self._wifi_cache_ts: float = 0.0
        self._hostname_cache: Dict[str, Optional[str]] = {}
        self._app_first_seen: Dict[str, str] = {}
        self._conn_first_seen: Dict[str, str] = {}
        self._device_first_seen: Dict[str, str] = {}

    def _resolve_device_hostname(self, ip: str) -> Optional[str]:
        if ip in self._hostname_cache:
            return self._hostname_cache[ip]
        name: Optional[str] = None
        try:
            host, _, _ = socket.gethostbyaddr(ip)
            if host and host != ip:
                # Strip trailing .local / .lan / .home for clean display
                name = re.sub(r"\.(local|lan|home|localdomain)$", "", host.strip(), flags=re.IGNORECASE)
        except Exception:
            pass
        self._hostname_cache[ip] = name
        return name

    def _get_pid_map(self) -> Dict[int, str]:
        pid_map: Dict[int, str] = {}
        try:
            out = subprocess.check_output(
                ["tasklist", "/FO", "CSV", "/NH"],
                text=True,
                errors="ignore",
                timeout=4,
            )
            reader = csv.reader(io.StringIO(out))
            for row in reader:
                if len(row) >= 2:
                    exe = row[0].strip()
                    try:
                        pid = int(row[1].strip())
                        pid_map[pid] = exe
                    except ValueError:
                        pass
        except Exception as exc:
            logger.debug(f"tasklist error: {exc}")
        return pid_map

    def get_live_apps_traffic(self, db: Session, force_refresh: bool = False) -> Dict[str, Any]:
        """
        GlassWire-style live view of every app currently connected to the internet
        from this Windows PC, showing friendly app names and remote websites/services.
        """
        now = time.time()
        if not force_refresh and self._apps_cache and (now - self._apps_cache_ts) < 1.5:
            return self._apps_cache

        policies = {p.ip_address: p.action for p in db.query(IPPolicy).all()}
        pid_map = self._get_pid_map()

        connections: List[Dict[str, Any]] = []
        apps_map: Dict[str, Dict[str, Any]] = {}

        try:
            out = subprocess.check_output(
                ["netstat", "-ano", "-p", "TCP"],
                text=True,
                errors="ignore",
                timeout=4,
            )
            for raw_line in out.splitlines():
                parts = raw_line.split()
                if len(parts) < 5 or parts[0].upper() != "TCP":
                    continue
                local_addr, remote_addr, state, pid_str = parts[1], parts[2], parts[3], parts[4]
                if state.upper() not in ("ESTABLISHED", "SYN_SENT", "CLOSE_WAIT"):
                    continue
                if pid_str == "0":
                    continue

                # Parse remote IP and port
                if remote_addr.startswith("["):
                    m = re.match(r"^\[([^\]]+)\]:(\d+)$", remote_addr)
                    if not m:
                        continue
                    rem_ip, rem_port = m.group(1), int(m.group(2))
                else:
                    if ":" not in remote_addr:
                        continue
                    rem_ip, port_s = remote_addr.rsplit(":", 1)
                    if not port_s.isdigit():
                        continue
                    rem_port = int(port_s)

                # Skip pure localhost self-chatter (like our own Vite <-> FastAPI calls)
                if rem_ip in ("127.0.0.1", "0.0.0.0", "::1", "::"):
                    continue

                pid = int(pid_str) if pid_str.isdigit() else 0
                exe_name = pid_map.get(pid, "Unknown App")
                friendly_name, category = APP_CATALOG.get(
                    exe_name.lower(),
                    (exe_name.replace(".exe", "") if exe_name != "Unknown App" else "Background Process", "App"),
                )

                intel = threat_intel_service.enrich_ip(rem_ip, resolve_dns=False)
                port_intel = threat_intel_service.get_port_intel(rem_port, "TCP")
                policy = policies.get(rem_ip, "NONE")

                # Determine clean verdict
                if policy == "BLOCKED":
                    verdict = "BLOCKED"
                elif policy == "TRUSTED" or intel["reputation"] in ("TRUSTED", "INTERNAL"):
                    verdict = "SAFE"
                elif intel["reputation"] in ("MALICIOUS", "SUSPICIOUS") or port_intel["risk"] == "CRITICAL":
                    verdict = "SUSPICIOUS"
                else:
                    verdict = "NORMAL"

                now_str = time.strftime("%I:%M:%S %p")
                conn_key = f"{exe_name.lower()}|{rem_ip}|{rem_port}"
                if conn_key not in self._conn_first_seen:
                    self._conn_first_seen[conn_key] = now_str
                if friendly_name not in self._app_first_seen:
                    self._app_first_seen[friendly_name] = now_str

                conn_item = {
                    "id": f"{pid}-{rem_ip}-{rem_port}-{len(connections)}",
                    "pid": pid,
                    "exe": exe_name,
                    "app_name": friendly_name,
                    "category": category,
                    "local_address": local_addr,
                    "remote_ip": rem_ip,
                    "remote_port": rem_port,
                    "remote_name": intel["org_hint"],
                    "service": port_intel["service"],
                    "state": state,
                    "reputation": intel["reputation"],
                    "policy": policy,
                    "verdict": verdict,
                    "started_at": self._conn_first_seen[conn_key],
                }
                connections.append(conn_item)

                if friendly_name not in apps_map:
                    apps_map[friendly_name] = {
                        "app_name": friendly_name,
                        "exe": exe_name,
                        "category": category,
                        "connection_count": 0,
                        "destinations": [],
                        "ips": [],
                        "services": [],
                        "suspicious_count": 0,
                        "sample_ip": rem_ip,
                        "started_at": self._app_first_seen[friendly_name],
                    }
                app_entry = apps_map[friendly_name]
                app_entry["connection_count"] += 1
                if rem_ip not in app_entry["ips"] and len(app_entry["ips"]) < 4:
                    app_entry["ips"].append(rem_ip)
                dest_label = intel["org_hint"] if intel["org_hint"] != "Public Internet Host" else rem_ip
                if dest_label not in app_entry["destinations"] and len(app_entry["destinations"]) < 4:
                    app_entry["destinations"].append(dest_label)
                if port_intel["service"] not in app_entry["services"] and len(app_entry["services"]) < 3:
                    app_entry["services"].append(port_intel["service"])
                if verdict == "SUSPICIOUS":
                    app_entry["suspicious_count"] += 1
        except Exception as exc:
            logger.error(f"Live app connection scan failed: {exc}")

        apps_list = sorted(apps_map.values(), key=lambda a: (a["suspicious_count"], a["connection_count"]), reverse=True)

        result = {
            "total_apps": len(apps_list),
            "total_connections": len(connections),
            "suspicious_connections": sum(1 for c in connections if c["verdict"] == "SUSPICIOUS"),
            "apps": apps_list,
            "connections": connections[:80],
            "scanned_at": time.strftime("%H:%M:%S"),
        }
        self._apps_cache = result
        self._apps_cache_ts = now
        return result

    def scan_wifi_devices(self, db: Session, active_probe: bool = False) -> Dict[str, Any]:
        """
        Discovers real devices on the user's home/office Wi-Fi subnet via ARP table
        (+ optional 1.2s active subnet sweep), identifies brands from MAC OUI prefixes,
        and highlights unknown/new devices so the user can spot intruders.
        """
        now = time.time()
        if not active_probe and self._wifi_cache and (now - self._wifi_cache_ts) < 5.0:
            # Refresh policy labels quickly without re-probing
            policies = {p.ip_address: p.action for p in db.query(IPPolicy).all()}
            for dev in self._wifi_cache["devices"]:
                if not dev["is_self"] and not dev["is_gateway"]:
                    pol = policies.get(dev["ip"], "NONE")
                    dev["policy"] = pol
                    dev["trust_status"] = "TRUSTED" if pol == "TRUSTED" else ("BLOCKED" if pol == "BLOCKED" else "UNKNOWN")
            self._wifi_cache["unknown_count"] = sum(1 for d in self._wifi_cache["devices"] if d["trust_status"] == "UNKNOWN")
            return self._wifi_cache

        local_ip, gateway_ip = _get_local_ip_and_gateway()
        if active_probe and local_ip != "127.0.0.1":
            _probe_subnet_fast(local_ip)

        policies = {p.ip_address: p.action for p in db.query(IPPolicy).all()}
        local_prefix = ".".join(local_ip.split(".")[:3]) + "." if "." in local_ip else ""

        devices: List[Dict[str, Any]] = []
        seen_ips = set()

        # Always add This Laptop first
        hostname = socket.gethostname()
        if local_ip != "127.0.0.1":
            seen_ips.add(local_ip)
            devices.append({
                "ip": local_ip,
                "mac": "LOCAL-ADAPTER",
                "vendor": "This Computer",
                "device_type": "This Laptop",
                "hostname": hostname,
                "is_self": True,
                "is_gateway": False,
                "policy": "TRUSTED",
                "trust_status": "SELF",
            })

        # Parse Windows ARP table
        try:
            out = subprocess.check_output(["arp", "-a"], text=True, errors="ignore", timeout=4)
            in_target_interface = False
            for line in out.splitlines():
                stripped = line.strip()
                if stripped.lower().startswith("interface:"):
                    # Match the interface corresponding to our active Wi-Fi/LAN IP
                    in_target_interface = (local_ip in stripped) or (local_prefix != "" and local_prefix in stripped)
                    continue
                if not in_target_interface:
                    continue

                m = re.match(r"^(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F-]{17})\s+(\w+)", stripped)
                if not m:
                    continue
                ip, mac, entry_type = m.group(1), m.group(2).upper().replace("-", ":"), m.group(3).lower()

                # Filter out broadcast / multicast / non-subnet noise
                if ip in seen_ips or mac == "FF:FF:FF:FF:FF:FF":
                    continue
                if ip.endswith(".255") or ip.startswith(("224.", "239.", "255.")):
                    continue
                if local_prefix and not ip.startswith(local_prefix):
                    continue
                if entry_type == "static" and ip != gateway_ip:
                    continue

                seen_ips.add(ip)
                is_gw = (ip == gateway_ip)
                vendor, dev_type = _lookup_mac_vendor(mac)
                if is_gw:
                    dev_type = "Wi-Fi Router"

                pol = policies.get(ip, "NONE")
                if is_gw:
                    trust_status = "ROUTER"
                elif pol == "TRUSTED":
                    trust_status = "TRUSTED"
                elif pol == "BLOCKED":
                    trust_status = "BLOCKED"
                else:
                    trust_status = "UNKNOWN"

                devices.append({
                    "ip": ip,
                    "mac": mac,
                    "vendor": vendor,
                    "device_type": dev_type,
                    "hostname": "Wi-Fi Router / Gateway" if is_gw else vendor,
                    "is_self": False,
                    "is_gateway": is_gw,
                    "policy": pol,
                    "trust_status": trust_status,
                })
        except Exception as exc:
            logger.error(f"ARP Wi-Fi scan error: {exc}")

        # Resolve exact device hostnames in parallel (fast & cached)
        remote_devs = [d for d in devices if not d["is_self"]]
        if remote_devs:
            with ThreadPoolExecutor(max_workers=min(12, len(remote_devs))) as pool:
                resolved_names = list(pool.map(lambda d: self._resolve_device_hostname(d["ip"]), remote_devs))
            for dev, resolved in zip(remote_devs, resolved_names):
                if resolved:
                    dev["hostname"] = resolved

        # Stamp first_seen time on every discovered device
        dev_now_str = time.strftime("%I:%M:%S %p")
        for dev in devices:
            if dev["ip"] not in self._device_first_seen:
                self._device_first_seen[dev["ip"]] = dev_now_str
            dev["started_at"] = self._device_first_seen[dev["ip"]]

        # Order: Router -> This Laptop -> Unknown (spot intruders first!) -> Trusted -> Blocked
        rank = {"ROUTER": 0, "SELF": 1, "UNKNOWN": 2, "BLOCKED": 3, "TRUSTED": 4}
        devices.sort(key=lambda d: (rank.get(d["trust_status"], 5), d["ip"]))

        result = {
            "wifi_name": _get_connected_network_name(),
            "local_ip": local_ip,
            "gateway_ip": gateway_ip,
            "subnet": f"{local_prefix}0/24" if local_prefix else "Unknown",
            "total_devices": len(devices),
            "unknown_count": sum(1 for d in devices if d["trust_status"] == "UNKNOWN"),
            "trusted_count": sum(1 for d in devices if d["trust_status"] in ("TRUSTED", "SELF", "ROUTER")),
            "blocked_count": sum(1 for d in devices if d["trust_status"] == "BLOCKED"),
            "devices": devices,
            "scanned_at": time.strftime("%H:%M:%S"),
        }
        self._wifi_cache = result
        self._wifi_cache_ts = now
        return result


live_discovery_service = LiveDiscoveryService()
