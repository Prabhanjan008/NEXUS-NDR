"""
NEXUS-NDR — Phase 15: IP, Port & Network Threat Intelligence Enrichment Service

Enriches network flows, alerts, and IP lookups with:
- RFC 1918 / special-use address classification (LAN, Loopback, Multicast, External)
- Known cloud/CDN organization & GeoIP hints + curated threat IOC reputation feeds
- IANA & high-risk port/service profiling (SSH, SMB, Stratum Mining, C2 ports, etc.)
- Optional cached reverse DNS (rDNS) lookup with strict timeout safety
"""

import ipaddress
import socket
import logging
from functools import lru_cache
from typing import Dict, Any, List, Optional

logger = logging.getLogger("nexus.threat_intel")


# High-signal service & port intelligence catalog
PORT_INTELLIGENCE: Dict[int, Dict[str, str]] = {
    0: {"service": "ICMP/RAW", "category": "NETWORK_CONTROL", "risk": "MEDIUM"},
    21: {"service": "FTP", "category": "FILE_TRANSFER", "risk": "HIGH"},
    22: {"service": "SSH", "category": "REMOTE_ACCESS", "risk": "HIGH"},
    23: {"service": "TELNET", "category": "REMOTE_ACCESS", "risk": "CRITICAL"},
    25: {"service": "SMTP", "category": "MAIL", "risk": "MEDIUM"},
    53: {"service": "DNS", "category": "INFRASTRUCTURE", "risk": "MEDIUM"},
    80: {"service": "HTTP", "category": "WEB", "risk": "LOW"},
    88: {"service": "KERBEROS", "category": "DIRECTORY_AUTH", "risk": "HIGH"},
    110: {"service": "POP3", "category": "MAIL", "risk": "MEDIUM"},
    123: {"service": "NTP", "category": "INFRASTRUCTURE", "risk": "LOW"},
    135: {"service": "MS-RPC", "category": "WINDOWS_ADMIN", "risk": "HIGH"},
    139: {"service": "NetBIOS-SSN", "category": "WINDOWS_ADMIN", "risk": "HIGH"},
    143: {"service": "IMAP", "category": "MAIL", "risk": "LOW"},
    389: {"service": "LDAP", "category": "DIRECTORY_AUTH", "risk": "HIGH"},
    443: {"service": "HTTPS / TLS", "category": "WEB_ENCRYPTED", "risk": "LOW"},
    445: {"service": "SMB / CIFS", "category": "WINDOWS_ADMIN", "risk": "CRITICAL"},
    587: {"service": "SMTP-SUBMISSION", "category": "MAIL", "risk": "LOW"},
    636: {"service": "LDAPS", "category": "DIRECTORY_AUTH", "risk": "MEDIUM"},
    993: {"service": "IMAPS", "category": "MAIL", "risk": "LOW"},
    995: {"service": "POP3S", "category": "MAIL", "risk": "LOW"},
    1337: {"service": "WASTE / C2-COMMON", "category": "SUSPICIOUS_C2", "risk": "CRITICAL"},
    1433: {"service": "MS-SQL", "category": "DATABASE", "risk": "HIGH"},
    1521: {"service": "Oracle DB", "category": "DATABASE", "risk": "HIGH"},
    2049: {"service": "NFS", "category": "FILE_TRANSFER", "risk": "HIGH"},
    3306: {"service": "MySQL", "category": "DATABASE", "risk": "HIGH"},
    3333: {"service": "Stratum Mining Pool", "category": "CRYPTOMINING", "risk": "CRITICAL"},
    3389: {"service": "RDP", "category": "REMOTE_ACCESS", "risk": "CRITICAL"},
    4444: {"service": "Metasploit / Shell", "category": "SUSPICIOUS_C2", "risk": "CRITICAL"},
    5353: {"service": "mDNS", "category": "LOCAL_DISCOVERY", "risk": "LOW"},
    5432: {"service": "PostgreSQL", "category": "DATABASE", "risk": "HIGH"},
    5900: {"service": "VNC", "category": "REMOTE_ACCESS", "risk": "HIGH"},
    6379: {"service": "Redis", "category": "DATABASE", "risk": "HIGH"},
    8080: {"service": "HTTP-Alt / Proxy", "category": "WEB", "risk": "MEDIUM"},
    8443: {"service": "HTTPS-Alt / C2", "category": "WEB_ALT_C2", "risk": "HIGH"},
    8888: {"service": "HTTP-Alt / Dev", "category": "WEB", "risk": "MEDIUM"},
    9000: {"service": "Admin / Listener", "category": "APPLICATION", "risk": "MEDIUM"},
    9200: {"service": "Elasticsearch", "category": "DATABASE", "risk": "HIGH"},
    27017: {"service": "MongoDB", "category": "DATABASE", "risk": "HIGH"},
    31337: {"service": "BackOrifice / C2", "category": "SUSPICIOUS_C2", "risk": "CRITICAL"},
}


# Known IOC & Threat Feed prefixes (offline-first, deterministic)
KNOWN_MALICIOUS_IOCS: Dict[str, Dict[str, Any]] = {
    "185.220.101.5": {
        "reputation": "MALICIOUS",
        "org_hint": "Tor Exit Relay / Anonymous Drop Node",
        "country_hint": "DE (Tor Exit)",
        "asn_hint": "AS205100",
        "risk_tags": ["TOR_EXIT_NODE", "DATA_EXFIL_DROP", "HIGH_RISK_EGRESS"],
        "confidence": 0.96,
    },
    "45.33.32.156": {
        "reputation": "MALICIOUS",
        "org_hint": "External C2 / Recon Infrastructure",
        "country_hint": "US",
        "asn_hint": "AS63949",
        "risk_tags": ["C2_INFRASTRUCTURE", "BEACON_ENDPOINT", "EXTERNAL_SCANNER"],
        "confidence": 0.94,
    },
    "194.26.29.112": {
        "reputation": "MALICIOUS",
        "org_hint": "Bulletproof Hosting / Credential Stuffing Host",
        "country_hint": "NL",
        "asn_hint": "AS49505",
        "risk_tags": ["SSH_BRUTE_FORCE", "ABUSE_LISTED", "CREDENTIAL_ATTACK"],
        "confidence": 0.95,
    },
    "142.44.242.100": {
        "reputation": "MALICIOUS",
        "org_hint": "Unauthorized Monero Stratum Pool",
        "country_hint": "CA",
        "asn_hint": "AS16276",
        "risk_tags": ["CRYPTOMINING_POOL", "STRATUM_ENDPOINT", "RESOURCE_HIJACK"],
        "confidence": 0.93,
    },
    "198.51.100.44": {
        "reputation": "MALICIOUS",
        "org_hint": "External Reconnaissance Scanner",
        "country_hint": "EXT-RECON",
        "asn_hint": "AS-SIM-RECON",
        "risk_tags": ["PORT_SCANNER", "ACTIVE_RECON"],
        "confidence": 0.92,
    },
    "198.51.100.99": {
        "reputation": "MALICIOUS",
        "org_hint": "Covert Exfiltration Relay",
        "country_hint": "EXT-C2",
        "asn_hint": "AS-SIM-C2",
        "risk_tags": ["COVERT_CHANNEL", "ICMP_TUNNEL_ENDPOINT"],
        "confidence": 0.91,
    },
    "203.0.113.88": {
        "reputation": "MALICIOUS",
        "org_hint": "Botnet Reflection / Amplification Source",
        "country_hint": "EXT-BOTNET",
        "asn_hint": "AS-SIM-DDOS",
        "risk_tags": ["DDOS_SOURCE", "DNS_AMPLIFICATION", "BOTNET_NODE"],
        "confidence": 0.95,
    },
}

# Known trusted CIDR blocks (major cloud/CDN providers)
TRUSTED_NETWORKS = [
    (ipaddress.ip_network("142.250.0.0/15"), "Google LLC", "US", "AS15169"),
    (ipaddress.ip_network("172.217.0.0/16"), "Google LLC", "US", "AS15169"),
    (ipaddress.ip_network("8.8.8.0/24"), "Google Public DNS", "US", "AS15169"),
    (ipaddress.ip_network("1.1.1.0/24"), "Cloudflare DNS", "US", "AS13335"),
    (ipaddress.ip_network("104.16.0.0/12"), "Cloudflare CDN", "US", "AS13335"),
    (ipaddress.ip_network("172.64.0.0/13"), "Cloudflare Edge", "US", "AS13335"),
    (ipaddress.ip_network("151.101.0.0/16"), "Fastly CDN", "US", "AS54113"),
    (ipaddress.ip_network("104.244.42.0/24"), "X / Twitter Edge", "US", "AS13414"),
    (ipaddress.ip_network("140.82.112.0/20"), "GitHub Inc.", "US", "AS36459"),
    (ipaddress.ip_network("20.0.0.0/8"), "Microsoft Azure / OneDrive", "US", "AS8075"),
    (ipaddress.ip_network("13.64.0.0/11"), "Microsoft Cloud", "US", "AS8075"),
    (ipaddress.ip_network("40.64.0.0/10"), "Microsoft 365 / OneDrive", "US", "AS8075"),
    (ipaddress.ip_network("52.0.0.0/11"), "Amazon AWS", "US", "AS16509"),
]

# Known suspicious CIDR ranges (e.g., Tor exit / test attack ranges)
SUSPICIOUS_NETWORKS = [
    (ipaddress.ip_network("185.220.100.0/22"), "Tor Exit Relay Range", "EU (Tor)", "AS205100", ["TOR_EXIT_RANGE"]),
    (ipaddress.ip_network("198.51.100.0/24"), "External Threat Range (RFC5737)", "EXT", "AS-THREAT", ["EXTERNAL_THREAT_RANGE"]),
    (ipaddress.ip_network("203.0.113.0/24"), "Botnet/DDoS Range (RFC5737)", "EXT", "AS-DDOS", ["DDOS_THREAT_RANGE"]),
]


@lru_cache(maxsize=512)
def _safe_reverse_dns(ip: str) -> Optional[str]:
    """Fast, cached reverse DNS lookup that never raises or blocks long."""
    try:
        ip_obj = ipaddress.ip_address(ip)
        if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_multicast or ip_obj.is_reserved:
            return None
        prev_timeout = socket.getdefaulttimeout()
        socket.setdefaulttimeout(0.35)
        try:
            host, _, _ = socket.gethostbyaddr(ip)
            return host
        finally:
            socket.setdefaulttimeout(prev_timeout)
    except Exception:
        return None


class ThreatIntelService:
    """Offline-resilient IP, port, and network threat intelligence enrichment service."""

    def get_port_intel(self, port: Optional[int], protocol: str = "TCP") -> Dict[str, Any]:
        p = int(port or 0)
        proto = (protocol or "TCP").upper()

        if proto == "ICMP" and p == 0:
            return {
                "port": 0,
                "service": "ICMP Echo / Control",
                "category": "NETWORK_CONTROL",
                "port_class": "SYSTEM",
                "risk": "MEDIUM",
            }

        if p in PORT_INTELLIGENCE:
            info = PORT_INTELLIGENCE[p]
            port_class = "WELL_KNOWN" if p < 1024 else ("REGISTERED" if p < 49152 else "EPHEMERAL")
            return {
                "port": p,
                "service": info["service"],
                "category": info["category"],
                "port_class": port_class,
                "risk": info["risk"],
            }

        if p < 1024:
            return {"port": p, "service": f"Privileged/{p}", "category": "WELL_KNOWN", "port_class": "WELL_KNOWN", "risk": "MEDIUM"}
        if p < 49152:
            return {"port": p, "service": f"Registered/{p}", "category": "REGISTERED", "port_class": "REGISTERED", "risk": "LOW"}
        return {"port": p, "service": f"Ephemeral/{p}", "category": "EPHEMERAL", "port_class": "EPHEMERAL", "risk": "LOW"}

    def enrich_ip(self, ip: str, resolve_dns: bool = False) -> Dict[str, Any]:
        """Returns reputation, scope, organization/geo hint, and risk tags for an IP address."""
        clean_ip = str(ip or "").strip()
        if not clean_ip:
            return {
                "ip": "",
                "scope": "UNKNOWN",
                "reputation": "UNKNOWN",
                "org_hint": "Unknown",
                "country_hint": "N/A",
                "asn_hint": "N/A",
                "risk_tags": [],
                "rdns": None,
                "reputation_score": 0,
            }

        # 1. Exact IOC hit
        if clean_ip in KNOWN_MALICIOUS_IOCS:
            ioc = KNOWN_MALICIOUS_IOCS[clean_ip]
            return {
                "ip": clean_ip,
                "scope": "EXTERNAL",
                "reputation": ioc["reputation"],
                "org_hint": ioc["org_hint"],
                "country_hint": ioc["country_hint"],
                "asn_hint": ioc["asn_hint"],
                "risk_tags": list(ioc["risk_tags"]),
                "rdns": None,
                "reputation_score": int(round(ioc["confidence"] * 100)),
            }

        try:
            ip_obj = ipaddress.ip_address(clean_ip)
        except ValueError:
            return {
                "ip": clean_ip,
                "scope": "INVALID",
                "reputation": "UNKNOWN",
                "org_hint": "Malformed Address",
                "country_hint": "N/A",
                "asn_hint": "N/A",
                "risk_tags": ["INVALID_IP"],
                "rdns": None,
                "reputation_score": 20,
            }

        # 2. Internal / Special-Use Classification
        if ip_obj.is_loopback:
            return {
                "ip": clean_ip,
                "scope": "LOOPBACK",
                "reputation": "INTERNAL",
                "org_hint": "Localhost Interface",
                "country_hint": "LOCAL",
                "asn_hint": "LOCAL",
                "risk_tags": ["LOOPBACK"],
                "rdns": "localhost",
                "reputation_score": 0,
            }

        if ip_obj.is_multicast:
            return {
                "ip": clean_ip,
                "scope": "MULTICAST",
                "reputation": "INTERNAL",
                "org_hint": "Local Multicast Group",
                "country_hint": "LAN",
                "asn_hint": "LOCAL",
                "risk_tags": ["MULTICAST"],
                "rdns": None,
                "reputation_score": 5,
            }

        if ip_obj.is_link_local:
            return {
                "ip": clean_ip,
                "scope": "LINK_LOCAL",
                "reputation": "INTERNAL",
                "org_hint": "Link-Local Auto-Config",
                "country_hint": "LAN",
                "asn_hint": "LOCAL",
                "risk_tags": ["LINK_LOCAL"],
                "rdns": None,
                "reputation_score": 5,
            }

        if ip_obj.is_private:
            subnet_role = "Enterprise Internal Host (RFC 1918)"
            if clean_ip.endswith(".1"):
                subnet_role = "LAN Gateway / Router"
            elif clean_ip.endswith(".5"):
                subnet_role = "Internal Domain Controller / Core Services"
            elif clean_ip.endswith(".53"):
                subnet_role = "Internal DNS Server"
            elif clean_ip.endswith(".30"):
                subnet_role = "Internal Database Server"
            elif clean_ip.endswith(".22"):
                subnet_role = "Internal Linux Bastion Host"

            return {
                "ip": clean_ip,
                "scope": "INTERNAL",
                "reputation": "INTERNAL",
                "org_hint": subnet_role,
                "country_hint": "LAN",
                "asn_hint": "RFC1918",
                "risk_tags": ["INTERNAL_ASSET"],
                "rdns": None,
                "reputation_score": 10,
            }

        # 3. Suspicious CIDR match (IPv4)
        if isinstance(ip_obj, ipaddress.IPv4Address):
            for net, org, country, asn, tags in SUSPICIOUS_NETWORKS:
                if ip_obj in net:
                    return {
                        "ip": clean_ip,
                        "scope": "EXTERNAL",
                        "reputation": "SUSPICIOUS",
                        "org_hint": org,
                        "country_hint": country,
                        "asn_hint": asn,
                        "risk_tags": list(tags),
                        "rdns": None,
                        "reputation_score": 78,
                    }

            # 4. Trusted Cloud / CDN CIDR match
            for net, org, country, asn in TRUSTED_NETWORKS:
                if ip_obj in net:
                    return {
                        "ip": clean_ip,
                        "scope": "EXTERNAL",
                        "reputation": "TRUSTED",
                        "org_hint": org,
                        "country_hint": country,
                        "asn_hint": asn,
                        "risk_tags": ["KNOWN_CLOUD_CDN"],
                        "rdns": _safe_reverse_dns(clean_ip) if resolve_dns else None,
                        "reputation_score": 5,
                    }

        # 5. General Public External IP
        rdns = _safe_reverse_dns(clean_ip) if resolve_dns else None
        return {
            "ip": clean_ip,
            "scope": "EXTERNAL",
            "reputation": "NEUTRAL",
            "org_hint": rdns or "Public Internet Host",
            "country_hint": "PUBLIC",
            "asn_hint": "EXTERNAL",
            "risk_tags": ["EXTERNAL_ENDPOINT"],
            "rdns": rdns,
            "reputation_score": 25,
        }

    def enrich_flow(
        self,
        source_ip: str,
        destination_ip: str,
        source_port: int = 0,
        destination_port: int = 0,
        protocol: str = "TCP",
        resolve_dns: bool = False,
    ) -> Dict[str, Any]:
        """Full flow-level threat intelligence enrichment."""
        src = self.enrich_ip(source_ip, resolve_dns=resolve_dns)
        dst = self.enrich_ip(destination_ip, resolve_dns=resolve_dns)
        dst_port_info = self.get_port_intel(destination_port, protocol=protocol)
        src_port_info = self.get_port_intel(source_port, protocol=protocol)

        combined_tags: List[str] = []
        for tag in src.get("risk_tags", []):
            if tag not in combined_tags and tag != "INTERNAL_ASSET":
                combined_tags.append(tag)
        for tag in dst.get("risk_tags", []):
            if tag not in combined_tags and tag != "INTERNAL_ASSET":
                combined_tags.append(tag)
        if dst_port_info.get("risk") in ("HIGH", "CRITICAL"):
            combined_tags.append(f"TARGET_{dst_port_info['category']}")

        highest_rep = "NEUTRAL"
        rep_rank = {"MALICIOUS": 4, "SUSPICIOUS": 3, "NEUTRAL": 2, "INTERNAL": 1, "TRUSTED": 0, "UNKNOWN": 1}
        if rep_rank.get(src["reputation"], 0) >= rep_rank.get(dst["reputation"], 0):
            highest_rep = src["reputation"]
        else:
            highest_rep = dst["reputation"]

        intel_boost = max(src.get("reputation_score", 0), dst.get("reputation_score", 0))
        if dst_port_info.get("risk") == "CRITICAL":
            intel_boost = max(intel_boost, 65)

        return {
            "source": src,
            "destination": dst,
            "destination_service": dst_port_info,
            "source_service": src_port_info,
            "overall_reputation": highest_rep,
            "intel_risk_score": intel_boost,
            "risk_tags": combined_tags[:6],
        }


threat_intel_service = ThreatIntelService()
