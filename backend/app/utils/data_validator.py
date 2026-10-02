import ipaddress
import re
from typing import Dict, Any, List, Tuple, Optional
import pandas as pd


class DataValidationError(Exception):
    """Raised when data validation fails."""
    pass


class DataValidator:
    """
    Validates network flow fields and maps vendor/public dataset column names
    to canonical NEXUS-NDR flow specifications.
    """

    CANONICAL_COLUMNS = [
        "src_ip",
        "dst_ip",
        "src_port",
        "dst_port",
        "protocol",
        "timestamp",
        "duration",
        "packets",
        "bytes",
    ]

    # Column mapping profiles for various well-known network flow datasets
    SCHEMA_PROFILES: Dict[str, Dict[str, str]] = {
        # Standard NEXUS-NDR canonical format
        "standard": {
            "src_ip": "src_ip",
            "dst_ip": "dst_ip",
            "src_port": "src_port",
            "dst_port": "dst_port",
            "protocol": "protocol",
            "timestamp": "timestamp",
            "duration": "duration",
            "packets": "packets",
            "bytes": "bytes",
        },
        # CIC-IDS2017 / ISCX standard column headers
        "CIC-IDS2017": {
            " Source IP": "src_ip",
            " Destination IP": "dst_ip",
            " Source Port": "src_port",
            " Destination Port": "dst_port",
            " Protocol": "protocol",
            " Timestamp": "timestamp",
            " Flow Duration": "duration",
            " Total Fwd Packets": "packets",
            " Total Length of Fwd Packets": "bytes",
        },
        # Zeek/Bro conn.log standard format
        "zeek": {
            "id.orig_h": "src_ip",
            "id.resp_h": "dst_ip",
            "id.orig_p": "src_port",
            "id.resp_p": "dst_port",
            "proto": "protocol",
            "ts": "timestamp",
            "duration": "duration",
            "orig_pkts": "packets",
            "orig_bytes": "bytes",
        },
        # Alternative standard names
        "generic": {
            "source_ip": "src_ip",
            "destination_ip": "dst_ip",
            "source_port": "src_port",
            "destination_port": "dst_port",
            "protocol": "protocol",
            "timestamp": "timestamp",
            "duration_ms": "duration",
            "packet_count": "packets",
            "byte_count": "bytes",
        },
    }

    PROTOCOL_NUMBER_MAP = {
        6: "TCP",
        17: "UDP",
        1: "ICMP",
        2: "IGMP",
        47: "GRE",
        50: "ESP",
    }

    @classmethod
    def detect_schema_profile(cls, columns: List[str]) -> str:
        """
        Infers which schema profile best matches the input dataset columns.
        """
        cols_set = set(c.strip() for c in columns)

        for profile_name, mapping in cls.SCHEMA_PROFILES.items():
            matches = sum(1 for k in mapping.keys() if k.strip() in cols_set)
            if matches >= 5:  # High confidence match
                return profile_name

        # Fallback heuristic mapping
        return "generic"

    @classmethod
    def map_columns(cls, df: pd.DataFrame, schema_profile: Optional[str] = None) -> pd.DataFrame:
        """
        Renames DataFrame columns to canonical NEXUS-NDR fields.
        """
        # Strip whitespace from headers
        clean_df = df.rename(columns=lambda c: str(c).strip())

        if schema_profile is None or schema_profile not in cls.SCHEMA_PROFILES:
            schema_profile = cls.detect_schema_profile(list(clean_df.columns))

        mapping = cls.SCHEMA_PROFILES[schema_profile]
        # Normalize mapping keys without whitespace
        clean_mapping = {k.strip(): v for k, v in mapping.items()}

        renamed_df = clean_df.rename(columns=clean_mapping)

        # Check for presence of essential columns
        missing_critical = [col for col in ["src_ip", "dst_ip", "protocol"] if col not in renamed_df.columns]
        if missing_critical:
            raise DataValidationError(
                f"Missing critical flow columns {missing_critical} after mapping with profile '{schema_profile}'. "
                f"Available columns: {list(clean_df.columns[:10])}"
            )

        # Add defaults for optional fields if not present
        if "src_port" not in renamed_df.columns:
            renamed_df["src_port"] = 0
        if "dst_port" not in renamed_df.columns:
            renamed_df["dst_port"] = 0
        if "duration" not in renamed_df.columns:
            renamed_df["duration"] = 0.0
        if "packets" not in renamed_df.columns:
            renamed_df["packets"] = 1
        if "bytes" not in renamed_df.columns:
            renamed_df["bytes"] = 64
        if "timestamp" not in renamed_df.columns:
            renamed_df["timestamp"] = pd.Timestamp.utcnow().isoformat()

        return renamed_df[cls.CANONICAL_COLUMNS]

    @classmethod
    def is_valid_ip(cls, ip_str: Any) -> bool:
        """Validates that a string is a legitimate IPv4 or IPv6 address."""
        if not ip_str or not isinstance(ip_str, str):
            return False
        try:
            ipaddress.ip_address(ip_str.strip())
            return True
        except ValueError:
            return False

    @classmethod
    def is_valid_port(cls, port: Any) -> bool:
        """Validates that a port is an integer in range 0 - 65535."""
        try:
            p = int(port)
            return 0 <= p <= 65535
        except (ValueError, TypeError):
            return False

    @classmethod
    def normalize_protocol(cls, protocol_val: Any) -> str:
        """Converts numeric or text protocol identifiers to uppercase string (e.g. TCP, UDP, ICMP)."""
        if isinstance(protocol_val, (int, float)):
            try:
                p_num = int(protocol_val)
                return cls.PROTOCOL_NUMBER_MAP.get(p_num, "OTHER")
            except (ValueError, TypeError):
                return "OTHER"

        val_str = str(protocol_val).strip().upper()
        if val_str in {"6", "TCP", "IPPROTO_TCP"}:
            return "TCP"
        elif val_str in {"17", "UDP", "IPPROTO_UDP"}:
            return "UDP"
        elif val_str in {"1", "ICMP", "IPPROTO_ICMP"}:
            return "ICMP"
        return val_str if val_str else "OTHER"
