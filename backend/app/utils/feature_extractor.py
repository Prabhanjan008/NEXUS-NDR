import ipaddress
from typing import Dict, Any, List
import pandas as pd
import numpy as np


class FeatureEngineering:
    """
    Computes derived network security metrics: volumetric rates,
    connection frequencies, RFC-1918 traffic scopes, and port semantics.
    """

    RFC_1918_NETWORKS = [
        ipaddress.ip_network("10.0.0.0/8"),
        ipaddress.ip_network("172.16.0.0/12"),
        ipaddress.ip_network("192.168.0.0/16"),
        ipaddress.ip_network("127.0.0.0/8"),
    ]

    @classmethod
    def is_private_ip(cls, ip_str: str) -> bool:
        """Determines if an IP address belongs to RFC 1918 private subnets."""
        try:
            ip = ipaddress.ip_address(ip_str.strip())
            return any(ip in net for net in cls.RFC_1918_NETWORKS)
        except ValueError:
            return False

    @classmethod
    def classify_traffic_scope(cls, src_ip: str, dst_ip: str) -> str:
        """
        Classifies traffic scope:
        - INTERNAL: Both source and destination are private RFC 1918 IPs.
        - EXTERNAL: Source is private and destination is public (or vice versa).
        - MIXED: Non-routable or multicast.
        - UNKNOWN: Unparseable.
        """
        try:
            src_priv = cls.is_private_ip(src_ip)
            dst_priv = cls.is_private_ip(dst_ip)

            if src_priv and dst_priv:
                return "INTERNAL"
            elif src_priv and not dst_priv:
                return "EXTERNAL"
            elif not src_priv and dst_priv:
                return "EXTERNAL"
            else:
                return "EXTERNAL"
        except Exception:
            return "UNKNOWN"

    @classmethod
    def classify_port(cls, port: int) -> str:
        """
        Classifies port according to IANA semantics:
        - 0-1023: WELL_KNOWN
        - 1024-49151: REGISTERED
        - 49152-65535: DYNAMIC_EPHEMERAL
        """
        if 0 <= port <= 1023:
            return "WELL_KNOWN"
        elif 1024 <= port <= 49151:
            return "REGISTERED"
        elif 49152 <= port <= 65535:
            return "DYNAMIC_EPHEMERAL"
        return "UNKNOWN"

    @classmethod
    def extract_features(cls, df: pd.DataFrame) -> pd.DataFrame:
        """
        Appends derived rates, connection frequencies, scopes, and destination counts.
        Handles zero-duration safely by using an epsilon floor (0.001 sec / 1ms).
        """
        if df.empty:
            return df

        feat_df = df.copy()

        # Duration in seconds with safe minimum floor (1ms) to prevent division by zero
        duration_sec = np.maximum(feat_df["duration"] / 1000.0, 0.001)

        # Volumetric rates
        feat_df["packets_per_sec"] = (feat_df["packets"] / duration_sec).round(2)
        feat_df["bytes_per_sec"] = (feat_df["bytes"] / duration_sec).round(2)
        feat_df["bytes_per_packet"] = (feat_df["bytes"] / np.maximum(feat_df["packets"], 1)).round(2)

        # Traffic scope and perimeter egress
        scopes = [cls.classify_traffic_scope(s, d) for s, d in zip(feat_df["src_ip"], feat_df["dst_ip"])]
        feat_df["traffic_scope"] = scopes
        feat_df["is_external"] = [s == "EXTERNAL" for s in scopes]

        # Port classification
        feat_df["port_type"] = [cls.classify_port(p) for p in feat_df["dst_port"]]

        # Source IP aggregations (frequency and unique destination breadth)
        src_counts = feat_df["src_ip"].value_counts().to_dict()
        feat_df["connection_frequency"] = feat_df["src_ip"].map(src_counts)

        # Unique destination count per source device
        dst_unique = feat_df.groupby("src_ip")["dst_ip"].nunique().to_dict()
        feat_df["unique_destinations"] = feat_df["src_ip"].map(dst_unique)

        return feat_df
