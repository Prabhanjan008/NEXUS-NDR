import ipaddress
from typing import Dict, Any, Optional, List
import pandas as pd
import numpy as np


class FlowValidationError(Exception):
    """Raised when network flow record contains invalid or corrupted data."""
    pass


class FlowPreprocessor:
    """
    Validates, sanitizes, and normalizes raw network flow records into a canonical structure.
    Detects directionality (internal vs external communication) based on RFC 1918 standards.
    """

    RFC_1918_NETWORKS = [
        ipaddress.ip_network("10.0.0.0/8"),
        ipaddress.ip_network("172.16.0.0/12"),
        ipaddress.ip_network("192.168.0.0/16"),
        ipaddress.ip_network("127.0.0.0/8"),
    ]

    SUPPORTED_PROTOCOLS = {"TCP", "UDP", "ICMP"}

    @classmethod
    def is_private_ip(cls, ip_str: str) -> bool:
        """Determines if an IP address belongs to RFC 1918 private subnets."""
        try:
            ip = ipaddress.ip_address(ip_str.strip())
            return any(ip in net for net in cls.RFC_1918_NETWORKS)
        except ValueError:
            return False

    @classmethod
    def is_external_flow(cls, source_ip: str, dest_ip: str) -> bool:
        """Returns True if the flow crosses perimeter to an external destination."""
        src_is_private = cls.is_private_ip(source_ip)
        dst_is_private = cls.is_private_ip(dest_ip)
        # If source is internal and destination is public, flow is external outbound
        return src_is_private and not dst_is_private

    @classmethod
    def classify_port(cls, port: int) -> str:
        """
        Classifies port according to IANA:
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
    def validate_flow(cls, record: Dict[str, Any]) -> Dict[str, Any]:
        """
        Validates individual flow fields and returns sanitized copy.
        Raises FlowValidationError if mandatory fields fail validation.
        """
        required_fields = [
            "source_ip", "destination_ip", "source_port", 
            "destination_port", "protocol", "packet_count", 
            "byte_count", "duration_ms"
        ]
        for field in required_fields:
            if field not in record or record[field] is None:
                raise FlowValidationError(f"Missing required flow field: {field}")

        # Validate IPs
        try:
            ipaddress.ip_address(str(record["source_ip"]).strip())
            ipaddress.ip_address(str(record["destination_ip"]).strip())
        except ValueError as e:
            raise FlowValidationError(f"Invalid IP address format: {e}")

        # Validate Ports
        try:
            src_port = int(record["source_port"])
            dst_port = int(record["destination_port"])
            if not (0 <= src_port <= 65535 and 0 <= dst_port <= 65535):
                raise ValueError()
        except (ValueError, TypeError):
            raise FlowValidationError("Ports must be integers between 0 and 65535")

        # Validate Protocol
        protocol = str(record["protocol"]).strip().upper()
        if protocol not in cls.SUPPORTED_PROTOCOLS:
            protocol = "OTHER"

        # Validate Metrics
        try:
            packet_count = int(record["packet_count"])
            byte_count = int(record["byte_count"])
            duration_ms = float(record["duration_ms"])
            if packet_count < 0 or byte_count < 0 or duration_ms < 0:
                raise ValueError()
        except (ValueError, TypeError):
            raise FlowValidationError("Metrics (packets, bytes, duration) must be non-negative numbers")

        # Compute Direction
        is_external = cls.is_external_flow(record["source_ip"], record["destination_ip"])

        return {
            "source_ip": str(record["source_ip"]).strip(),
            "destination_ip": str(record["destination_ip"]).strip(),
            "source_port": src_port,
            "destination_port": dst_port,
            "protocol": protocol,
            "packet_count": packet_count,
            "byte_count": byte_count,
            "duration_ms": max(duration_ms, 0.001),  # Prevent division by zero
            "is_external": is_external,
            "port_class": cls.classify_port(dst_port),
            "timestamp": record.get("timestamp"),
            "device_id": record.get("device_id"),
        }

    @classmethod
    def process_dataframe(cls, df: pd.DataFrame) -> pd.DataFrame:
        """
        Cleans and normalizes an entire DataFrame of flow records.
        """
        sanitized_records: List[Dict[str, Any]] = []
        errors = 0

        for _, row in df.iterrows():
            try:
                sanitized = cls.validate_flow(row.to_dict())
                sanitized_records.append(sanitized)
            except FlowValidationError:
                errors += 1
                continue

        if not sanitized_records:
            raise FlowValidationError("No valid network flows found in dataset")

        clean_df = pd.DataFrame(sanitized_records)
        return clean_df
