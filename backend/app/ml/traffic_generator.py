import random
from datetime import datetime, timedelta
from typing import List, Dict, Any
import pandas as pd
import numpy as np


class NetworkTrafficGenerator:
    """
    Generates realistic enterprise network flow datasets with distinct device profiles.
    Used to establish baseline normal behavior and generate novel anomaly test sets.
    """

    DEVICES = [
        {
            "device_id": "DEV-IOT-07",
            "hostname": "IoT-07",
            "ip_address": "10.0.0.51",
            "device_type": "IOT_GATEWAY",
            "peers": ["10.0.0.10", "10.0.0.11"],
            "protocols": [("TCP", 1883, 0.70), ("TCP", 8883, 0.25), ("UDP", 123, 0.05)],  # MQTT, MQTTS, NTP
            "packet_range": (2, 8),
            "byte_range": (120, 800),
            "duration_range": (15.0, 80.0),
        },
        {
            "device_id": "DEV-PC-21",
            "hostname": "PC-21",
            "ip_address": "10.0.0.121",
            "device_type": "WORKSTATION",
            "peers": ["10.0.0.5", "10.0.0.20", "10.0.0.25"],
            "protocols": [("TCP", 443, 0.60), ("TCP", 80, 0.20), ("UDP", 53, 0.15), ("TCP", 445, 0.05)],
            "packet_range": (10, 80),
            "byte_range": (1200, 95000),
            "duration_range": (80.0, 1200.0),
        },
        {
            "device_id": "DEV-PC-14",
            "hostname": "PC-14",
            "ip_address": "10.0.0.114",
            "device_type": "WORKSTATION",
            "peers": ["10.0.0.5", "10.0.0.20"],
            "protocols": [("TCP", 445, 0.45), ("TCP", 443, 0.35), ("UDP", 53, 0.20)],
            "packet_range": (8, 60),
            "byte_range": (800, 65000),
            "duration_range": (50.0, 900.0),
        },
        {
            "device_id": "DEV-SRV-DC01",
            "hostname": "SRV-DC01",
            "ip_address": "10.0.0.5",
            "device_type": "SERVER",
            "peers": ["10.0.0.121", "10.0.0.114", "10.0.0.30"],
            "protocols": [("TCP", 88, 0.40), ("TCP", 389, 0.35), ("UDP", 53, 0.25)],
            "packet_range": (6, 30),
            "byte_range": (600, 18000),
            "duration_range": (20.0, 300.0),
        },
        {
            "device_id": "DEV-DB-SRV01",
            "hostname": "DB-SRV01",
            "ip_address": "10.0.0.30",
            "device_type": "DATABASE",
            "peers": ["10.0.0.25", "10.0.0.5"],
            "protocols": [("TCP", 5432, 0.90), ("TCP", 22, 0.10)],
            "packet_range": (20, 150),
            "byte_range": (4000, 350000),
            "duration_range": (100.0, 2500.0),
        },
        {
            "device_id": "DEV-PRINTER-03",
            "hostname": "PRINTER-03",
            "ip_address": "10.0.0.88",
            "device_type": "NETWORK_PRINTER",
            "peers": ["10.0.0.121", "10.0.0.114"],
            "protocols": [("TCP", 631, 0.70), ("UDP", 161, 0.30)],  # IPP, SNMP
            "packet_range": (4, 15),
            "byte_range": (300, 4500),
            "duration_range": (40.0, 500.0),
        },
    ]

    @classmethod
    def generate_normal_traffic(cls, count: int = 5000, start_time: datetime = None) -> pd.DataFrame:
        """
        Generates realistic normal flow events strictly adhering to standard internal baseline patterns.
        """
        if start_time is None:
            start_time = datetime.now() - timedelta(days=2)

        records: List[Dict[str, Any]] = []
        current_time = start_time

        for _ in range(count):
            device = random.choice(cls.DEVICES)
            src_ip = device["ip_address"]
            dest_ip = random.choice(device["peers"])
            src_port = random.randint(32768, 65535)

            # Pick protocol and port based on profile distribution
            protos, ports, weights = zip(*device["protocols"])
            idx = random.choices(range(len(protos)), weights=weights)[0]
            protocol = protos[idx]
            dst_port = ports[idx]

            packets = random.randint(*device["packet_range"])
            bytes_count = random.randint(*device["byte_range"])
            duration = round(random.uniform(*device["duration_range"]), 2)

            current_time += timedelta(seconds=random.uniform(0.1, 5.0))

            records.append({
                "timestamp": current_time.isoformat(),
                "device_id": device["device_id"],
                "source_ip": src_ip,
                "destination_ip": dest_ip,
                "source_port": src_port,
                "destination_port": dst_port,
                "protocol": protocol,
                "packet_count": packets,
                "byte_count": bytes_count,
                "duration_ms": duration,
            })

        return pd.DataFrame(records)

    @classmethod
    def generate_novel_anomalies(cls, base_device_id: str = "DEV-IOT-07") -> List[Dict[str, Any]]:
        """
        Generates simulated novel anomalous traffic events that deviate sharply from learned baseline:
        E.g., IoT-07 communicating with an unfamiliar external public IP, on unusual port, with massive byte volume.
        """
        now = datetime.now().isoformat()
        return [
            {
                "timestamp": now,
                "device_id": base_device_id,
                "source_ip": "10.0.0.51",          # IoT-07
                "destination_ip": "198.51.100.77",   # External Public IP (Unfamiliar destination)
                "source_port": 49812,
                "destination_port": 4444,           # Uncommon / C2 Command port
                "protocol": "TCP",
                "packet_count": 480,                # High volume (normal is 2-8)
                "byte_count": 782000,               # High payload (normal is 120-800 bytes)
                "duration_ms": 14200.0,             # Long connection (normal is 15-80ms)
            },
            {
                "timestamp": now,
                "device_id": "DEV-PC-21",
                "source_ip": "10.0.0.121",
                "destination_ip": "203.0.113.89",   # Novel external host
                "source_port": 51234,
                "destination_port": 9001,           # Tor/Exfiltration port
                "protocol": "TCP",
                "packet_count": 1250,
                "byte_count": 1850000,
                "duration_ms": 32000.0,
            }
        ]


if __name__ == "__main__":
    df = NetworkTrafficGenerator.generate_normal_traffic(count=5000)
    df.to_csv("../../data/sample_normal_traffic.csv", index=False)
    print(f"Generated {len(df)} normal flow records in backend/data/sample_normal_traffic.csv")
