"""
NEXUS-NDR — Red-Team Threat Scenario & Adversarial Cyber Attack Dataset Generator
Generates a realistic, multi-stage cyber attack campaign mapped to MITRE ATT&CK.
Outputs:
  - backend/data/cyber_attack_scenarios.csv
  - data/samples/cyber_attack_scenarios.csv
"""

import os
import random
from datetime import datetime, timedelta
import pandas as pd


def generate_threat_dataset(output_paths: list[str]):
    now = datetime.now() - timedelta(minutes=45)
    records = []

    def add_flow(src_ip, dst_ip, src_port, dst_port, protocol, duration, packets, byte_count, attack_type, mitre_id):
        nonlocal now
        now += timedelta(milliseconds=random.randint(80, 750))
        records.append({
            "timestamp": now.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z",
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "src_port": int(src_port),
            "dst_port": int(dst_port),
            "protocol": protocol,
            "duration": round(float(duration), 3),
            "packets": int(packets),
            "bytes": int(byte_count),
            "attack_type": attack_type,
            "mitre_id": mitre_id,
        })

    # =========================================================================
    # 0. BENIGN BACKGROUND TRAFFIC (Normal baseline noise ~120 flows)
    # =========================================================================
    internal_ips = ["10.0.0.101", "10.0.0.102", "10.0.0.105", "10.0.0.110", "10.0.0.115"]
    external_web_ips = ["142.250.190.46", "151.101.1.140", "104.244.42.1", "172.217.16.206"]
    
    for _ in range(120):
        src = random.choice(internal_ips)
        dst = random.choice(external_web_ips) if random.random() < 0.65 else "10.0.0.5"
        sport = random.randint(49152, 65535)
        dport = 443 if dst != "10.0.0.5" else random.choice([53, 88, 389])
        proto = "UDP" if dport == 53 else "TCP"
        dur = random.uniform(0.15, 8.5)
        pkts = random.randint(4, 45)
        b_count = pkts * random.randint(90, 750)
        add_flow(src, dst, sport, dport, proto, dur, pkts, b_count, "BENIGN_NORMAL", "None")

    # =========================================================================
    # 1. RECONNAISSANCE: Horizontal TCP SYN Port Scan (MITRE T1046)
    # Target: 10.0.0.5 (Domain Controller) scanned by external attacker 198.51.100.44
    # Fingerprint: 1 packet, exactly 44-60 bytes, duration ~0.001s, many destination ports
    # =========================================================================
    target_ports = [
        21, 22, 23, 25, 53, 80, 88, 110, 135, 139, 143, 389, 443, 445, 
        587, 636, 993, 995, 1433, 1521, 2049, 3306, 3389, 5432, 5900, 
        8080, 8443, 8888, 9000, 9200, 27017, 50000
    ]
    for p in target_ports:
        sport = random.randint(40000, 60000)
        add_flow("198.51.100.44", "10.0.0.5", sport, p, "TCP", 0.001, 1, 44, "PORT_SCAN_SYN", "T1046")

    # =========================================================================
    # 2. DENIAL OF SERVICE: High-Rate DNS Amplification UDP Flood (MITRE T1498)
    # Attacker: 203.0.113.88 targeting Internal DNS Server 10.0.0.53
    # Fingerprint: Extreme packet count, rapid burst, huge bytes per second
    # =========================================================================
    for _ in range(25):
        sport = random.randint(1024, 65535)
        pkts = random.randint(3500, 8200)
        dur = random.uniform(0.08, 0.45)
        b_count = pkts * random.randint(512, 1200)
        add_flow("203.0.113.88", "10.0.0.53", sport, 53, "UDP", dur, pkts, b_count, "DDOS_DNS_AMPLIFICATION", "T1498.002")

    # =========================================================================
    # 3. COMMAND & CONTROL: Cobalt Strike Stealth C2 Beaconing (MITRE T1071)
    # Infected Host: 10.0.0.121 communicating with Bulletproof Host 45.33.32.156:8443
    # Fingerprint: Fixed small heartbeat payload (400-600 bytes) on non-standard port
    # =========================================================================
    for _ in range(30):
        sport = random.randint(50000, 58000)
        dur = random.uniform(0.8, 1.4)
        pkts = random.randint(6, 10)
        b_count = random.randint(512, 980)  # Encrypted small heartbeat
        add_flow("10.0.0.121", "45.33.32.156", sport, 8443, "TCP", dur, pkts, b_count, "C2_COBALT_STRIKE_BEACON", "T1071.001")

    # =========================================================================
    # 4. EXFILTRATION: Database Bulk Egress / Mega Upload (MITRE T1048)
    # Internal DB Server 10.0.0.30 leaking confidential records to Mega drop node 185.220.101.5
    # Fingerprint: Massive byte volume (85 MB - 140 MB), high duration, high throughput
    # =========================================================================
    for _ in range(12):
        sport = random.randint(52000, 59000)
        dur = random.uniform(45.0, 180.0)
        pkts = random.randint(45000, 95000)
        b_count = random.randint(55000000, 135000000)  # Multi-megabyte dump
        add_flow("10.0.0.30", "185.220.101.5", sport, 443, "TCP", dur, pkts, b_count, "DATA_EXFILTRATION_BURST", "T1048")

    # =========================================================================
    # 5. LATERAL MOVEMENT: WannaCry / EternalBlue SMB Worm Spreading (MITRE T1021)
    # Patient Zero 10.0.0.114 scanning adjacent /24 hosts on Port 445 (SMB)
    # Fingerprint: Port 445 targeted across successive subnet IP addresses
    # =========================================================================
    for host_id in range(10, 42):
        target_ip = f"10.0.0.{host_id}"
        sport = random.randint(49500, 55000)
        dur = random.uniform(0.02, 0.12)
        pkts = random.randint(3, 7)
        b_count = random.randint(180, 520)
        add_flow("10.0.0.114", target_ip, sport, 445, "TCP", dur, pkts, b_count, "LATERAL_SMB_SPREADING", "T1021.002")

    # =========================================================================
    # 6. RESOURCE HIJACKING: Unauthorized Monero Cryptomining Pool (MITRE T1496)
    # Rogue host 10.0.0.155 connecting to mining pool 142.44.242.100 on port 3333
    # Fingerprint: Stratum protocol keep-alive packets, long duration, constant frequency
    # =========================================================================
    for _ in range(20):
        sport = random.randint(42000, 48000)
        dur = random.uniform(120.0, 600.0)
        pkts = random.randint(120, 450)
        b_count = pkts * random.randint(70, 110)
        add_flow("10.0.0.155", "142.44.242.100", sport, 3333, "TCP", dur, pkts, b_count, "CRYPTOMINING_STRATUM", "T1496")

    # =========================================================================
    # 7. CREDENTIAL ACCESS: SSH Brute-Force Password Spray (MITRE T1110)
    # External attacker 194.26.29.112 hammering Linux bastion 10.0.0.22 on port 22
    # Fingerprint: Repeated small TCP sessions with identical handshake sizes
    # =========================================================================
    for _ in range(35):
        sport = random.randint(32768, 65535)
        dur = random.uniform(0.2, 0.8)
        pkts = random.randint(8, 14)
        b_count = random.randint(1100, 1950)
        add_flow("194.26.29.112", "10.0.0.22", sport, 22, "TCP", dur, pkts, b_count, "BRUTE_FORCE_SSH", "T1110")

    # =========================================================================
    # 8. COVERT CHANNEL: ICMP Data Smuggling / Ping Tunneling (MITRE T1095)
    # Exfiltration hidden inside oversized ICMP Echo Request packets
    # Fingerprint: Protocol ICMP, packet size > 1000 bytes (standard is 32-64 bytes)
    # =========================================================================
    for _ in range(18):
        dur = random.uniform(0.01, 0.05)
        pkts = random.randint(10, 25)
        b_count = pkts * random.randint(1100, 1420)  # Oversized ping frames
        add_flow("10.0.0.105", "198.51.100.99", 0, 0, "ICMP", dur, pkts, b_count, "ICMP_COVERT_TUNNEL", "T1095")

    # Convert to DataFrame and sort by timestamp
    df = pd.DataFrame(records)
    df.sort_values(by="timestamp", inplace=True)

    # Save to all requested paths
    for p in output_paths:
        os.makedirs(os.path.dirname(os.path.abspath(p)), exist_ok=True)
        df.to_csv(p, index=False)
        print(f"[+] Successfully wrote {len(df)} attack flow records to: {p}")

    print("\n[+] ATTACK DATASET SUMMARY BREAKDOWN:")
    print(df["attack_type"].value_counts())


if __name__ == "__main__":
    paths = [
        "backend/data/cyber_attack_scenarios.csv",
        "data/samples/cyber_attack_scenarios.csv"
    ]
    generate_threat_dataset(paths)
