"""
NEXUS-NDR — Red-Team Threat Scenario & Adversarial Cyber Attack Simulation Runner
Demonstrates the AI engine detecting 8 distinct MITRE ATT&CK cyber attacks from
the new adversarial dataset (backend/data/cyber_attack_scenarios.csv).
"""

import os
import sys
import time
import uuid
import joblib
import numpy as np
import pandas as pd
from datetime import datetime

# Setup paths
PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(PROJECT_ROOT, "backend"))

from app.core.database import SessionLocal, engine, Base
from app.models.network_event import NetworkEvent
from app.models.alert import Alert, AlertAuditLog
from app.models.anomaly import Anomaly
from app.models.device import Device
from app.models.monitoring_session import MonitoringSession
from app.services.alert_service import calculate_severity


def run_simulation(inject_to_db: bool = True):
    print("=" * 80)
    print("      NEXUS-NDR: ADVERSARIAL THREAT SCENARIO & ATTACK DETECTION DEMO")
    print("=" * 80)

    # 1. Load artifacts
    model_artifact_path = os.path.join(PROJECT_ROOT, "models", "artifacts", "isolation_forest_iso_forest_v1.joblib")
    calib_artifact_path = os.path.join(PROJECT_ROOT, "models", "artifacts", "calibration_calibration_v1.joblib")
    dataset_path = os.path.join(PROJECT_ROOT, "backend", "data", "cyber_attack_scenarios.csv")

    if not os.path.exists(model_artifact_path) or not os.path.exists(dataset_path):
        print(f"[!] Error: Missing model or dataset file.")
        return

    print(f"\n[+] Loading Trained AI Model: iso_forest_v1 (150 Isolation Trees)")
    model_pack = joblib.load(model_artifact_path)
    model = model_pack["model"]
    scaler = model_pack["scaler"]
    feature_columns = model_pack["feature_columns"]
    cat_mappings = model_pack.get("categorical_mappings", {})

    calib_pack = joblib.load(calib_artifact_path)
    threshold = calib_pack.get("threshold_value", 0.6176)
    print(f"[+] Loaded Calibrated Anomaly Threshold: {threshold:.4f} (P97 Cutoff)")

    # 2. Load the new attack scenario dataset
    print(f"[+] Reading Attack Dataset: {dataset_path}")
    df = pd.read_csv(dataset_path)
    print(f"[+] Total Flows in Scenario: {len(df)} records across 8 attack categories\n")

    # 3. Compute ML numerical features
    print("[+] Extracting 9 Canonical Behavioral Features...")
    df["packets_per_sec"] = df["packets"] / df["duration"].replace(0, 0.001)
    df["bytes_per_sec"] = df["bytes"] / df["duration"].replace(0, 0.001)
    
    # Determine traffic scope (RFC 1918)
    def classify_scope(src, dst):
        def is_priv(ip):
            return ip.startswith("10.") or ip.startswith("192.168.") or (ip.startswith("172.") and 16 <= int(ip.split(".")[1]) <= 31)
        src_priv = is_priv(src)
        dst_priv = is_priv(dst)
        if src_priv and dst_priv:
            return "INTERNAL"
        elif src_priv and not dst_priv:
            return "EGRESS"
        return "EXTERNAL"

    df["traffic_scope"] = [classify_scope(s, d) for s, d in zip(df["src_ip"], df["dst_ip"])]

    # Encode categoricals using fitted mapping
    proto_map = cat_mappings.get("protocol_encoded", {"ICMP": 0, "TCP": 1, "UDP": 2})
    scope_map = cat_mappings.get("traffic_scope_encoded", {"EGRESS": 0, "EXTERNAL": 1, "INTERNAL": 2})

    df["protocol_encoded"] = df["protocol"].map(lambda x: proto_map.get(str(x).upper(), 1))
    df["traffic_scope_encoded"] = df["traffic_scope"].map(lambda x: scope_map.get(str(x).upper(), 0))

    # Rename to match model feature columns
    feature_df = pd.DataFrame({
        "packet_count": df["packets"],
        "byte_count": df["bytes"],
        "duration": df["duration"],
        "packets_per_sec": df["packets_per_sec"],
        "bytes_per_sec": df["bytes_per_sec"],
        "source_port": df["src_port"],
        "destination_port": df["dst_port"],
        "protocol_encoded": df["protocol_encoded"],
        "traffic_scope_encoded": df["traffic_scope_encoded"]
    })[feature_columns]

    # Scale with RobustScaler
    scaled_matrix = scaler.transform(feature_df)

    # Compute raw anomaly score: s(x) = -score_samples(X)
    raw_scores = -model.score_samples(scaled_matrix)
    df["anomaly_score"] = raw_scores
    df["is_anomaly"] = raw_scores >= threshold

    # 4. Display attack results summary table
    print("-" * 105)
    print(f"{'ATTACK SCENARIO':<26} | {'MITRE ID':<9} | {'SRC -> DST':<32} | {'SCORE':<7} | {'SEVERITY':<8} | {'VERDICT':<9}")
    print("-" * 105)

    attack_types = df["attack_type"].unique()

    for att in attack_types:
        subset = df[df["attack_type"] == att]
        sample = subset.iloc[0]

        score_val = float(sample["anomaly_score"])
        is_anom = score_val >= threshold
        verdict = "ANOMALOUS" if is_anom else "NORMAL"
        
        # Calculate severity
        if score_val >= 0.7000:
            sev = "CRITICAL"
        elif score_val >= 0.6500:
            sev = "HIGH"
        elif score_val >= threshold:
            sev = "MEDIUM"
        else:
            sev = "NORMAL"

        conn_str = f"{sample['src_ip']} -> {sample['dst_ip']}:{sample['dst_port']}"
        print(f"{att:<26} | {str(sample['mitre_id']):<9} | {conn_str:<32} | {score_val:<7.4f} | {sev:<8} | {verdict:<9}")

    print("-" * 105)

    total_anomalies = int((df["anomaly_score"] >= threshold).sum())
    total_normal = len(df) - total_anomalies
    print(f"\n[+] Total Evaluated: {len(df)} flows | Normal Baseline: {total_normal} | Flagged Anomalies: {total_anomalies} ({total_anomalies/len(df)*100:.1f}%)")

    # 5. Database injection (optional)
    if inject_to_db:
        print("\n[+] Injecting scored attack flows into SQLite database for live UI display...")
        session_id = str(uuid.uuid4())
        db = SessionLocal()
        events_added = 0
        alerts_added = 0

        try:
            # Create a dedicated MonitoringSession
            session_rec = MonitoringSession(
                id=session_id,
                started_at=datetime.utcnow(),
                status="STOPPED",
                interface="SIMULATION-THREATS",
                packet_count=int(df["packets"].sum()),
                flow_count=len(df),
                normal_count=total_normal,
                anomalous_count=total_anomalies,
                byte_count=int(df["bytes"].sum())
            )
            db.add(session_rec)
            db.flush()

            # Ensure devices exist
            device_cache = {}
            for d in db.query(Device).all():
                device_cache[d.ip_address] = d

            for src_ip in df["src_ip"].unique():
                if src_ip not in device_cache:
                    is_internal = src_ip.startswith("10.") or src_ip.startswith("192.168.")
                    dev_type = "WORKSTATION" if is_internal else "EXTERNAL_ADVERSARY"
                    host_prefix = "HOST" if is_internal else "ADV"
                    clean_ip = src_ip.replace(".", "-")
                    new_dev = Device(
                        id=str(uuid.uuid4()),
                        ip_address=src_ip,
                        hostname=f"{host_prefix}-{clean_ip}",
                        device_type=dev_type,
                        device_id=f"DEV-{clean_ip}",
                        source_type="LIVE",
                        first_seen=datetime.utcnow(),
                        last_seen=datetime.utcnow()
                    )
                    db.add(new_dev)
                    db.flush()
                    device_cache[src_ip] = new_dev

            # Add NetworkEvents and Alerts
            for idx, row in df.iterrows():
                dev = device_cache[row["src_ip"]]
                ev_id = str(uuid.uuid4())
                dur_s = float(row["duration"])

                ev = NetworkEvent(
                    id=ev_id,
                    timestamp=datetime.strptime(row["timestamp"][:19], "%Y-%m-%dT%H:%M:%S"),
                    source_device_id=dev.id,
                    source_ip=row["src_ip"],
                    destination_ip=row["dst_ip"],
                    source_port=int(row["src_port"]),
                    destination_port=int(row["dst_port"]),
                    protocol=row["protocol"],
                    packet_count=int(row["packets"]),
                    byte_count=int(row["bytes"]),
                    duration=dur_s,
                    duration_ms=dur_s * 1000.0,
                    bytes_per_sec=float(row["bytes_per_sec"]),
                    packets_per_sec=float(row["packets_per_sec"]),
                    traffic_scope=row["traffic_scope"],
                    is_external=row["traffic_scope"] in ("EXTERNAL", "EGRESS"),
                    source_type="LIVE",
                    session_id=session_id
                )
                db.add(ev)
                events_added += 1

                # If anomaly, create Anomaly and Alert
                if row["is_anomaly"]:
                    score_val = float(row["anomaly_score"])
                    sev = "CRITICAL" if score_val >= 0.70 else ("HIGH" if score_val >= 0.65 else "MEDIUM")
                    
                    anom = Anomaly(
                        id=str(uuid.uuid4()),
                        event_id=ev_id,
                        device_id=dev.id,
                        timestamp=ev.timestamp,
                        anomaly_score=score_val,
                        severity=sev,
                        model_version="iso_forest_v1",
                        features_snapshot={
                            "attack_type": row["attack_type"],
                            "mitre_id": str(row["mitre_id"]),
                            "packet_count": int(row["packets"]),
                            "byte_count": int(row["bytes"]),
                            "duration": dur_s,
                            "bytes_per_sec": float(row["bytes_per_sec"]),
                            "packets_per_sec": float(row["packets_per_sec"])
                        },
                        deviation_factors={"score": score_val, "threshold": threshold}
                    )
                    db.add(anom)

                    alt_id = str(uuid.uuid4())
                    alt = Alert(
                        id=alt_id,
                        event_id=ev_id,
                        anomaly_score=score_val,
                        threshold=threshold,
                        severity=sev,
                        status="OPEN",
                        model_version="iso_forest_v1",
                        calibration_version="calibration_v1",
                        created_at=ev.timestamp,
                        session_id=session_id
                    )
                    db.add(alt)

                    audit = AlertAuditLog(
                        id=str(uuid.uuid4()),
                        alert_id=alt_id,
                        action="ALERT_CREATED",
                        previous_status="NONE",
                        new_status="OPEN",
                        timestamp=ev.timestamp,
                        model_version="iso_forest_v1",
                        calibration_version="calibration_v1"
                    )
                    db.add(audit)
                    alerts_added += 1

            db.commit()
            print(f"[+] Successfully stored {events_added} events and {alerts_added} security alerts in Database!")
            print(f"[+] Active Session ID: {session_id}")
            print(f"[+] Open http://localhost:5173 to view the live threat alerts in the React SOC console!")
        except Exception as e:
            db.rollback()
            print(f"[!] Database injection error: {e}")
            import traceback
            traceback.print_exc()
        finally:
            db.close()


if __name__ == "__main__":
    inject = "--no-inject" not in sys.argv
    run_simulation(inject_to_db=inject)
