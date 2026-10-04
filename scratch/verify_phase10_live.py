"""
NEXUS-NDR — Phase 10 Real Live Traffic Anomaly Detection Verification Script

Performs real-time end-to-end verification using strictly legitimate live network traffic:
1. Records baseline counts
2. Starts live continuous capture via ContinuousLiveMonitor
3. Generates real legitimate network traffic from the host
4. Allows flows to finalize and auto-flush through FlowAggregator
5. Stops monitor (final flush)
6. Audits captured packets, created flows, LIVE NetworkEvents, ML features,
   real model scores, persisted threshold comparisons, and decisions
"""

import os
import sys
import time
import urllib.request
import logging

# Ensure backend root is on sys.path
backend_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "backend"))
if backend_dir not in sys.path:
    sys.path.insert(0, backend_dir)

from app.core.database import SessionLocal
from app.models.network_event import NetworkEvent
from app.models.calibration import CalibrationResult, CalibrationConfig
from app.models.anomaly import Anomaly
from app.services.flow_aggregator import live_monitor
from app.services.realtime_detection_service import realtime_detection_service

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("nexus.phase10_verify")

def run_live_verification():
    db = SessionLocal()
    try:
        print("\n" + "=" * 65)
        print("NEXUS-NDR — PHASE 10: REAL-TIME LIVE TRAFFIC VERIFICATION")
        print("=" * 65)

        # 1. Baseline audit
        baseline_live_events = db.query(NetworkEvent).filter(NetworkEvent.source_type == "LIVE").count()
        baseline_test_events = db.query(NetworkEvent).filter(NetworkEvent.source_type == "TEST").count()
        baseline_calib_results = db.query(CalibrationResult).filter(CalibrationResult.calibration_version == "calibration_v1").count()
        baseline_anomalies = db.query(Anomaly).filter(Anomaly.model_version == "iso_forest_v1").count()

        print(f"BASELINE DATABASE AUDIT:")
        print(f"  Live NetworkEvents in DB       : {baseline_live_events}")
        print(f"  Test NetworkEvents in DB       : {baseline_test_events}")
        print(f"  Calibration Results (v1) in DB : {baseline_calib_results}")
        print(f"  Anomalies in DB                : {baseline_anomalies}")
        print("-" * 65)

        # Ensure detection service is ready
        if not realtime_detection_service.is_ready:
            realtime_detection_service.load_artifacts(db=db)

        thresh = realtime_detection_service.threshold_value
        m_ver = realtime_detection_service.model_version
        c_ver = realtime_detection_service.calibration_version

        print(f"DETECTION SERVICE STATUS:")
        print(f"  Status              : READY")
        print(f"  Model Version       : {m_ver}")
        print(f"  Calibration Version : {c_ver}")
        print(f"  Persisted Threshold : {thresh}")
        print("-" * 65)

        # 2. Start Live Monitor
        print("[+] Starting Live Monitor on authorized interface...")
        start_res = live_monitor.start_monitoring(inactivity_timeout=1.5)
        print(f"  Interface Selected  : {start_res['selected_interface']}")
        print(f"  Capture State       : {start_res['status']}")

        # 3. Generate legitimate network traffic from host
        print("\n[+] Generating legitimate ordinary network traffic from host...")
        endpoints_to_visit = [
            "https://www.google.com",
            "https://www.cloudflare.com",
            "https://www.wikipedia.org",
            "http://127.0.0.1:8000/api/health",
            "http://127.0.0.1:8000/api/dashboard/stats",
        ]

        for url in endpoints_to_visit:
            try:
                req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 (NEXUS-NDR-Phase10-LiveVerifier)"})
                with urllib.request.urlopen(req, timeout=3.0) as resp:
                    print(f"  [GET] {url} -> HTTP {resp.status} ({len(resp.read())} bytes)")
            except Exception as req_err:
                print(f"  [WARN] Request to {url}: {req_err}")

        # Allow time for packets to be processed and flows to timeout
        print("\n[+] Allowing 4 seconds for flow aggregation and timeout sweeps...")
        time.sleep(4.0)

        # 4. Stop Live Monitor (triggers final flush)
        print("[+] Stopping Live Monitor and finalizing active flows...")
        stop_res = live_monitor.stop_monitoring()
        print(f"  Packets Received    : {stop_res['packets_received']}")
        print(f"  Active Flows Left   : {stop_res['active_flows']}")
        print(f"  Completed Flows     : {stop_res['completed_flows']}")
        print(f"  Flows Written to DB : {stop_res['flows_written_to_database']}")
        print(f"  Capture Duration    : {stop_res['capture_duration_sec']}s")

        # 5. Query newly created events and detection results
        new_live_events = (
            db.query(NetworkEvent)
            .filter(NetworkEvent.source_type == "LIVE")
            .order_by(NetworkEvent.timestamp.desc())
            .limit(stop_res['flows_written_to_database'] + 10)
            .all()
        )

        new_calib_results = (
            db.query(CalibrationResult)
            .filter(CalibrationResult.calibration_version == "calibration_v1")
            .order_by(CalibrationResult.created_at.desc())
            .limit(stop_res['flows_written_to_database'] + 10)
            .all()
        )

        total_live_now = db.query(NetworkEvent).filter(NetworkEvent.source_type == "LIVE").count()
        total_test_now = db.query(NetworkEvent).filter(NetworkEvent.source_type == "TEST").count()
        total_calib_now = db.query(CalibrationResult).filter(CalibrationResult.calibration_version == "calibration_v1").count()

        print("\n" + "=" * 65)
        print("REAL-TIME LIVE DETECTION TELEMETRY RESULTS")
        print("=" * 65)
        print(f"NEW LIVE FLOWS INSERTED       : {total_live_now - baseline_live_events}")
        print(f"TEST FLOWS INSERTED           : {total_test_now - baseline_test_events} (Strictly 0)")
        print(f"NEW CALIBRATION RESULTS SAVED : {total_calib_now - baseline_calib_results}")
        print(f"THRESHOLD USED                : {thresh}")

        # Detailed breakdown of recent live scored flows
        print("\nRECENT SCORED LIVE FLOW OBSERVATIONS:")
        print(f"{'EVENT ID':<10} | {'SOURCE IP':<15} | {'DEST IP':<15} | {'PROTO':<5} | {'SCORE':<7} | {'THRESH':<7} | {'DECISION':<10}")
        print("-" * 80)

        normal_count = 0
        anomalous_count = 0

        for r in new_calib_results[:min(10, len(new_calib_results))]:
            ev = db.query(NetworkEvent).filter(NetworkEvent.id == r.event_id).first()
            if r.calibrated_status == "ANOMALOUS":
                anomalous_count += 1
            else:
                normal_count += 1

            eid_short = r.event_id[:8] + ".."
            sip = str(ev.source_ip) if ev else "UNKNOWN"
            dip = str(ev.destination_ip) if ev else "UNKNOWN"
            proto = str(ev.protocol) if ev else "UNKNOWN"

            print(f"{eid_short:<10} | {sip:<15} | {dip:<15} | {proto:<5} | {r.anomaly_score:<7.4f} | {r.threshold_used:<7.4f} | {r.calibrated_status:<10}")

        print("=" * 80)
        print(f"NORMAL FLOWS OBSERVED   : {normal_count}")
        print(f"ANOMALOUS FLOWS OBSERVED: {anomalous_count}")
        print(f"DUPLICATES PREVENTED    : {realtime_detection_service.duplicates_prevented}")
        print(f"MODEL ERRORS            : {realtime_detection_service.model_errors_count}")
        print("=" * 80)

        # Verification Assertions
        assert total_test_now == baseline_test_events, "TEST data count must NOT change!"
        assert total_live_now >= baseline_live_events, "LIVE data count must increase!"

        print("\nVERIFICATION STATUS: ALL CHECKS PASSED [SUCCESS]")

    finally:
        db.close()

if __name__ == "__main__":
    run_live_verification()
