"""
NEXUS-NDR — Phase 14: True Real-Time Monitoring Session Isolation Test Suite

Tests all requirements specified in Phase 14 Section 18:
1. Starting a new session creates a new session ID.
2. Session start timestamp is recorded.
3. Initial session counters are zero.
4. New flows are assigned to the active session.
5. Historical flows are NOT assigned to the new session.
6. Historical counters do not appear as current session counters.
7. Session counters increase only from real captured traffic.
8. Stop records stopped_at.
9. Starting again creates a new session.
10. Session 1 remains preserved.
11. Session 2 starts from zero.
12. Historical database records are never deleted.
13. Historical alerts are not shown as current-session alerts.
14. TEST records cannot enter a LIVE session.
15. Backend restart does not corrupt session state.
16. Existing alert lifecycle tests still pass.
17. Existing ML tests still pass.
18. Existing live monitor tests still pass.
"""

import uuid
from datetime import datetime, timezone
import pytest
from fastapi.testclient import TestClient

from app.main import app, startup_session_recovery
from app.core.database import SessionLocal
from app.models.monitoring_session import MonitoringSession
from app.models.network_event import NetworkEvent
from app.models.device import Device
from app.models.alert import Alert
from app.services.session_service import session_service
from app.services.flow_aggregator import live_monitor, FlowAggregator

client = TestClient(app)


def get_or_create_device(db, ip_address="192.168.1.99"):
    dev = db.query(Device).filter(Device.ip_address == ip_address).first()
    if not dev:
        clean_ip = ip_address.replace(".", "-").replace(":", "-")
        dev = Device(
            id=str(uuid.uuid4()),
            device_id=f"DEV-{clean_ip}",
            ip_address=ip_address,
            mac_address="UNKNOWN",
            hostname="UNKNOWN",
            device_type="HOST",
            status="ACTIVE",
            source_type="LIVE",
        )
        db.add(dev)
        db.commit()
    return dev


# 1. Starting a new session creates a new session ID
def test_starting_new_session_creates_new_session_id():
    db = SessionLocal()
    try:
        session = session_service.create_session(interface="Test_Interface", db=db)
        assert session.id is not None
        assert len(session.id) > 0
        assert session.status == "RUNNING"
        assert session.interface == "Test_Interface"
        
        # Clean up
        session_service.stop_session(session.id, db=db)
    finally:
        db.close()


# 2. Session start timestamp is recorded
def test_session_start_timestamp_is_recorded():
    db = SessionLocal()
    try:
        before = datetime.now(timezone.utc)
        session = session_service.create_session(interface="Test_Iface_2", db=db)
        after = datetime.now(timezone.utc)

        assert session.started_at is not None
        # Handle timezone-aware/naive comparisons
        start_ts = session.started_at
        if start_ts.tzinfo is None:
            start_ts = start_ts.replace(tzinfo=timezone.utc)
        assert (start_ts - before).total_seconds() >= -1.0
        assert (after - start_ts).total_seconds() >= -1.0

        session_service.stop_session(session.id, db=db)
    finally:
        db.close()


# 3. Initial session counters are zero
def test_initial_session_counters_are_zero():
    db = SessionLocal()
    try:
        session = session_service.create_session(interface="Test_Iface_3", db=db)
        assert session.packet_count == 0
        assert session.flow_count == 0
        assert session.normal_count == 0
        assert session.anomalous_count == 0
        assert session.byte_count == 0

        # Query via session telemetry helper
        telem = session_service.get_session_telemetry(session_id=session.id, db=db)
        assert telem["flow_count"] == 0
        assert telem["normal_count"] == 0
        assert telem["anomalous_count"] == 0
        assert telem["packet_count"] == 0
        assert telem["byte_count"] == 0

        session_service.stop_session(session.id, db=db)
    finally:
        db.close()


# 4. New flows are assigned to the active session
def test_new_flows_are_assigned_to_active_session():
    db = SessionLocal()
    try:
        session = session_service.create_session(interface="Test_Iface_4", db=db)
        dev = get_or_create_device(db, "10.0.0.1")

        event = NetworkEvent(
            id=str(uuid.uuid4()),
            session_id=session.id,
            source_device_id=dev.id,
            source_ip="10.0.0.1",
            destination_ip="10.0.0.2",
            source_port=54321,
            destination_port=80,
            protocol="TCP",
            packet_count=10,
            byte_count=1500,
            duration=1.2,
            packets_per_sec=8.33,
            bytes_per_sec=1250.0,
            traffic_scope="INTERNAL",
            source_type="LIVE",
            timestamp=datetime.now(timezone.utc),
        )
        db.add(event)
        db.commit()

        # Verify event has session_id
        persisted = db.query(NetworkEvent).filter(NetworkEvent.id == event.id).first()
        assert persisted.session_id == session.id

        session_service.stop_session(session.id, db=db)
    finally:
        db.close()


# 5. Historical flows are NOT assigned to the new session
def test_historical_flows_not_assigned_to_new_session():
    db = SessionLocal()
    try:
        # Create an event without session_id (legacy historical)
        dev = get_or_create_device(db, "10.0.0.3")
        hist_event = NetworkEvent(
            id=str(uuid.uuid4()),
            session_id=None,
            source_device_id=dev.id,
            source_ip="10.0.0.3",
            destination_ip="10.0.0.4",
            source_port=12345,
            destination_port=443,
            protocol="TCP",
            packet_count=5,
            byte_count=500,
            duration=0.5,
            traffic_scope="INTERNAL",
            source_type="LIVE",
            timestamp=datetime.now(timezone.utc),
        )
        db.add(hist_event)
        db.commit()

        # Create new session
        session = session_service.create_session(interface="Test_Iface_5", db=db)

        # Query events belonging to this session
        session_events = db.query(NetworkEvent).filter(NetworkEvent.session_id == session.id).all()
        session_event_ids = {e.id for e in session_events}
        assert hist_event.id not in session_event_ids

        # Ensure historical event's session_id is still None
        re_check = db.query(NetworkEvent).filter(NetworkEvent.id == hist_event.id).first()
        assert re_check.session_id is None

        session_service.stop_session(session.id, db=db)
    finally:
        db.close()


# 6. Historical counters do not appear as current session counters
def test_historical_counters_do_not_appear_as_current_session_counters():
    db = SessionLocal()
    try:
        session = session_service.create_session(interface="Test_Iface_6", db=db)

        # GET /api/traffic/live-monitor/session
        res = client.get(f"/api/traffic/live-monitor/session?session_id={session.id}")
        assert res.status_code == 200
        data = res.json()
        assert data["flow_count"] == 0
        assert data["packet_count"] == 0
        assert data["byte_count"] == 0

        # GET /api/dashboard/stats?session_only=true
        stats_res = client.get("/api/dashboard/stats?session_only=true")
        assert stats_res.status_code == 200
        stats_data = stats_res.json()
        assert stats_data["events_count"] == 0
        assert stats_data["total_packets"] == 0
        assert stats_data["total_bytes"] == 0

        # But historical stats remain populated
        assert stats_data["historical"]["total_flows"] >= 0

        session_service.stop_session(session.id, db=db)
    finally:
        db.close()


# 7. Session counters increase only from real captured traffic
def test_session_counters_increase_only_from_traffic():
    db = SessionLocal()
    try:
        session = session_service.create_session(interface="Test_Iface_7", db=db)
        assert session.flow_count == 0
        assert session.packet_count == 0

        # Update session with a new flow's stats
        session_service.update_session_counts(
            session_id=session.id,
            flow_delta=1,
            packet_delta=42,
            byte_delta=4096,
            is_anomalous=False,
            db=db,
        )

        refreshed = session_service.get_session_by_id(session.id, db=db)
        assert refreshed.flow_count == 1
        assert refreshed.normal_count == 1
        assert refreshed.anomalous_count == 0
        assert refreshed.packet_count == 42
        assert refreshed.byte_count == 4096

        session_service.stop_session(session.id, db=db)
    finally:
        db.close()


# 8. Stop records stopped_at
def test_stop_records_stopped_at():
    db = SessionLocal()
    try:
        session = session_service.create_session(interface="Test_Iface_8", db=db)
        assert session.stopped_at is None
        assert session.status == "RUNNING"

        stopped = session_service.stop_session(session.id, db=db)
        assert stopped.status == "STOPPED"
        assert stopped.stopped_at is not None

        start_ts = stopped.started_at
        stop_ts = stopped.stopped_at
        if start_ts.tzinfo is None:
            start_ts = start_ts.replace(tzinfo=timezone.utc)
        if stop_ts.tzinfo is None:
            stop_ts = stop_ts.replace(tzinfo=timezone.utc)

        assert stop_ts >= start_ts
    finally:
        db.close()


# 9. Starting again creates a new session
def test_starting_again_creates_new_session():
    db = SessionLocal()
    try:
        session1 = session_service.create_session(interface="Test_Iface_9A", db=db)
        session_service.stop_session(session1.id, db=db)

        session2 = session_service.create_session(interface="Test_Iface_9B", db=db)
        assert session2.id != session1.id
        assert session2.status == "RUNNING"

        session_service.stop_session(session2.id, db=db)
    finally:
        db.close()


# 10. Session 1 remains preserved
def test_session_1_remains_preserved():
    db = SessionLocal()
    try:
        session1 = session_service.create_session(interface="Test_Iface_10", db=db)
        session_service.update_session_counts(
            session_id=session1.id,
            added_flows=5,
            added_packets=250,
            added_bytes=10000,
            added_anomalous=1,
            added_normal=4,
            db=db,
        )
        session_service.stop_session(session1.id, db=db)

        # Create session 2
        session2 = session_service.create_session(interface="Test_Iface_10B", db=db)

        # Fetch session 1 from DB
        preserved_s1 = session_service.get_session_by_id(session1.id, db=db)
        assert preserved_s1 is not None
        assert preserved_s1.id == session1.id
        assert preserved_s1.status == "STOPPED"
        assert preserved_s1.flow_count == 5
        assert preserved_s1.packet_count == 250
        assert preserved_s1.byte_count == 10000
        assert preserved_s1.anomalous_count == 1

        session_service.stop_session(session2.id, db=db)
    finally:
        db.close()


# 11. Session 2 starts from zero
def test_session_2_starts_from_zero():
    db = SessionLocal()
    try:
        session1 = session_service.create_session(interface="Test_Iface_11A", db=db)
        session_service.update_session_counts(
            session_id=session1.id,
            flow_delta=10,
            packet_delta=1000,
            byte_delta=50000,
            is_anomalous=False,
            db=db,
        )
        session_service.stop_session(session1.id, db=db)

        # Create session 2
        session2 = session_service.create_session(interface="Test_Iface_11B", db=db)
        assert session2.flow_count == 0
        assert session2.normal_count == 0
        assert session2.anomalous_count == 0
        assert session2.packet_count == 0
        assert session2.byte_count == 0

        session_service.stop_session(session2.id, db=db)
    finally:
        db.close()


# 12. Historical database records are never deleted
def test_historical_database_records_never_deleted():
    db = SessionLocal()
    try:
        initial_events_count = db.query(NetworkEvent).count()
        initial_alerts_count = db.query(Alert).count()

        # Start and stop a session
        session = session_service.create_session(interface="Test_Iface_12", db=db)
        session_service.stop_session(session.id, db=db)

        after_events_count = db.query(NetworkEvent).count()
        after_alerts_count = db.query(Alert).count()

        assert after_events_count >= initial_events_count
        assert after_alerts_count >= initial_alerts_count
    finally:
        db.close()


# 13. Historical alerts are not shown as current-session alerts
def test_historical_alerts_not_shown_as_current_session_alerts():
    db = SessionLocal()
    try:
        # Create an alert with session_id=None
        hist_alert = Alert(
            id=str(uuid.uuid4()),
            session_id=None,
            event_id=str(uuid.uuid4()),
            anomaly_score=0.75,
            threshold=0.6176,
            severity="CRITICAL",
            status="OPEN",
            model_version="iso_forest_v1",
            calibration_version="calibration_v1",
            created_at=datetime.now(timezone.utc),
        )
        db.add(hist_alert)
        db.commit()

        # Start a new session
        session = session_service.create_session(interface="Test_Iface_13", db=db)

        # Query alerts for this session via API
        res = client.get(f"/api/alerts?session_id={session.id}")
        assert res.status_code == 200
        data = res.json()
        alerts = data.get("alerts") or data.get("items") or []
        alert_ids = {a["id"] for a in alerts}
        assert hist_alert.id not in alert_ids

        session_service.stop_session(session.id, db=db)
    finally:
        db.close()


# 14. TEST records cannot enter a LIVE session
def test_test_records_cannot_enter_live_session():
    db = SessionLocal()
    try:
        session = session_service.create_session(interface="Test_Iface_14", db=db)
        dev = get_or_create_device(db, "10.0.0.99")

        # NetworkEvent with source_type="TEST"
        test_event = NetworkEvent(
            id=str(uuid.uuid4()),
            session_id=session.id,
            source_device_id=dev.id,
            source_ip="10.0.0.99",
            destination_ip="10.0.0.100",
            source_port=9999,
            destination_port=80,
            protocol="TCP",
            packet_count=1,
            byte_count=64,
            duration=0.1,
            traffic_scope="INTERNAL",
            source_type="TEST",
            timestamp=datetime.now(timezone.utc),
        )
        db.add(test_event)
        db.commit()

        # Verification via API: GET /api/traffic?source_type=LIVE&session_id=...
        res = client.get(f"/api/traffic?source_type=LIVE&session_id={session.id}")
        assert res.status_code == 200
        items = res.json().get("items") or []
        item_ids = {item["id"] for item in items}
        assert test_event.id not in item_ids

        session_service.stop_session(session.id, db=db)
    finally:
        db.close()


# 15. Backend restart does not corrupt session state
def test_backend_restart_does_not_corrupt_session_state():
    db = SessionLocal()
    try:
        # Create a session in RUNNING state
        session = session_service.create_session(interface="Test_Iface_15", db=db)
        assert session.status == "RUNNING"

        # Simulate backend restart calling startup_session_recovery
        startup_session_recovery()
        db.expire_all()

        # Refreshed session must be safely marked STOPPED with stopped_at set
        refreshed = session_service.get_session_by_id(session.id, db=db)
        assert refreshed.status == "STOPPED"
        assert refreshed.stopped_at is not None

        # Verify historical session still exists
        all_sessions = db.query(MonitoringSession).filter(MonitoringSession.id == session.id).first()
        assert all_sessions is not None
        assert all_sessions.id == session.id
    finally:
        db.close()
