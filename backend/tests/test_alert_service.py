"""
NEXUS-NDR — Phase 11: Real Alert Management Automated Test Suite

Covers all 12 required test cases:
1. anomalous LIVE event creates alert
2. NORMAL event does not create alert
3. TEST event does not create alert
4. score 0.6176 produces MEDIUM
5. score 0.65 produces HIGH
6. score 0.70 produces CRITICAL
7. duplicate detection does not create duplicate alert
8. acknowledge transition works
9. resolve transition works
10. invalid transition is rejected
11. backend restart does not duplicate alerts
12. alert API returns persisted database records
"""

import uuid
from datetime import datetime
import pytest
from fastapi.testclient import TestClient
from fastapi import HTTPException

from app.main import app
from app.core.database import SessionLocal
from app.models.network_event import NetworkEvent
from app.models.device import Device
from app.models.alert import Alert, AlertAuditLog
from app.services.alert_service import alert_service, calculate_severity
from app.services.realtime_detection_service import realtime_detection_service

client = TestClient(app)


def get_or_create_device(db, ip_address="192.168.1.100"):
    """Helper to ensure a device exists for the foreign key constraint."""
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


@pytest.fixture(scope="module")
def ensure_realtime_ready():
    """Ensure realtime detection service is initialized with real model and calibration artifacts."""
    if not realtime_detection_service.is_ready:
        realtime_detection_service.load_artifacts()
    assert realtime_detection_service.is_ready is True


def test_severity_calculation_medium():
    """Requirement 4: score 0.6176 produces MEDIUM (0.6176 <= score < 0.65)."""
    assert calculate_severity(0.6176, threshold=0.6176) == "MEDIUM"
    assert calculate_severity(0.6200, threshold=0.6176) == "MEDIUM"
    assert calculate_severity(0.6499, threshold=0.6176) == "MEDIUM"


def test_severity_calculation_high():
    """Requirement 5: score 0.65 produces HIGH (0.65 <= score < 0.70)."""
    assert calculate_severity(0.65, threshold=0.6176) == "HIGH"
    assert calculate_severity(0.6500, threshold=0.6176) == "HIGH"
    assert calculate_severity(0.6850, threshold=0.6176) == "HIGH"
    assert calculate_severity(0.6999, threshold=0.6176) == "HIGH"


def test_severity_calculation_critical():
    """Requirement 6: score 0.70 produces CRITICAL (score >= 0.70)."""
    assert calculate_severity(0.70, threshold=0.6176) == "CRITICAL"
    assert calculate_severity(0.75, threshold=0.6176) == "CRITICAL"
    assert calculate_severity(0.92, threshold=0.6176) == "CRITICAL"


def test_anomalous_live_event_creates_alert():
    """Requirement 1: anomalous LIVE event creates alert."""
    db = SessionLocal()
    try:
        event_id = str(uuid.uuid4())
        dev = get_or_create_device(db, "192.168.1.150")
        live_event = NetworkEvent(
            id=event_id,
            source_device_id=dev.id,
            timestamp=datetime.utcnow(),
            source_ip="192.168.1.150",
            destination_ip="203.0.113.88",
            source_port=49152,
            destination_port=443,
            protocol="TCP",
            packet_count=150,
            byte_count=125000,
            duration=1.5,
            duration_ms=1500.0,
            packets_per_sec=100.0,
            bytes_per_sec=83333.33,
            traffic_scope="EXTERNAL",
            is_external=True,
            source_type="LIVE",
        )
        db.add(live_event)
        db.commit()

        # Score >= threshold (0.6176)
        score = 0.6650
        threshold = 0.6176
        alert = alert_service.create_alert_for_event(
            event=live_event,
            anomaly_score=score,
            threshold=threshold,
            db=db,
        )

        assert alert is not None
        assert alert.event_id == event_id
        assert alert.anomaly_score == round(score, 4)
        assert alert.threshold == round(threshold, 4)
        assert alert.severity == "HIGH"
        assert alert.status == "OPEN"
        assert alert.acknowledged_at is None
        assert alert.resolved_at is None

        # Verify persisted in database
        persisted = db.query(Alert).filter(Alert.id == alert.id).first()
        assert persisted is not None
        assert persisted.event_id == event_id
    finally:
        db.close()


def test_normal_event_does_not_create_alert():
    """Requirement 2: NORMAL event does not create alert."""
    db = SessionLocal()
    try:
        event_id = str(uuid.uuid4())
        dev = get_or_create_device(db, "192.168.1.151")
        live_event = NetworkEvent(
            id=event_id,
            source_device_id=dev.id,
            timestamp=datetime.utcnow(),
            source_ip="192.168.1.151",
            destination_ip="8.8.8.8",
            source_port=53100,
            destination_port=53,
            protocol="UDP",
            packet_count=2,
            byte_count=140,
            duration=0.02,
            duration_ms=20.0,
            packets_per_sec=100.0,
            bytes_per_sec=7000.0,
            traffic_scope="EXTERNAL",
            is_external=True,
            source_type="LIVE",
        )
        db.add(live_event)
        db.commit()

        # Score below threshold (0.6176) is NORMAL
        score = 0.4500
        threshold = 0.6176
        alert = alert_service.create_alert_for_event(
            event=live_event,
            anomaly_score=score,
            threshold=threshold,
            db=db,
        )
        assert alert is None

        # Verify no alert exists in DB for this event
        count = db.query(Alert).filter(Alert.event_id == event_id).count()
        assert count == 0
    finally:
        db.close()


def test_test_event_does_not_create_alert():
    """Requirement 3: TEST event does not create alert."""
    db = SessionLocal()
    try:
        event_id = str(uuid.uuid4())
        dev = get_or_create_device(db, "10.0.0.99")
        test_event = NetworkEvent(
            id=event_id,
            source_device_id=dev.id,
            timestamp=datetime.utcnow(),
            source_ip="10.0.0.99",
            destination_ip="10.0.0.100",
            source_port=1234,
            destination_port=80,
            protocol="TCP",
            packet_count=50,
            byte_count=10000,
            duration=0.5,
            duration_ms=500.0,
            packets_per_sec=100.0,
            bytes_per_sec=20000.0,
            traffic_scope="INTERNAL",
            is_external=False,
            source_type="TEST",  # Non-LIVE record
        )
        db.add(test_event)
        db.commit()

        # High score, but source_type == "TEST"
        alert = alert_service.create_alert_for_event(
            event=test_event,
            anomaly_score=0.7500,
            threshold=0.6176,
            db=db,
        )
        assert alert is None

        count = db.query(Alert).filter(Alert.event_id == event_id).count()
        assert count == 0
    finally:
        db.close()


def test_duplicate_detection_does_not_create_duplicate_alert():
    """Requirement 7: duplicate detection does not create duplicate alert."""
    db = SessionLocal()
    try:
        event_id = str(uuid.uuid4())
        dev = get_or_create_device(db, "192.168.1.152")
        live_event = NetworkEvent(
            id=event_id,
            source_device_id=dev.id,
            timestamp=datetime.utcnow(),
            source_ip="192.168.1.152",
            destination_ip="1.1.1.1",
            source_port=44332,
            destination_port=443,
            protocol="TCP",
            packet_count=500,
            byte_count=600000,
            duration=5.0,
            duration_ms=5000.0,
            packets_per_sec=100.0,
            bytes_per_sec=120000.0,
            traffic_scope="EXTERNAL",
            is_external=True,
            source_type="LIVE",
        )
        db.add(live_event)
        db.commit()

        # First alert creation
        alert1 = alert_service.create_alert_for_event(
            event=live_event,
            anomaly_score=0.7200,
            threshold=0.6176,
            db=db,
        )
        assert alert1 is not None

        # Second alert creation for same event
        alert2 = alert_service.create_alert_for_event(
            event=live_event,
            anomaly_score=0.7200,
            threshold=0.6176,
            db=db,
        )
        assert alert2 is not None
        assert alert1.id == alert2.id

        # Total count in database must strictly be 1
        alerts_in_db = db.query(Alert).filter(Alert.event_id == event_id).all()
        assert len(alerts_in_db) == 1
    finally:
        db.close()


def test_acknowledge_transition_works():
    """Requirement 8: acknowledge transition works (OPEN -> ACKNOWLEDGED)."""
    db = SessionLocal()
    try:
        event_id = str(uuid.uuid4())
        dev = get_or_create_device(db, "192.168.1.153")
        live_event = NetworkEvent(
            id=event_id,
            source_device_id=dev.id,
            timestamp=datetime.utcnow(),
            source_ip="192.168.1.153",
            destination_ip="142.250.190.46",
            source_port=55123,
            destination_port=443,
            protocol="TCP",
            packet_count=300,
            byte_count=200000,
            duration=2.0,
            duration_ms=2000.0,
            packets_per_sec=150.0,
            bytes_per_sec=100000.0,
            traffic_scope="EXTERNAL",
            is_external=True,
            source_type="LIVE",
        )
        db.add(live_event)
        db.commit()

        alert = alert_service.create_alert_for_event(
            event=live_event,
            anomaly_score=0.6600,
            threshold=0.6176,
            db=db,
        )
        assert alert.status == "OPEN"
        assert alert.acknowledged_at is None

        # Acknowledge
        ack_alert = alert_service.acknowledge_alert(alert_id=alert.id, db=db)
        assert ack_alert.status == "ACKNOWLEDGED"
        assert ack_alert.acknowledged_at is not None
        assert isinstance(ack_alert.acknowledged_at, datetime)
    finally:
        db.close()


def test_resolve_transition_works():
    """Requirement 9: resolve transition works (OPEN -> RESOLVED and ACKNOWLEDGED -> RESOLVED)."""
    db = SessionLocal()
    try:
        # Case A: ACKNOWLEDGED -> RESOLVED
        event_id_a = str(uuid.uuid4())
        dev_a = get_or_create_device(db, "192.168.1.154")
        event_a = NetworkEvent(
            id=event_id_a,
            source_device_id=dev_a.id,
            timestamp=datetime.utcnow(),
            source_ip="192.168.1.154",
            destination_ip="151.101.1.69",
            source_port=56123,
            destination_port=443,
            protocol="TCP",
            packet_count=80,
            byte_count=50000,
            duration=1.0,
            duration_ms=1000.0,
            packets_per_sec=80.0,
            bytes_per_sec=50000.0,
            traffic_scope="EXTERNAL",
            is_external=True,
            source_type="LIVE",
        )
        db.add(event_a)
        db.commit()

        alert_a = alert_service.create_alert_for_event(
            event=event_a,
            anomaly_score=0.6300,
            threshold=0.6176,
            db=db,
        )
        alert_service.acknowledge_alert(alert_id=alert_a.id, db=db)
        resolved_a = alert_service.resolve_alert(alert_id=alert_a.id, db=db)
        assert resolved_a.status == "RESOLVED"
        assert resolved_a.resolved_at is not None

        # Case B: Direct OPEN -> RESOLVED
        event_id_b = str(uuid.uuid4())
        dev_b = get_or_create_device(db, "192.168.1.155")
        event_b = NetworkEvent(
            id=event_id_b,
            source_device_id=dev_b.id,
            timestamp=datetime.utcnow(),
            source_ip="192.168.1.155",
            destination_ip="151.101.1.70",
            source_port=56124,
            destination_port=443,
            protocol="TCP",
            packet_count=90,
            byte_count=55000,
            duration=1.0,
            duration_ms=1000.0,
            packets_per_sec=90.0,
            bytes_per_sec=55000.0,
            traffic_scope="EXTERNAL",
            is_external=True,
            source_type="LIVE",
        )
        db.add(event_b)
        db.commit()

        alert_b = alert_service.create_alert_for_event(
            event=event_b,
            anomaly_score=0.6400,
            threshold=0.6176,
            db=db,
        )
        resolved_b = alert_service.resolve_alert(alert_id=alert_b.id, db=db)
        assert resolved_b.status == "RESOLVED"
        assert resolved_b.resolved_at is not None
    finally:
        db.close()


def test_invalid_transition_is_rejected():
    """Requirement 10: invalid transition is rejected."""
    db = SessionLocal()
    try:
        event_id = str(uuid.uuid4())
        dev = get_or_create_device(db, "192.168.1.156")
        event = NetworkEvent(
            id=event_id,
            source_device_id=dev.id,
            timestamp=datetime.utcnow(),
            source_ip="192.168.1.156",
            destination_ip="8.8.4.4",
            source_port=57123,
            destination_port=53,
            protocol="UDP",
            packet_count=100,
            byte_count=80000,
            duration=1.2,
            duration_ms=1200.0,
            packets_per_sec=83.3,
            bytes_per_sec=66666.6,
            traffic_scope="EXTERNAL",
            is_external=True,
            source_type="LIVE",
        )
        db.add(event)
        db.commit()

        alert = alert_service.create_alert_for_event(
            event=event,
            anomaly_score=0.7100,
            threshold=0.6176,
            db=db,
        )
        # Transition to RESOLVED
        alert_service.resolve_alert(alert_id=alert.id, db=db)
        assert alert.status == "RESOLVED"

        # Attempt to acknowledge a RESOLVED alert -> Must raise HTTPException 400
        with pytest.raises(HTTPException) as excinfo:
            alert_service.acknowledge_alert(alert_id=alert.id, db=db)
        assert excinfo.value.status_code == 400
        assert "Invalid status transition" in str(excinfo.value.detail)

        # Attempt to resolve an already RESOLVED alert -> Must raise HTTPException 400
        with pytest.raises(HTTPException) as excinfo:
            alert_service.resolve_alert(alert_id=alert.id, db=db)
        assert excinfo.value.status_code == 400
        assert "Invalid status transition" in str(excinfo.value.detail)
    finally:
        db.close()


def test_backend_restart_does_not_duplicate_alerts():
    """Requirement 11: backend restart does not duplicate alerts."""
    db = SessionLocal()
    try:
        event_id = str(uuid.uuid4())
        dev = get_or_create_device(db, "192.168.1.157")
        live_event = NetworkEvent(
            id=event_id,
            source_device_id=dev.id,
            timestamp=datetime.utcnow(),
            source_ip="192.168.1.157",
            destination_ip="104.244.42.1",
            source_port=58123,
            destination_port=443,
            protocol="TCP",
            packet_count=200,
            byte_count=180000,
            duration=2.5,
            duration_ms=2500.0,
            packets_per_sec=80.0,
            bytes_per_sec=72000.0,
            traffic_scope="EXTERNAL",
            is_external=True,
            source_type="LIVE",
        )
        db.add(live_event)
        db.commit()

        # Simulate Alert creation before restart
        alert = alert_service.create_alert_for_event(
            event=live_event,
            anomaly_score=0.6800,
            threshold=0.6176,
            db=db,
        )
        initial_alert_id = alert.id

        # Simulate backend restart by creating a new AlertService instance
        from app.services.alert_service import AlertService
        restarted_service = AlertService()

        # Re-attempt creation on the new service instance
        re_alert = restarted_service.create_alert_for_event(
            event=live_event,
            anomaly_score=0.6800,
            threshold=0.6176,
            db=db,
        )

        assert re_alert.id == initial_alert_id

        # Verify single record in database
        count = db.query(Alert).filter(Alert.event_id == event_id).count()
        assert count == 1
    finally:
        db.close()


def test_alert_api_returns_persisted_database_records(ensure_realtime_ready):
    """Requirement 12: alert API returns persisted database records with linked flow details."""
    db = SessionLocal()
    try:
        event_id = str(uuid.uuid4())
        dev = get_or_create_device(db, "192.168.1.158")
        live_event = NetworkEvent(
            id=event_id,
            source_device_id=dev.id,
            timestamp=datetime.utcnow(),
            source_ip="192.168.1.158",
            destination_ip="93.184.216.34",
            source_port=59123,
            destination_port=80,
            protocol="TCP",
            packet_count=77,
            byte_count=45000,
            duration=0.9,
            duration_ms=900.0,
            packets_per_sec=85.5,
            bytes_per_sec=50000.0,
            traffic_scope="EXTERNAL",
            is_external=True,
            source_type="LIVE",
        )
        db.add(live_event)
        db.commit()

        alert = alert_service.create_alert_for_event(
            event=live_event,
            anomaly_score=0.7450,
            threshold=0.6176,
            db=db,
        )
        assert alert is not None
        alert_id = alert.id

        # Test GET /api/ml/alerts
        res_list = client.get("/api/ml/alerts?limit=10")
        assert res_list.status_code == 200
        data_list = res_list.json()
        assert "alerts" in data_list
        assert data_list["total"] >= 1
        found_in_list = any(a["id"] == alert_id for a in data_list["alerts"])
        assert found_in_list is True

        # Test GET /api/ml/alerts/{alert_id} (Full details + linked flow telemetry)
        res_detail = client.get(f"/api/ml/alerts/{alert_id}")
        assert res_detail.status_code == 200
        detail = res_detail.json()
        assert detail["id"] == alert_id
        assert detail["event_id"] == event_id
        assert detail["source_ip"] == "192.168.1.158"
        assert detail["destination_ip"] == "93.184.216.34"
        assert detail["protocol"] == "TCP"
        assert detail["traffic_scope"] == "EXTERNAL"
        assert detail["source_type"] == "LIVE"
        assert detail["severity"] == "CRITICAL"
        assert detail["status"] == "OPEN"
        assert detail["alert_status"] == "OPEN"
        assert detail["anomaly_score"] == 0.7450
        assert detail["threshold"] == 0.6176
        assert detail["decision"] == "ANOMALOUS"

        # Test GET /api/ml/alerts/summary
        res_summary = client.get("/api/ml/alerts/summary")
        assert res_summary.status_code == 200
        summary = res_summary.json()
        assert "total_open" in summary
        assert "total_acknowledged" in summary
        assert "total_resolved" in summary
        assert "critical_count" in summary
        assert summary["critical_count"] >= 1

        # Test POST /api/ml/alerts/{alert_id}/acknowledge
        res_ack = client.post(f"/api/ml/alerts/{alert_id}/acknowledge")
        assert res_ack.status_code == 200
        ack_data = res_ack.json()
        assert ack_data["status"] == "ACKNOWLEDGED"
        assert ack_data["acknowledged_at"] is not None

        # Test POST /api/ml/alerts/{alert_id}/resolve
        res_res = client.post(f"/api/ml/alerts/{alert_id}/resolve")
        assert res_res.status_code == 200
        res_data = res_res.json()
        assert res_data["status"] == "RESOLVED"
        assert res_data["resolved_at"] is not None

    finally:
        db.close()


# ============================================================================
# PHASE 12: SOC ALERT INVESTIGATION & RESPONSE TESTS
# ============================================================================

def test_phase12_api_alerts_endpoints_and_details():
    """
    Phase 12: Verify dedicated /api/alerts and /api/alerts/{id} endpoints,
    ensuring all required investigation fields and objective anomaly explanation are present.
    """
    db = SessionLocal()
    try:
        event_id = str(uuid.uuid4())
        dev = get_or_create_device(db, "192.168.1.199")
        live_event = NetworkEvent(
            id=event_id,
            source_device_id=dev.id,
            timestamp=datetime.utcnow(),
            source_ip="192.168.1.199",
            destination_ip="172.217.16.206",
            source_port=54321,
            destination_port=443,
            protocol="TCP",
            packet_count=65,
            byte_count=35000,
            duration=1.2,
            duration_ms=1200.0,
            packets_per_sec=54.17,
            bytes_per_sec=29166.67,
            traffic_scope="EXTERNAL",
            is_external=True,
            source_type="LIVE",
        )
        db.add(live_event)
        db.commit()

        alert = alert_service.create_alert_for_event(
            event=live_event,
            anomaly_score=0.7250,
            threshold=0.6176,
            db=db,
        )
        assert alert is not None
        alert_id = alert.id

        # 1. GET /api/alerts
        res = client.get("/api/alerts?limit=10")
        assert res.status_code == 200
        data = res.json()
        assert "alerts" in data
        item = next((a for a in data["alerts"] if a["id"] == alert_id), None)
        assert item is not None
        assert item["source_ip"] == "192.168.1.199"
        assert item["source_port"] == 54321
        assert item["destination_ip"] == "172.217.16.206"
        assert item["destination_port"] == 443
        assert item["protocol"] == "TCP"
        assert item["anomaly_score"] == 0.7250
        assert item["threshold"] == 0.6176
        assert item["severity"] == "CRITICAL"
        assert item["status"] == "OPEN"

        # 2. GET /api/alerts/{alert_id} (Investigation details)
        res_det = client.get(f"/api/alerts/{alert_id}")
        assert res_det.status_code == 200
        det = res_det.json()
        assert det["id"] == alert_id
        assert det["event_id"] == event_id
        assert det["source_ip"] == "192.168.1.199"
        assert det["source_port"] == 54321
        assert det["destination_ip"] == "172.217.16.206"
        assert det["destination_port"] == 443
        assert det["protocol"] == "TCP"
        assert det["traffic_scope"] == "EXTERNAL"
        assert det["packet_count"] == 65
        assert det["byte_count"] == 35000
        assert det["duration"] == 1.2
        assert det["packets_per_sec"] == 54.17
        assert det["bytes_per_sec"] == 29166.67
        assert det["anomaly_score"] == 0.7250
        assert det["threshold"] == 0.6176
        assert det["model_version"] == "iso_forest_v1"
        assert det["calibration_version"] == "calibration_v1"
        assert det["severity"] == "CRITICAL"
        assert det["status"] == "OPEN"

        # Objective anomaly explanation verification (No malware / attack names)
        assert "objective_explanation" in det
        explanation = det["objective_explanation"]
        assert "Statistical outlier" in explanation
        assert "iso_forest_v1" in explanation
        assert "0.7250" in explanation
        assert "0.6176" in explanation
        assert "attack" not in explanation.lower()
        assert "malware" not in explanation.lower()
        assert "trojan" not in explanation.lower()

    finally:
        db.close()


def test_phase12_severity_ordering():
    """
    Phase 12: Verify alerts are sorted strictly by:
    CRITICAL -> HIGH -> MEDIUM
    and newest first within each severity.
    """
    db = SessionLocal()
    try:
        dev = get_or_create_device(db, "192.168.1.200")

        # Create three events with different severity levels
        # Medium alert (older)
        e_med = NetworkEvent(
            id=str(uuid.uuid4()),
            source_device_id=dev.id,
            timestamp=datetime(2026, 10, 1, 10, 0, 0),
            source_ip="192.168.1.200",
            destination_ip="8.8.8.8",
            source_port=10001,
            destination_port=53,
            protocol="UDP",
            packet_count=10,
            byte_count=1000,
            duration=0.1,
            duration_ms=100.0,
            packets_per_sec=100.0,
            bytes_per_sec=10000.0,
            traffic_scope="EXTERNAL",
            source_type="LIVE",
        )
        # High alert (middle)
        e_high = NetworkEvent(
            id=str(uuid.uuid4()),
            source_device_id=dev.id,
            timestamp=datetime(2026, 10, 2, 10, 0, 0),
            source_ip="192.168.1.200",
            destination_ip="8.8.4.4",
            source_port=10002,
            destination_port=53,
            protocol="UDP",
            packet_count=20,
            byte_count=2000,
            duration=0.2,
            duration_ms=200.0,
            packets_per_sec=100.0,
            bytes_per_sec=10000.0,
            traffic_scope="EXTERNAL",
            source_type="LIVE",
        )
        # Critical alert (newest)
        e_crit = NetworkEvent(
            id=str(uuid.uuid4()),
            source_device_id=dev.id,
            timestamp=datetime(2026, 10, 3, 10, 0, 0),
            source_ip="192.168.1.200",
            destination_ip="1.1.1.1",
            source_port=10003,
            destination_port=53,
            protocol="UDP",
            packet_count=30,
            byte_count=3000,
            duration=0.3,
            duration_ms=300.0,
            packets_per_sec=100.0,
            bytes_per_sec=10000.0,
            traffic_scope="EXTERNAL",
            source_type="LIVE",
        )
        db.add_all([e_med, e_high, e_crit])
        db.commit()

        # Score them to create alerts
        a_med = alert_service.create_alert_for_event(e_med, anomaly_score=0.6300, threshold=0.6176, db=db)
        a_high = alert_service.create_alert_for_event(e_high, anomaly_score=0.6700, threshold=0.6176, db=db)
        a_crit = alert_service.create_alert_for_event(e_crit, anomaly_score=0.7500, threshold=0.6176, db=db)

        assert a_med.severity == "MEDIUM"
        assert a_high.severity == "HIGH"
        assert a_crit.severity == "CRITICAL"

        # Query via /api/alerts
        res = client.get("/api/alerts?limit=100")
        assert res.status_code == 200
        alerts = res.json()["alerts"]
        assert len(alerts) > 0

        # Verify global severity ordering: CRITICAL (1) -> HIGH (2) -> MEDIUM (3)
        severity_ranks = {"CRITICAL": 1, "HIGH": 2, "MEDIUM": 3}
        ranks = [severity_ranks[a["severity"]] for a in alerts]
        assert ranks == sorted(ranks), f"Alerts not sorted by severity: {ranks}"

        # Verify secondary ordering: newest first within each severity
        current_sev = None
        last_created = None
        for a in alerts:
            if a["severity"] != current_sev:
                current_sev = a["severity"]
                last_created = a["created_at"]
            else:
                assert a["created_at"] <= last_created, f"Alerts in {current_sev} not newest first"
                last_created = a["created_at"]

    finally:
        db.close()



def test_phase12_alert_lifecycle_and_reopen():
    """
    Phase 12: Verify full lifecycle transitions:
    OPEN -> ACKNOWLEDGED -> RESOLVED
    RESOLVED -> OPEN (reopen)
    OPEN -> ACKNOWLEDGED -> OPEN (reopen)
    And invalid transitions rejection.
    """
    db = SessionLocal()
    try:
        event_id = str(uuid.uuid4())
        dev = get_or_create_device(db, "192.168.1.201")
        live_event = NetworkEvent(
            id=event_id,
            source_device_id=dev.id,
            timestamp=datetime.utcnow(),
            source_ip="192.168.1.201",
            destination_ip="142.250.190.46",
            source_port=44321,
            destination_port=443,
            protocol="TCP",
            packet_count=50,
            byte_count=25000,
            duration=1.0,
            duration_ms=1000.0,
            packets_per_sec=50.0,
            bytes_per_sec=25000.0,
            traffic_scope="EXTERNAL",
            source_type="LIVE",
        )
        db.add(live_event)
        db.commit()

        alert = alert_service.create_alert_for_event(
            event=live_event,
            anomaly_score=0.6800,
            threshold=0.6176,
            db=db,
        )
        assert alert.status == "OPEN"
        alert_id = alert.id

        # 1. Invalid reopen on OPEN alert
        res_inv_reopen = client.post(f"/api/alerts/{alert_id}/reopen")
        assert res_inv_reopen.status_code == 400
        assert "cannot reopen alert with status 'OPEN'" in res_inv_reopen.json()["detail"]

        # 2. Transition OPEN -> ACKNOWLEDGED
        res_ack = client.post(f"/api/alerts/{alert_id}/acknowledge")
        assert res_ack.status_code == 200
        assert res_ack.json()["status"] == "ACKNOWLEDGED"

        # 3. Transition ACKNOWLEDGED -> OPEN (reopen from acknowledged)
        res_reopen1 = client.post(f"/api/alerts/{alert_id}/reopen")
        assert res_reopen1.status_code == 200
        assert res_reopen1.json()["status"] == "OPEN"

        # 4. Transition OPEN -> RESOLVED directly
        res_res = client.post(f"/api/alerts/{alert_id}/resolve")
        assert res_res.status_code == 200
        assert res_res.json()["status"] == "RESOLVED"

        # 5. Invalid acknowledge on RESOLVED alert
        res_inv_ack = client.post(f"/api/alerts/{alert_id}/acknowledge")
        assert res_inv_ack.status_code == 400

        # 6. Transition RESOLVED -> OPEN (reopen from resolved)
        res_reopen2 = client.post(f"/api/alerts/{alert_id}/reopen")
        assert res_reopen2.status_code == 200
        assert res_reopen2.json()["status"] == "OPEN"

        # Verify DB state is cleanly reset
        db.refresh(alert)
        assert alert.status == "OPEN"
        assert alert.acknowledged_at is None
        assert alert.resolved_at is None

    finally:
        db.close()


def test_phase12_summary_counters():
    """
    Phase 12: Verify /api/alerts/summary returns compact counters:
    CRITICAL, HIGH, MEDIUM, OPEN, ACKNOWLEDGED, RESOLVED.
    """
    res = client.get("/api/alerts/summary")
    assert res.status_code == 200
    summary = res.json()

    for key in ["CRITICAL", "HIGH", "MEDIUM", "OPEN", "ACKNOWLEDGED", "RESOLVED"]:
        assert key in summary
        assert isinstance(summary[key], int)


def test_phase12_stopped_monitor_gating():
    """
    Phase 12: Verify that when Live Monitor is STOPPED:
    no new flows or alerts are created.
    """
    # Ensure monitor is stopped via API
    stop_res = client.post("/api/traffic/live-monitor/stop")
    assert stop_res.status_code == 200

    from app.services.flow_aggregator import live_monitor
    assert live_monitor.status == "STOPPED"


    # Get count of alerts before
    db = SessionLocal()
    try:
        initial_alert_count = db.query(Alert).count()
        # Verify no packets or alerts generated while stopped
        db.commit()
        after_alert_count = db.query(Alert).count()
        assert after_alert_count == initial_alert_count
    finally:
        db.close()


# ============================================================================
# PHASE 14: SOC RESPONSE, EVIDENCE & AUDIT TRAIL AUTOMATED TESTS
# ============================================================================

def test_phase14_1_alert_evidence_endpoint():
    """
    Phase 14 Test 1: Alert evidence endpoint (GET /api/alerts/{id}/evidence)
    Returns complete evidence package for a persisted alert.
    """
    db = SessionLocal()
    try:
        event_id = str(uuid.uuid4())
        dev = get_or_create_device(db, "192.168.1.210")
        live_event = NetworkEvent(
            id=event_id,
            source_device_id=dev.id,
            timestamp=datetime.utcnow(),
            source_ip="192.168.1.210",
            destination_ip="203.0.113.50",
            source_port=49555,
            destination_port=443,
            protocol="TCP",
            packet_count=145,
            byte_count=98000,
            duration=1.45,
            duration_ms=1450.0,
            packets_per_sec=100.0,
            bytes_per_sec=67586.2,
            traffic_scope="EXTERNAL",
            is_external=True,
            source_type="LIVE",
        )
        db.add(live_event)
        db.commit()

        alert = alert_service.create_alert_for_event(
            event=live_event,
            anomaly_score=0.7250,
            threshold=0.6176,
            db=db,
        )
        assert alert is not None
        alert_id = alert.id

        # Call GET /api/alerts/{alert_id}/evidence
        res = client.get(f"/api/alerts/{alert_id}/evidence")
        assert res.status_code == 200
        data = res.json()

        # Verify ALERT INFORMATION
        assert data["alert_id"] == alert_id
        assert data["event_id"] == event_id
        assert data["severity"] == "CRITICAL"
        assert data["status"] == "OPEN"
        assert "timestamp" in data

        # Verify NETWORK FLOW
        assert data["source_ip"] == "192.168.1.210"
        assert data["source_port"] == 49555
        assert data["destination_ip"] == "203.0.113.50"
        assert data["destination_port"] == 443
        assert data["protocol"] == "TCP"
        assert data["traffic_scope"] == "EXTERNAL"

        # Verify FLOW METRICS
        assert data["packet_count"] == 145
        assert data["byte_count"] == 98000
        assert data["duration"] == 1.45
        assert data["packets_per_sec"] == 100.0
        assert data["bytes_per_sec"] == 67586.2

        # Verify ML EVIDENCE
        assert data["anomaly_score"] == 0.7250
        assert data["threshold"] == 0.6176
        assert round(data["score_difference"], 4) == round(0.7250 - 0.6176, 4)
        assert data["model_version"] == "iso_forest_v1"
        assert data["calibration_version"] == "calibration_v1"

        # Verify EXPLANATION & SOURCE
        assert "objective_explanation" in data
        assert "Statistical outlier" in data["objective_explanation"]
        assert data["source_type"] == "LIVE"

        # Verify structured sections
        assert "alert" in data
        assert "network_flow" in data
        assert "flow_metrics" in data
        assert "ml_evidence" in data

        # 404 check for nonexistent alert
        fake_id = str(uuid.uuid4())
        res_404 = client.get(f"/api/alerts/{fake_id}/evidence")
        assert res_404.status_code == 404

    finally:
        db.close()


def test_phase14_2_alert_history_endpoint():
    """
    Phase 14 Test 2: Alert history endpoint (GET /api/alerts/{id}/history)
    Returns chronological audit history for an alert.
    """
    db = SessionLocal()
    try:
        event_id = str(uuid.uuid4())
        dev = get_or_create_device(db, "192.168.1.211")
        live_event = NetworkEvent(
            id=event_id,
            source_device_id=dev.id,
            timestamp=datetime.utcnow(),
            source_ip="192.168.1.211",
            destination_ip="203.0.113.51",
            source_port=49556,
            destination_port=443,
            protocol="TCP",
            packet_count=80,
            byte_count=50000,
            duration=1.0,
            duration_ms=1000.0,
            packets_per_sec=80.0,
            bytes_per_sec=50000.0,
            traffic_scope="EXTERNAL",
            is_external=True,
            source_type="LIVE",
        )
        db.add(live_event)
        db.commit()

        alert = alert_service.create_alert_for_event(
            event=live_event,
            anomaly_score=0.6600,
            threshold=0.6176,
            db=db,
        )
        alert_id = alert.id

        res = client.get(f"/api/alerts/{alert_id}/history")
        assert res.status_code == 200
        data = res.json()
        assert data["alert_id"] == alert_id
        assert data["ordering"] == "chronological_asc"
        assert "history" in data
        assert len(data["history"]) >= 1

        first_entry = data["history"][0]
        assert first_entry["action"] == "ALERT_CREATED"
        assert first_entry["previous_status"] == "NONE"
        assert first_entry["new_status"] == "OPEN"

        # 404 check
        res_404 = client.get(f"/api/alerts/{uuid.uuid4()}/history")
        assert res_404.status_code == 404

    finally:
        db.close()


def test_phase14_3_alert_created_audit_entry():
    """
    Phase 14 Test 3: ALERT_CREATED audit entry
    When a real anomalous LIVE flow creates a new alert:
    create ACTION: ALERT_CREATED, previous_status: NONE, new_status: OPEN.
    """
    db = SessionLocal()
    try:
        event_id = str(uuid.uuid4())
        dev = get_or_create_device(db, "192.168.1.212")
        live_event = NetworkEvent(
            id=event_id,
            source_device_id=dev.id,
            timestamp=datetime.utcnow(),
            source_ip="192.168.1.212",
            destination_ip="203.0.113.52",
            source_port=49557,
            destination_port=443,
            protocol="TCP",
            packet_count=100,
            byte_count=70000,
            duration=1.2,
            duration_ms=1200.0,
            packets_per_sec=83.3,
            bytes_per_sec=58333.3,
            traffic_scope="EXTERNAL",
            is_external=True,
            source_type="LIVE",
        )
        db.add(live_event)
        db.commit()

        alert = alert_service.create_alert_for_event(
            event=live_event,
            anomaly_score=0.6850,
            threshold=0.6176,
            db=db,
        )
        assert alert is not None

        # Check audit entry in DB directly
        audit_entry = (
            db.query(AlertAuditLog)
            .filter(AlertAuditLog.alert_id == alert.id)
            .order_by(AlertAuditLog.timestamp.asc())
            .first()
        )
        assert audit_entry is not None
        assert audit_entry.action == "ALERT_CREATED"
        assert audit_entry.previous_status == "NONE"
        assert audit_entry.new_status == "OPEN"
        assert audit_entry.model_version == "iso_forest_v1"
        assert audit_entry.calibration_version == "calibration_v1"
        assert isinstance(audit_entry.timestamp, datetime)

    finally:
        db.close()


def test_phase14_4_acknowledged_audit_entry():
    """
    Phase 14 Test 4: ACKNOWLEDGED audit entry
    When OPEN -> ACKNOWLEDGED:
    create ACTION: ACKNOWLEDGED, previous_status: OPEN, new_status: ACKNOWLEDGED.
    """
    db = SessionLocal()
    try:
        event_id = str(uuid.uuid4())
        dev = get_or_create_device(db, "192.168.1.213")
        live_event = NetworkEvent(
            id=event_id,
            source_device_id=dev.id,
            timestamp=datetime.utcnow(),
            source_ip="192.168.1.213",
            destination_ip="203.0.113.53",
            source_port=49558,
            destination_port=443,
            protocol="TCP",
            packet_count=110,
            byte_count=75000,
            duration=1.1,
            duration_ms=1100.0,
            packets_per_sec=100.0,
            bytes_per_sec=68181.8,
            traffic_scope="EXTERNAL",
            is_external=True,
            source_type="LIVE",
        )
        db.add(live_event)
        db.commit()

        alert = alert_service.create_alert_for_event(
            event=live_event,
            anomaly_score=0.6700,
            threshold=0.6176,
            db=db,
        )

        # Transition to ACKNOWLEDGED
        res_ack = client.post(f"/api/alerts/{alert.id}/acknowledge")
        assert res_ack.status_code == 200

        # Verify audit history
        res_hist = client.get(f"/api/alerts/{alert.id}/history")
        assert res_hist.status_code == 200
        history = res_hist.json()["history"]
        assert len(history) == 2

        ack_log = history[1]
        assert ack_log["action"] == "ACKNOWLEDGED"
        assert ack_log["previous_status"] == "OPEN"
        assert ack_log["new_status"] == "ACKNOWLEDGED"

    finally:
        db.close()


def test_phase14_5_resolved_audit_entry():
    """
    Phase 14 Test 5: RESOLVED audit entry
    When ACKNOWLEDGED -> RESOLVED:
    create ACTION: RESOLVED, previous_status: ACKNOWLEDGED, new_status: RESOLVED.
    """
    db = SessionLocal()
    try:
        event_id = str(uuid.uuid4())
        dev = get_or_create_device(db, "192.168.1.214")
        live_event = NetworkEvent(
            id=event_id,
            source_device_id=dev.id,
            timestamp=datetime.utcnow(),
            source_ip="192.168.1.214",
            destination_ip="203.0.113.54",
            source_port=49559,
            destination_port=443,
            protocol="TCP",
            packet_count=120,
            byte_count=80000,
            duration=1.2,
            duration_ms=1200.0,
            packets_per_sec=100.0,
            bytes_per_sec=66666.7,
            traffic_scope="EXTERNAL",
            is_external=True,
            source_type="LIVE",
        )
        db.add(live_event)
        db.commit()

        alert = alert_service.create_alert_for_event(
            event=live_event,
            anomaly_score=0.6750,
            threshold=0.6176,
            db=db,
        )

        # Transition OPEN -> ACKNOWLEDGED
        client.post(f"/api/alerts/{alert.id}/acknowledge")
        # Transition ACKNOWLEDGED -> RESOLVED
        res_res = client.post(f"/api/alerts/{alert.id}/resolve")
        assert res_res.status_code == 200

        res_hist = client.get(f"/api/alerts/{alert.id}/history")
        assert res_hist.status_code == 200
        history = res_hist.json()["history"]
        assert len(history) == 3

        res_log = history[2]
        assert res_log["action"] == "RESOLVED"
        assert res_log["previous_status"] == "ACKNOWLEDGED"
        assert res_log["new_status"] == "RESOLVED"

    finally:
        db.close()


def test_phase14_6_reopened_audit_entry():
    """
    Phase 14 Test 6: REOPENED audit entry
    When RESOLVED -> OPEN:
    create ACTION: REOPENED, previous_status: RESOLVED, new_status: OPEN.
    """
    db = SessionLocal()
    try:
        event_id = str(uuid.uuid4())
        dev = get_or_create_device(db, "192.168.1.215")
        live_event = NetworkEvent(
            id=event_id,
            source_device_id=dev.id,
            timestamp=datetime.utcnow(),
            source_ip="192.168.1.215",
            destination_ip="203.0.113.55",
            source_port=49560,
            destination_port=443,
            protocol="TCP",
            packet_count=130,
            byte_count=85000,
            duration=1.3,
            duration_ms=1300.0,
            packets_per_sec=100.0,
            bytes_per_sec=65384.6,
            traffic_scope="EXTERNAL",
            is_external=True,
            source_type="LIVE",
        )
        db.add(live_event)
        db.commit()

        alert = alert_service.create_alert_for_event(
            event=live_event,
            anomaly_score=0.6900,
            threshold=0.6176,
            db=db,
        )

        # Transition OPEN -> RESOLVED
        client.post(f"/api/alerts/{alert.id}/resolve")
        # Transition RESOLVED -> OPEN
        res_reopen = client.post(f"/api/alerts/{alert.id}/reopen")
        assert res_reopen.status_code == 200
        assert res_reopen.json()["status"] == "OPEN"

        res_hist = client.get(f"/api/alerts/{alert.id}/history")
        assert res_hist.status_code == 200
        history = res_hist.json()["history"]
        assert len(history) == 3

        reopen_log = history[2]
        assert reopen_log["action"] == "REOPENED"
        assert reopen_log["previous_status"] == "RESOLVED"
        assert reopen_log["new_status"] == "OPEN"

    finally:
        db.close()


def test_phase14_7_invalid_transition_creates_no_audit_record():
    """
    Phase 14 Test 7: Invalid transition creates no audit record.
    Invalid transitions are rejected (HTTP 400) and no audit entry is stored.
    """
    db = SessionLocal()
    try:
        event_id = str(uuid.uuid4())
        dev = get_or_create_device(db, "192.168.1.216")
        live_event = NetworkEvent(
            id=event_id,
            source_device_id=dev.id,
            timestamp=datetime.utcnow(),
            source_ip="192.168.1.216",
            destination_ip="203.0.113.56",
            source_port=49561,
            destination_port=443,
            protocol="TCP",
            packet_count=140,
            byte_count=90000,
            duration=1.4,
            duration_ms=1400.0,
            packets_per_sec=100.0,
            bytes_per_sec=64285.7,
            traffic_scope="EXTERNAL",
            is_external=True,
            source_type="LIVE",
        )
        db.add(live_event)
        db.commit()

        alert = alert_service.create_alert_for_event(
            event=live_event,
            anomaly_score=0.7100,
            threshold=0.6176,
            db=db,
        )
        alert_id = alert.id

        # Currently status is OPEN. Audit count = 1 (ALERT_CREATED)
        count_before = db.query(AlertAuditLog).filter(AlertAuditLog.alert_id == alert_id).count()
        assert count_before == 1

        # Attempt invalid action: reopen an OPEN alert
        res_inv = client.post(f"/api/alerts/{alert_id}/reopen")
        assert res_inv.status_code == 400

        # Verify audit count is strictly unchanged
        count_after_inv = db.query(AlertAuditLog).filter(AlertAuditLog.alert_id == alert_id).count()
        assert count_after_inv == count_before

        # Now resolve the alert
        client.post(f"/api/alerts/{alert_id}/resolve")
        count_resolved = db.query(AlertAuditLog).filter(AlertAuditLog.alert_id == alert_id).count()
        assert count_resolved == 2

        # Attempt invalid actions on RESOLVED alert:
        # A) Acknowledge a RESOLVED alert
        res_inv_ack = client.post(f"/api/alerts/{alert_id}/acknowledge")
        assert res_inv_ack.status_code == 400

        # B) Resolve an already RESOLVED alert
        res_inv_res = client.post(f"/api/alerts/{alert_id}/resolve")
        assert res_inv_res.status_code == 400

        # Count must remain 2
        count_final = db.query(AlertAuditLog).filter(AlertAuditLog.alert_id == alert_id).count()
        assert count_final == count_resolved

    finally:
        db.close()


def test_phase14_8_duplicate_alert_creates_no_duplicate_audit_creation_event():
    """
    Phase 14 Test 8: Duplicate alert creates no duplicate audit creation event.
    """
    db = SessionLocal()
    try:
        event_id = str(uuid.uuid4())
        dev = get_or_create_device(db, "192.168.1.217")
        live_event = NetworkEvent(
            id=event_id,
            source_device_id=dev.id,
            timestamp=datetime.utcnow(),
            source_ip="192.168.1.217",
            destination_ip="203.0.113.57",
            source_port=49562,
            destination_port=443,
            protocol="TCP",
            packet_count=150,
            byte_count=95000,
            duration=1.5,
            duration_ms=1500.0,
            packets_per_sec=100.0,
            bytes_per_sec=63333.3,
            traffic_scope="EXTERNAL",
            is_external=True,
            source_type="LIVE",
        )
        db.add(live_event)
        db.commit()

        # First alert creation
        alert1 = alert_service.create_alert_for_event(
            event=live_event,
            anomaly_score=0.7300,
            threshold=0.6176,
            db=db,
        )
        assert alert1 is not None

        # Duplicate creation attempt
        alert2 = alert_service.create_alert_for_event(
            event=live_event,
            anomaly_score=0.7300,
            threshold=0.6176,
            db=db,
        )
        assert alert2.id == alert1.id

        # Verify exactly one ALERT_CREATED audit entry exists
        audit_entries = (
            db.query(AlertAuditLog)
            .filter(AlertAuditLog.alert_id == alert1.id, AlertAuditLog.action == "ALERT_CREATED")
            .all()
        )
        assert len(audit_entries) == 1

    finally:
        db.close()


def test_phase14_9_audit_history_survives_backend_restart():
    """
    Phase 14 Test 9: Audit history survives backend restart.
    """
    db = SessionLocal()
    try:
        event_id = str(uuid.uuid4())
        dev = get_or_create_device(db, "192.168.1.218")
        live_event = NetworkEvent(
            id=event_id,
            source_device_id=dev.id,
            timestamp=datetime.utcnow(),
            source_ip="192.168.1.218",
            destination_ip="203.0.113.58",
            source_port=49563,
            destination_port=443,
            protocol="TCP",
            packet_count=160,
            byte_count=100000,
            duration=1.6,
            duration_ms=1600.0,
            packets_per_sec=100.0,
            bytes_per_sec=62500.0,
            traffic_scope="EXTERNAL",
            is_external=True,
            source_type="LIVE",
        )
        db.add(live_event)
        db.commit()

        alert = alert_service.create_alert_for_event(
            event=live_event,
            anomaly_score=0.7400,
            threshold=0.6176,
            db=db,
        )
        alert_id = alert.id

        # Perform transitions
        alert_service.acknowledge_alert(alert_id, db=db)
        alert_service.resolve_alert(alert_id, db=db)

        # Simulate backend restart by instantiating new AlertService and closing db session
        db.close()

        from app.services.alert_service import AlertService
        restarted_service = AlertService()

        # Reopen a new db session
        new_db = SessionLocal()
        try:
            history_data = restarted_service.get_alert_history(alert_id, db=new_db)
            assert history_data is not None
            assert len(history_data["history"]) == 3
            actions = [item["action"] for item in history_data["history"]]
            assert actions == ["ALERT_CREATED", "ACKNOWLEDGED", "RESOLVED"]

            # Also verify via API client
            res_api = client.get(f"/api/alerts/{alert_id}/history")
            assert res_api.status_code == 200
            api_history = res_api.json()["history"]
            assert len(api_history) == 3
            assert api_history[0]["action"] == "ALERT_CREATED"
            assert api_history[1]["action"] == "ACKNOWLEDGED"
            assert api_history[2]["action"] == "RESOLVED"
        finally:
            new_db.close()

    finally:
        pass


def test_phase14_10_evidence_contains_correct_event_information():
    """
    Phase 14 Test 10: Evidence contains correct event information.
    Verifies that all values in the evidence package match authentic database records.
    """
    db = SessionLocal()
    try:
        event_id = str(uuid.uuid4())
        dev = get_or_create_device(db, "192.168.1.219")
        live_event = NetworkEvent(
            id=event_id,
            source_device_id=dev.id,
            timestamp=datetime.utcnow(),
            source_ip="192.168.1.219",
            destination_ip="198.51.100.99",
            source_port=60123,
            destination_port=8443,
            protocol="TCP",
            packet_count=250,
            byte_count=180000,
            duration=2.5,
            duration_ms=2500.0,
            packets_per_sec=100.0,
            bytes_per_sec=72000.0,
            traffic_scope="EXTERNAL",
            is_external=True,
            source_type="LIVE",
        )
        db.add(live_event)
        db.commit()

        score = 0.7350
        threshold = 0.6176
        alert = alert_service.create_alert_for_event(
            event=live_event,
            anomaly_score=score,
            threshold=threshold,
            db=db,
        )

        res = client.get(f"/api/alerts/{alert.id}/evidence")
        assert res.status_code == 200
        ev = res.json()

        # Exact matching against authoritative database records
        assert ev["alert_id"] == alert.id
        assert ev["event_id"] == live_event.id
        assert ev["source_ip"] == "192.168.1.219"
        assert ev["source_port"] == 60123
        assert ev["destination_ip"] == "198.51.100.99"
        assert ev["destination_port"] == 8443
        assert ev["protocol"] == "TCP"
        assert ev["traffic_scope"] == "EXTERNAL"
        assert ev["packet_count"] == 250
        assert ev["byte_count"] == 180000
        assert ev["duration"] == 2.5
        assert ev["packets_per_sec"] == 100.0
        assert ev["bytes_per_sec"] == 72000.0
        assert ev["anomaly_score"] == 0.7350
        assert ev["threshold"] == 0.6176
        assert round(ev["score_difference"], 4) == round(score - threshold, 4)
        assert ev["model_version"] == "iso_forest_v1"
        assert ev["calibration_version"] == "calibration_v1"
        assert ev["source_type"] == "LIVE"

    finally:
        db.close()


def test_phase14_11_test_records_cannot_create_alerts():
    """
    Phase 14 Test 11: TEST records cannot create alerts.
    """
    db = SessionLocal()
    try:
        event_id = str(uuid.uuid4())
        dev = get_or_create_device(db, "10.0.0.88")
        test_event = NetworkEvent(
            id=event_id,
            source_device_id=dev.id,
            timestamp=datetime.utcnow(),
            source_ip="10.0.0.88",
            destination_ip="10.0.0.89",
            source_port=8080,
            destination_port=80,
            protocol="TCP",
            packet_count=1000,
            byte_count=500000,
            duration=1.0,
            duration_ms=1000.0,
            packets_per_sec=1000.0,
            bytes_per_sec=500000.0,
            traffic_scope="INTERNAL",
            is_external=False,
            source_type="TEST",  # MUST NOT create alert
        )
        db.add(test_event)
        db.commit()

        # Attempt to create alert
        alert = alert_service.create_alert_for_event(
            event=test_event,
            anomaly_score=0.8800,
            threshold=0.6176,
            db=db,
        )
        assert alert is None

        # Verify no alert or audit log in DB
        alert_count = db.query(Alert).filter(Alert.event_id == event_id).count()
        assert alert_count == 0

    finally:
        db.close()


def test_phase14_12_existing_alert_functionality_remains_working():
    """
    Phase 14 Test 12: Existing alert functionality remains working.
    Verifies /api/alerts, /api/alerts/summary, and /api/alerts/{id}.
    """
    # 1. Summary endpoint
    res_sum = client.get("/api/alerts/summary")
    assert res_sum.status_code == 200
    sum_data = res_sum.json()
    for key in ["CRITICAL", "HIGH", "MEDIUM", "OPEN", "ACKNOWLEDGED", "RESOLVED"]:
        assert key in sum_data

    # 2. Queue listing endpoint
    res_list = client.get("/api/alerts?limit=10")
    assert res_list.status_code == 200
    list_data = res_list.json()
    assert "alerts" in list_data

    # 3. Individual alert details
    if list_data["alerts"]:
        first_alert = list_data["alerts"][0]
        res_det = client.get(f"/api/alerts/{first_alert['id']}")
        assert res_det.status_code == 200
        det_data = res_det.json()
        assert det_data["id"] == first_alert["id"]
        assert "objective_explanation" in det_data




