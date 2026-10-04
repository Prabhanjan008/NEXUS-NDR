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
from app.models.alert import Alert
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
