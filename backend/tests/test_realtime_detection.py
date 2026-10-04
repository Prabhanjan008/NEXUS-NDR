"""
NEXUS-NDR — Phase 10: Real-Time Live Anomaly Detection Automated Test Suite

Covers:
- Real model artifact loading (iso_forest_v1)
- Calibrated threshold loading (calibration_v1, expected ~0.6176)
- Feature compatibility (canonical 9 features)
- Score generation (s(x) = -score_samples(X))
- LIVE-only filtering
- TEST exclusion (strict rejection)
- NORMAL decision logic (score < threshold)
- ANOMALOUS decision logic (score >= threshold)
- 1:1 NetworkEvent.id mapping
- Duplicate detection prevention
- Model loading failure handling
- Calibration loading failure handling
- End-to-end new LIVE flow detection & persistence
- API endpoints: POST /api/ml/detect/live-flow, GET /api/ml/detection/status, GET /api/ml/detection/results
"""

import os
import uuid
from datetime import datetime
import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.core.database import SessionLocal
from app.models.network_event import NetworkEvent
from app.models.device import Device
from app.models.calibration import CalibrationConfig, CalibrationResult
from app.models.anomaly import Anomaly
from app.services.realtime_detection_service import (
    RealtimeDetectionService,
    RealtimeDetectionConfig,
    realtime_detection_service,
)
from app.services.ml_feature_service import FEATURE_COLUMNS

client = TestClient(app)


@pytest.fixture(scope="module")
def ensure_service_ready():
    """Ensures the real-time detection service is initialized with real artifacts."""
    if not realtime_detection_service.is_ready:
        realtime_detection_service.load_artifacts()
    assert realtime_detection_service.is_ready is True
    assert realtime_detection_service.model is not None
    assert realtime_detection_service.threshold_value is not None


def test_real_model_loading(ensure_service_ready):
    """Verify that the existing Isolation Forest model artifact is loaded without retraining."""
    service = realtime_detection_service
    assert service.model_version == "iso_forest_v1"
    assert service.model is not None
    assert hasattr(service.model, "score_samples")
    assert hasattr(service.model, "predict")
    # Verify model has 100 estimators (Phase 8 specification)
    assert len(service.model.estimators_) == 100


def test_threshold_loading(ensure_service_ready):
    """Verify that the calibrated threshold is retrieved from configuration/artifact (~0.6176)."""
    service = realtime_detection_service
    assert service.calibration_version == "calibration_v1"
    assert service.threshold_value is not None
    assert isinstance(service.threshold_value, float)
    # Calibrated threshold for calibration_v1 is 0.6176
    assert abs(service.threshold_value - 0.6176) < 0.001


def test_feature_compatibility(ensure_service_ready):
    """Verify exact 9 canonical features match the model input dimension and names."""
    service = realtime_detection_service
    assert service.pipeline is not None
    assert service.pipeline.feature_columns == FEATURE_COLUMNS
    assert len(service.pipeline.feature_columns) == 9
    assert service.model.n_features_in_ == 9


def test_score_generation(ensure_service_ready):
    """Verify score calculation uses s(x) = -score_samples(X) and yields real float scores."""
    db = SessionLocal()
    try:
        live_event = db.query(NetworkEvent).filter(NetworkEvent.source_type == "LIVE").first()
        assert live_event is not None

        # Clean and transform
        _, clean_dict = realtime_detection_service.pipeline.validate_and_clean_record(live_event)[1:]
        X_raw, X_scaled, _ = realtime_detection_service.pipeline.transform([clean_dict])

        raw_score = realtime_detection_service.model.score_samples(X_scaled)[0]
        score = float(round(-raw_score, 4))

        assert 0.0 <= score <= 1.0, f"Anomaly score {score} must be within [0, 1]"
    finally:
        db.close()


def test_live_only_filtering_and_test_exclusion(ensure_service_ready):
    """Verify that only source_type == 'LIVE' is accepted and TEST records are strictly rejected."""
    service = realtime_detection_service
    db = SessionLocal()
    try:
        # Create a mock TEST network event
        test_event = NetworkEvent(
            id=str(uuid.uuid4()),
            source_device_id=None,
            source_ip="10.0.0.99",
            destination_ip="10.0.0.1",
            source_port=1234,
            destination_port=80,
            protocol="TCP",
            packet_count=10,
            byte_count=1000,
            duration=0.5,
            duration_ms=500.0,
            packets_per_sec=20.0,
            bytes_per_sec=2000.0,
            traffic_scope="INTERNAL",
            source_type="TEST",  # TEST record
        )

        initial_rejected = service.test_flows_rejected

        with pytest.raises(ValueError) as excinfo:
            service.score_single_event(test_event, db=db)
        assert "TEST and non-LIVE records are strictly excluded" in str(excinfo.value)
        assert service.test_flows_rejected == initial_rejected + 1

        # Test batch exclusion
        batch_results = service.score_batch([test_event], db=db)
        assert len(batch_results) == 0
    finally:
        db.close()


def get_or_create_device(db, ip_address="192.168.1.100"):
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


def test_normal_decision_logic(ensure_service_ready):
    """Verify that a flow with score < threshold is categorized as NORMAL."""
    db = SessionLocal()
    try:
        # An ordinary small DNS query flow produces a low anomaly score
        src_ip = "192.168.1.111"
        dev = get_or_create_device(db, src_ip)

        normal_event = NetworkEvent(
            id=str(uuid.uuid4()),
            source_device_id=dev.id,
            source_ip=src_ip,
            destination_ip="8.8.8.8",
            source_port=53210,
            destination_port=53,
            protocol="UDP",
            packet_count=2,
            byte_count=150,
            duration=0.02,
            duration_ms=20.0,
            packets_per_sec=100.0,
            bytes_per_sec=7500.0,
            traffic_scope="EXTERNAL",
            source_type="LIVE",
        )
        db.add(normal_event)
        db.commit()

        res = realtime_detection_service.score_single_event(normal_event, db=db)
        assert res["decision"] == "NORMAL"
        assert res["anomaly_score"] < res["threshold"]
        assert res["event_id"] == normal_event.id
    finally:
        db.close()


def test_anomalous_decision_logic(ensure_service_ready):
    """Verify that a flow with score >= threshold is categorized as ANOMALOUS and creates Anomaly."""
    db = SessionLocal()
    try:
        src_ip = "192.168.1.222"
        dev = get_or_create_device(db, src_ip)

        # Extreme outlier flow (massive packet and byte count on unusual port with huge duration)
        anomalous_event = NetworkEvent(
            id=str(uuid.uuid4()),
            source_device_id=dev.id,
            source_ip=src_ip,
            destination_ip="198.51.100.77",
            source_port=65432,
            destination_port=31337,
            protocol="TCP",
            packet_count=500000,
            byte_count=750000000,
            duration=3600.0,
            duration_ms=3600000.0,
            packets_per_sec=138.89,
            bytes_per_sec=208333.33,
            traffic_scope="EXTERNAL",
            source_type="LIVE",
        )
        db.add(anomalous_event)
        db.commit()

        res = realtime_detection_service.score_single_event(anomalous_event, db=db)
        assert res["anomaly_score"] >= res["threshold"]
        assert res["decision"] == "ANOMALOUS"

        # Verify Anomaly record was persisted
        anom_rec = db.query(Anomaly).filter(Anomaly.event_id == anomalous_event.id).first()
        assert anom_rec is not None
        assert anom_rec.anomaly_score == res["anomaly_score"]
        assert anom_rec.severity == "ANOMALOUS"
    finally:
        db.close()


def test_network_event_id_mapping(ensure_service_ready):
    """Verify exact 1:1 mapping between NetworkEvent.id and persisted detection records."""
    db = SessionLocal()
    try:
        src_ip = "192.168.1.105"
        dev = get_or_create_device(db, src_ip)

        test_eid = str(uuid.uuid4())
        ev = NetworkEvent(
            id=test_eid,
            source_device_id=dev.id,
            source_ip=src_ip,
            destination_ip="1.1.1.1",
            source_port=49152,
            destination_port=443,
            protocol="TCP",
            packet_count=8,
            byte_count=1200,
            duration=0.15,
            duration_ms=150.0,
            packets_per_sec=53.33,
            bytes_per_sec=8000.0,
            traffic_scope="EXTERNAL",
            source_type="LIVE",
        )
        db.add(ev)
        db.commit()

        res = realtime_detection_service.score_single_event(ev, db=db)
        assert res["event_id"] == test_eid

        # Verify in database
        calib_row = db.query(CalibrationResult).filter(CalibrationResult.event_id == test_eid).first()
        assert calib_row is not None
        assert calib_row.event_id == test_eid
        assert calib_row.event.id == test_eid
    finally:
        db.close()


def test_duplicate_prevention(ensure_service_ready):
    """Verify duplicate detection results are prevented for event_id + model_version + calibration_version."""
    db = SessionLocal()
    try:
        src_ip = "192.168.1.106"
        dev = get_or_create_device(db, src_ip)

        ev = NetworkEvent(
            id=str(uuid.uuid4()),
            source_device_id=dev.id,
            source_ip=src_ip,
            destination_ip="9.9.9.9",
            source_port=50000,
            destination_port=53,
            protocol="UDP",
            packet_count=4,
            byte_count=320,
            duration=0.08,
            duration_ms=80.0,
            packets_per_sec=50.0,
            bytes_per_sec=4000.0,
            traffic_scope="EXTERNAL",
            source_type="LIVE",
        )
        db.add(ev)
        db.commit()

        # Score first time
        res1 = realtime_detection_service.score_single_event(ev, db=db)
        assert res1["duplicate_prevented"] is False

        # Count in DB
        count1 = (
            db.query(CalibrationResult)
            .filter(
                CalibrationResult.event_id == ev.id,
                CalibrationResult.model_version == realtime_detection_service.model_version,
                CalibrationResult.calibration_version == realtime_detection_service.calibration_version,
            )
            .count()
        )
        assert count1 == 1

        # Score second time
        res2 = realtime_detection_service.score_single_event(ev, db=db)
        assert res2["duplicate_prevented"] is True

        # Count in DB must still be 1
        count2 = (
            db.query(CalibrationResult)
            .filter(
                CalibrationResult.event_id == ev.id,
                CalibrationResult.model_version == realtime_detection_service.model_version,
                CalibrationResult.calibration_version == realtime_detection_service.calibration_version,
            )
            .count()
        )
        assert count2 == 1
    finally:
        db.close()


def test_model_loading_failure():
    """Verify service handles missing model artifact gracefully by raising FileNotFoundError."""
    dummy_service = RealtimeDetectionService.__new__(RealtimeDetectionService)
    dummy_service.config = RealtimeDetectionConfig(model_version="non_existent_model_v99")
    dummy_service.artifacts_dir = "models/artifacts"
    dummy_service.model_version = "non_existent_model_v99"
    dummy_service.calibration_version = "calibration_v1"
    dummy_service._lock = realtime_detection_service._lock

    with pytest.raises(FileNotFoundError):
        dummy_service.load_artifacts()
    assert dummy_service.is_ready is False


def test_calibration_loading_failure():
    """Verify service handles missing calibration artifact gracefully."""
    dummy_service = RealtimeDetectionService.__new__(RealtimeDetectionService)
    dummy_service.config = RealtimeDetectionConfig(
        model_version="iso_forest_v1",
        calibration_version="non_existent_calib_v99",
    )
    dummy_service.artifacts_dir = "models/artifacts"
    dummy_service.model_version = "iso_forest_v1"
    dummy_service.calibration_version = "non_existent_calib_v99"
    dummy_service._lock = realtime_detection_service._lock

    with pytest.raises(FileNotFoundError):
        dummy_service.load_artifacts()
    assert dummy_service.is_ready is False


def test_api_detection_endpoints(ensure_service_ready):
    """Verify FastAPI endpoints for status, detection, and results."""
    # 1. GET /api/ml/detection/status
    res_status = client.get("/api/ml/detection/status")
    assert res_status.status_code == 200
    st_data = res_status.json()
    assert st_data["status"] == "READY"
    assert st_data["is_ready"] is True
    assert st_data["model_version"] == "iso_forest_v1"
    assert st_data["threshold_used"] == 0.6176

    # 2. POST /api/ml/detect/live-flow (LIVE flow detection)
    payload = {
        "source_ip": "192.168.1.188",
        "destination_ip": "1.1.1.1",
        "source_port": 54321,
        "destination_port": 443,
        "protocol": "TCP",
        "packet_count": 5,
        "byte_count": 450,
        "duration": 0.05,
        "traffic_scope": "EXTERNAL",
    }
    res_detect = client.post("/api/ml/detect/live-flow", json=payload)
    assert res_detect.status_code == 200
    detect_data = res_detect.json()
    assert "anomaly_score" in detect_data
    assert "threshold" in detect_data
    assert detect_data["decision"] in ("NORMAL", "ANOMALOUS")
    assert detect_data["source_type"] == "LIVE"

    # 3. GET /api/ml/detection/results
    res_results = client.get("/api/ml/detection/results?limit=10")
    assert res_results.status_code == 200
    results_data = res_results.json()
    assert results_data["total"] >= 1
    assert len(results_data["results"]) >= 1
    first_res = results_data["results"][0]
    assert "anomaly_score" in first_res
    assert "decision" in first_res
    assert first_res["source_type"] == "LIVE"


def test_end_to_end_flow_aggregator_detection_integration(ensure_service_ready):
    """Verify that flushing flows from FlowAggregator automatically triggers real-time detection."""
    from app.services.flow_aggregator import FlowAggregator, FlowRecord

    db = SessionLocal()
    try:
        aggregator = FlowAggregator(inactivity_timeout=1.0, db_session=db)
        initial_scored = realtime_detection_service.total_flows_scored

        # Create a mock completed flow
        now = datetime.utcnow().timestamp()
        mock_flow = FlowRecord(
            source_ip="192.168.1.199",
            destination_ip="8.8.4.4",
            source_port=49999,
            destination_port=53,
            protocol="UDP",
            packet_count=3,
            byte_count=210,
            first_seen=now - 0.1,
            last_seen=now,
            is_finalized=True,
        )
        aggregator.completed_flows.append(mock_flow)

        # Flush to database
        written = aggregator.flush_completed_to_database(db=db)
        assert written == 1

        # Verify real-time detection was triggered
        assert realtime_detection_service.total_flows_scored > initial_scored

        # Verify result was persisted in calibration_results
        saved_calib = (
            db.query(CalibrationResult)
            .join(NetworkEvent, CalibrationResult.event_id == NetworkEvent.id)
            .filter(NetworkEvent.source_ip == "192.168.1.199")
            .first()
        )
        assert saved_calib is not None
        assert saved_calib.calibrated_status in ("NORMAL", "ANOMALOUS")
        assert saved_calib.threshold_used == 0.6176
    finally:
        db.close()
