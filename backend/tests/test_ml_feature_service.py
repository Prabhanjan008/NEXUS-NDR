import numpy as np
import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.core.database import SessionLocal
from app.models.network_event import NetworkEvent
from app.services.ml_feature_service import (
    CategoricalEncoder,
    MLFeaturePipeline,
    MLFeatureService,
    ml_feature_service,
    FEATURE_COLUMNS,
)

client = TestClient(app)


def test_live_only_filtering_and_test_exclusion():
    """Verify ML feature service processes only LIVE records and strictly excludes TEST records."""
    db = SessionLocal()
    try:
        live_count = db.query(NetworkEvent).filter(NetworkEvent.source_type == "LIVE").count()
        test_count = db.query(NetworkEvent).filter(NetworkEvent.source_type == "TEST").count()
        assert live_count > 0, "Database must have real LIVE records for testing"
        assert test_count > 0, "Database must have existing TEST records to verify exclusion"

        result = ml_feature_service.extract_live_features(db=db)
        assert result.test_records_used == 0
        assert result.total_live_records == live_count
        assert result.valid_ml_records <= live_count
        assert len(result.event_ids) == result.valid_ml_records

        # Ensure every event ID in the extracted matrix is indeed source_type='LIVE'
        sample_ids = result.event_ids[:20]
        events = db.query(NetworkEvent).filter(NetworkEvent.id.in_(sample_ids)).all()
        for ev in events:
            assert ev.source_type == "LIVE"
    finally:
        db.close()


def test_categorical_encoder_observed_derivation():
    """Verify CategoricalEncoder derives deterministic integer mappings from observed data."""
    encoder = CategoricalEncoder(name="protocol", unknown_code=-1)
    observed = ["TCP", "UDP", "TCP", "ICMP", "IGMP", "TCP"]
    encoder.fit(observed)

    # Alphabetical order: ICMP (0), IGMP (1), TCP (2), UDP (3)
    mapping = encoder.to_dict()
    assert mapping == {"ICMP": 0, "IGMP": 1, "TCP": 2, "UDP": 3}

    # Transform known and unknown values
    transformed = encoder.transform(["TCP", "ICMP", "UNKNOWN_PROTO"])
    assert list(transformed) == [2, 0, -1]


def test_deterministic_feature_ordering():
    """Verify feature matrix ordering matches the canonical 9 features exactly."""
    expected_columns = [
        "packet_count",
        "byte_count",
        "duration",
        "packets_per_sec",
        "bytes_per_sec",
        "source_port",
        "destination_port",
        "protocol_encoded",
        "traffic_scope_encoded",
    ]
    assert FEATURE_COLUMNS == expected_columns

    result = ml_feature_service.extract_live_features()
    assert result.feature_columns == expected_columns
    assert list(result.X_raw.columns) == expected_columns
    assert result.X_scaled.shape[1] == len(expected_columns)


def test_feature_to_network_event_id_mapping():
    """Verify strict 1:1 mapping between ML matrix row indices and original NetworkEvent IDs."""
    result = ml_feature_service.extract_live_features()
    n_rows = len(result.event_ids)
    assert result.X_raw.shape[0] == n_rows
    assert result.X_scaled.shape[0] == n_rows
    assert result.X_raw.index.tolist() == result.event_ids

    # Verify random indices match between dataframe index and event_ids list
    for idx in [0, n_rows // 2, n_rows - 1]:
        assert result.X_raw.index[idx] == result.event_ids[idx]


def test_null_and_boundary_handling_in_cleaning():
    """Test validation and cleaning rules for nulls, defaults, and boundary values."""
    pipeline = MLFeaturePipeline()

    class MockEvent:
        def __init__(self, **kwargs):
            self.id = "mock-id"
            self.source_type = "LIVE"
            self.packet_count = 10
            self.byte_count = 1500
            self.duration = 1.0
            self.packets_per_sec = 10.0
            self.bytes_per_sec = 1500.0
            self.source_port = 443
            self.destination_port = 54321
            self.protocol = "TCP"
            self.traffic_scope = "EXTERNAL"
            for k, v in kwargs.items():
                setattr(self, k, v)

    # 1. Null ports default to 0 for non-port protocols
    ev_null_ports = MockEvent(source_port=None, destination_port=None, protocol="ICMP")
    is_valid, reason, clean = pipeline.validate_and_clean_record(ev_null_ports)
    assert is_valid is True
    assert clean["source_port"] == 0
    assert clean["destination_port"] == 0

    # 2. Null duration defaults to 0.0 with safe rate recovery
    ev_null_dur = MockEvent(duration=None, packets_per_sec=None, bytes_per_sec=None)
    is_valid, reason, clean = pipeline.validate_and_clean_record(ev_null_dur)
    assert is_valid is True
    assert clean["duration"] == 0.0
    assert clean["packets_per_sec"] > 0
    assert clean["bytes_per_sec"] > 0

    # 3. Non-LIVE source_type is strictly rejected
    ev_test = MockEvent(source_type="TEST")
    is_valid, reason, clean = pipeline.validate_and_clean_record(ev_test)
    assert is_valid is False
    assert reason == "source_type_not_live"


def test_invalid_value_rejection_and_exclusion_reasons():
    """Test rejection of corrupted/invalid records (negative counts, out of bounds ports)."""
    pipeline = MLFeaturePipeline()

    class MockEvent:
        def __init__(self, **kwargs):
            self.id = "mock-id"
            self.source_type = "LIVE"
            self.packet_count = 10
            self.byte_count = 500
            self.duration = 0.5
            self.packets_per_sec = 20.0
            self.bytes_per_sec = 1000.0
            self.source_port = 80
            self.destination_port = 50000
            self.protocol = "TCP"
            self.traffic_scope = "INTERNAL"
            for k, v in kwargs.items():
                setattr(self, k, v)

    # Negative packet count
    v1, r1, _ = pipeline.validate_and_clean_record(MockEvent(packet_count=0))
    assert v1 is False
    assert r1 == "packet_count_less_than_1"

    v2, r2, _ = pipeline.validate_and_clean_record(MockEvent(packet_count=-5))
    assert v2 is False
    assert r2 == "packet_count_less_than_1"

    # Negative byte count
    v3, r3, _ = pipeline.validate_and_clean_record(MockEvent(byte_count=-1))
    assert v3 is False
    assert r3 == "negative_byte_count"

    # Port out of range (> 65535 or < 0)
    v4, r4, _ = pipeline.validate_and_clean_record(MockEvent(source_port=70000))
    assert v4 is False
    assert r4 == "source_port_out_of_range"

    v5, r5, _ = pipeline.validate_and_clean_record(MockEvent(destination_port=-1))
    assert v5 is False
    assert r5 == "destination_port_out_of_range"


def test_nan_and_infinite_handling():
    """Test handling of NaN and Inf values in duration and volumetric rates."""
    pipeline = MLFeaturePipeline()

    class MockEvent:
        def __init__(self, **kwargs):
            self.id = "mock-id"
            self.source_type = "LIVE"
            self.packet_count = 5
            self.byte_count = 500
            self.duration = 0.5
            self.packets_per_sec = 10.0
            self.bytes_per_sec = 1000.0
            self.source_port = 80
            self.destination_port = 50000
            self.protocol = "TCP"
            self.traffic_scope = "INTERNAL"
            for k, v in kwargs.items():
                setattr(self, k, v)

    # Inf in duration is rejected
    v1, r1, _ = pipeline.validate_and_clean_record(MockEvent(duration=float("inf")))
    assert v1 is False
    assert r1 == "invalid_duration"

    # NaN in duration is rejected
    v2, r2, _ = pipeline.validate_and_clean_record(MockEvent(duration=float("nan")))
    assert v2 is False
    assert r2 == "invalid_duration"

    # Inf in rates is safely recomputed from valid duration and counts
    v3, r3, clean3 = pipeline.validate_and_clean_record(MockEvent(duration=1.0, packets_per_sec=float("inf")))
    assert v3 is True
    assert np.isfinite(clean3["packets_per_sec"])
    assert clean3["packets_per_sec"] == 5.0


def test_repeatability():
    """Verify that feature extraction is 100% deterministic across consecutive runs."""
    rep = ml_feature_service.test_repeatability()
    assert rep["repeatable"] is True
    assert rep["same_event_ids_order"] is True
    assert rep["same_feature_columns"] is True
    assert rep["raw_values_identical"] is True
    assert rep["scaled_values_identical"] is True


def test_test_data_isolation_audit():
    """Verify database isolation audit confirms exactly 0 test records in ML pipeline."""
    iso = ml_feature_service.verify_test_isolation()
    assert iso["isolation_verified"] is True
    assert iso["test_records_used_by_ml_pipeline"] == 0
    assert iso["database_live_events"] > 0
    assert iso["database_test_events"] > 0


def test_api_ml_endpoints():
    """Verify FastAPI ML feature endpoints return 200 with correct schemas."""
    # 1. Summary
    res = client.get("/api/ml/features/summary")
    assert res.status_code == 200
    data = res.json()
    assert data["test_records_used"] == 0
    assert data["valid_ml_records"] > 0
    assert len(data["feature_columns"]) == 9
    assert data["scaler_type"] == "robust"

    # 2. Statistics
    stats_res = client.get("/api/ml/features/statistics")
    assert stats_res.status_code == 200
    st_data = stats_res.json()
    assert st_data["source_type"] == "LIVE"
    assert "packet_count" in st_data["feature_statistics"]
    for col in FEATURE_COLUMNS:
        assert col in st_data["feature_statistics"]
        s = st_data["feature_statistics"][col]
        assert "minimum" in s
        assert "maximum" in s
        assert "mean" in s
        assert "median" in s
        assert "std" in s

    # 3. Isolation
    iso_res = client.get("/api/ml/features/isolation")
    assert iso_res.status_code == 200
    iso_data = iso_res.json()
    assert iso_data["isolation_verified"] is True
    assert iso_data["test_records_used_by_ml_pipeline"] == 0
