import os
import numpy as np
import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.core.database import SessionLocal
from app.models.network_event import NetworkEvent
from app.models.anomaly import Anomaly
from app.models.model_config import ModelConfig
from app.services.anomaly_service import (
    AnomalyDetectionService,
    IsolationForestConfig,
    anomaly_service,
)
from app.services.ml_feature_service import FEATURE_COLUMNS

client = TestClient(app)


def test_live_only_training_and_test_exclusion():
    """Verify that Isolation Forest trains strictly on LIVE network flows and excludes TEST data."""
    db = SessionLocal()
    try:
        live_count = db.query(NetworkEvent).filter(NetworkEvent.source_type == "LIVE").count()
        test_count = db.query(NetworkEvent).filter(NetworkEvent.source_type == "TEST").count()
        assert live_count > 100, "Must have sufficient LIVE records for training"
        assert test_count > 0, "Must have existing TEST records to verify exclusion"

        test_version = "test_iso_live_only"
        cfg = IsolationForestConfig(
            contamination=0.03,
            n_estimators=50,
            random_state=42,
            model_version=test_version,
            min_training_samples=100,
        )

        result = anomaly_service.train_isolation_forest(config=cfg, db=db)
        assert result["status"] == "COMPLETE"
        assert result["training_source"] == "LIVE"
        assert result["test_records_used"] == 0
        assert result["database_live_events"] == live_count
        assert result["database_test_events"] == test_count
        assert result["events_used_for_training"] <= live_count

        # Ensure all anomalies created reference LIVE events only
        anomalies = db.query(Anomaly).filter(Anomaly.model_version == test_version).all()
        for a in anomalies:
            ev = db.query(NetworkEvent).filter(NetworkEvent.id == a.event_id).first()
            assert ev is not None, f"Anomaly event_id {a.event_id} must link to a valid NetworkEvent"
            assert ev.source_type == "LIVE", f"Leaked non-LIVE event into anomaly detection: {ev.source_type}"
    finally:
        db.close()


def test_insufficient_data_rejection():
    """Verify system halts and raises error without fabricating data when records < min_training_samples."""
    cfg = IsolationForestConfig(
        min_training_samples=9999999,  # Impossibly high floor
        model_version="test_insufficient_data",
    )
    with pytest.raises(ValueError) as excinfo:
        anomaly_service.train_isolation_forest(config=cfg)
    assert "INSUFFICIENT TRAINING DATA" in str(excinfo.value)


def test_isolation_forest_model_training_and_scores():
    """Verify actual model training, prediction sanity, and score distributions."""
    db = SessionLocal()
    try:
        test_version = "test_iso_training_scores"
        cfg = IsolationForestConfig(
            contamination=0.04,
            n_estimators=50,
            random_state=42,
            model_version=test_version,
            min_training_samples=100,
        )

        result = anomaly_service.train_isolation_forest(config=cfg, db=db)
        assert result["status"] == "COMPLETE"
        assert result["normal_count"] > 0
        assert result["anomaly_count"] > 0
        assert result["normal_count"] + result["anomaly_count"] == result["events_used_for_training"]

        # Sanity check anomaly percentage aligns with contamination
        pct = result["anomaly_percentage"]
        assert 2.0 <= pct <= 6.0, f"Expected anomaly percentage close to 4%, got {pct}%"

        # Sanity check scores are valid numbers in range
        min_s = result["score_minimum"]
        max_s = result["score_maximum"]
        mean_s = result["score_mean"]
        assert not np.isnan(min_s) and not np.isinf(min_s)
        assert not np.isnan(max_s) and not np.isinf(max_s)
        assert not np.isnan(mean_s) and not np.isinf(mean_s)
        assert 0.0 <= min_s <= max_s <= 1.0
        assert min_s <= mean_s <= max_s
    finally:
        db.close()


def test_deterministic_reproducibility():
    """Verify fixed random_state produces identical tree structures, predictions, and scores."""
    cfg1 = IsolationForestConfig(
        contamination=0.03,
        n_estimators=50,
        random_state=42,
        model_version="test_iso_det_1",
    )
    cfg2 = IsolationForestConfig(
        contamination=0.03,
        n_estimators=50,
        random_state=42,
        model_version="test_iso_det_2",
    )

    r1 = anomaly_service.train_isolation_forest(config=cfg1)
    r2 = anomaly_service.train_isolation_forest(config=cfg2)

    assert r1["normal_count"] == r2["normal_count"]
    assert r1["anomaly_count"] == r2["anomaly_count"]
    assert r1["score_minimum"] == r2["score_minimum"]
    assert r1["score_maximum"] == r2["score_maximum"]
    assert r1["score_mean"] == r2["score_mean"]


def test_event_id_mapping_and_anomaly_persistence():
    """Verify strict 1:1 model result -> event_id mapping and database persistence."""
    db = SessionLocal()
    try:
        test_version = "test_iso_persistence"
        db.query(Anomaly).filter(Anomaly.model_version == test_version).delete()
        db.query(ModelConfig).filter(ModelConfig.model_version == test_version).delete()
        db.commit()

        cfg = IsolationForestConfig(
            contamination=0.03,
            n_estimators=50,
            random_state=42,
            model_version=test_version,
        )

        res = anomaly_service.train_isolation_forest(config=cfg, db=db)
        anomalies = db.query(Anomaly).filter(Anomaly.model_version == test_version).all()
        assert len(anomalies) == res["anomaly_count"]

        for a in anomalies:
            assert a.event_id is not None
            assert a.anomaly_score >= 0.0
            assert a.severity == "ANOMALOUS", "Must use objective terminology 'ANOMALOUS'"
            assert a.features_snapshot is not None
            assert len(a.features_snapshot) == len(FEATURE_COLUMNS)
            for col in FEATURE_COLUMNS:
                assert col in a.features_snapshot

            assert a.deviation_factors is not None
            assert "top_deviations" in a.deviation_factors
            top_devs = a.deviation_factors["top_deviations"]
            assert len(top_devs) > 0
            for dev in top_devs:
                assert "feature" in dev
                assert "value" in dev
                assert "deviation_magnitude" in dev
    finally:
        db.close()


def test_duplicate_protection():
    """Verify that multiple training runs with the same model_version do not duplicate DB records."""
    db = SessionLocal()
    try:
        test_version = "test_iso_dup_protect"
        # Idempotency: clean up any records from prior test runs
        db.query(Anomaly).filter(Anomaly.model_version == test_version).delete()
        db.query(ModelConfig).filter(ModelConfig.model_version == test_version).delete()
        db.commit()

        cfg = IsolationForestConfig(
            contamination=0.03,
            n_estimators=50,
            random_state=42,
            model_version=test_version,
        )

        # Run 1
        res1 = anomaly_service.train_isolation_forest(config=cfg, db=db)
        count1 = db.query(Anomaly).filter(Anomaly.model_version == test_version).count()
        assert count1 == res1["anomaly_count"]
        assert res1["anomalies_stored_in_db"] == count1

        # Run 2 with same version
        res2 = anomaly_service.train_isolation_forest(config=cfg, db=db)
        count2 = db.query(Anomaly).filter(Anomaly.model_version == test_version).count()
        # Count must remain unchanged; 0 new inserts
        assert count2 == count1
        assert res2["anomalies_stored_in_db"] == 0
    finally:
        db.close()


def test_model_metadata_in_database():
    """Verify ModelConfig contains accurate, unhallucinated model parameters."""
    db = SessionLocal()
    try:
        test_version = "test_iso_metadata"
        cfg = IsolationForestConfig(
            contamination=0.05,
            n_estimators=60,
            random_state=123,
            model_version=test_version,
        )

        anomaly_service.train_isolation_forest(config=cfg, db=db)

        m_cfg = db.query(ModelConfig).filter(ModelConfig.model_version == test_version).first()
        assert m_cfg is not None
        assert m_cfg.model_name == "NEXUS_ISOLATION_FOREST"
        assert m_cfg.algorithm == "IsolationForest"
        assert m_cfg.contamination_rate == 0.05
        assert m_cfg.feature_list == FEATURE_COLUMNS
        assert m_cfg.is_active is True
    finally:
        db.close()


def test_model_artifact_persistence_and_loading():
    """Verify serialized .joblib artifact is saved and reloadable without error."""
    test_version = "test_iso_artifact"
    cfg = IsolationForestConfig(
        contamination=0.03,
        n_estimators=50,
        random_state=42,
        model_version=test_version,
    )

    res = anomaly_service.train_isolation_forest(config=cfg)
    artifact_path = res["artifact_path"]
    assert os.path.exists(artifact_path), f"Artifact missing at {artifact_path}"

    # Load artifact
    artifact = anomaly_service.load_model_artifact(artifact_path)
    assert artifact is not None
    assert artifact["model_version"] == test_version
    assert artifact["algorithm"] == "IsolationForest"
    assert artifact["feature_columns"] == FEATURE_COLUMNS
    assert artifact["configuration"]["n_estimators"] == 50
    assert artifact["configuration"]["contamination"] == 0.03
    assert artifact["configuration"]["random_state"] == 42
    assert "score_statistics" in artifact
    assert artifact["score_statistics"]["minimum"] == res["score_minimum"]


def test_api_isolation_endpoints():
    """Verify FastAPI endpoints for Isolation Forest model training, status, summary, and results."""
    # 1. Status
    res_status = client.get("/api/ml/isolation/status")
    assert res_status.status_code == 200
    st_data = res_status.json()
    assert "status" in st_data

    # 2. Train via API
    train_payload = {
        "contamination": 0.03,
        "n_estimators": 50,
        "random_state": 42,
        "model_version": "test_api_iso_v1",
        "scaler_type": "robust",
    }
    res_train = client.post("/api/ml/isolation/train", json=train_payload)
    assert res_train.status_code == 200
    tr_data = res_train.json()
    assert tr_data["status"] == "COMPLETE"
    assert tr_data["model_version"] == "test_api_iso_v1"
    assert tr_data["training_source"] == "LIVE"
    assert tr_data["test_records_used"] == 0

    # 3. Summary
    res_summary = client.get("/api/ml/isolation/summary")
    assert res_summary.status_code == 200
    sum_data = res_summary.json()
    assert sum_data["model_version"] == "test_api_iso_v1"
    assert "score_statistics" in sum_data

    # 4. Results
    res_results = client.get("/api/ml/isolation/results?limit=10")
    assert res_results.status_code == 200
    res_data = res_results.json()
    assert "total" in res_data
    assert "items" in res_data
    assert len(res_data["items"]) <= 10
    if len(res_data["items"]) > 0:
        item = res_data["items"][0]
        assert "event_id" in item
        assert "anomaly_score" in item
        assert item["severity"] == "ANOMALOUS"
