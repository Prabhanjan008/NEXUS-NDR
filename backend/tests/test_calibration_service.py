import os
import numpy as np
import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.core.database import SessionLocal
from app.models.network_event import NetworkEvent
from app.models.calibration import CalibrationConfig, CalibrationResult
from app.services.calibration_service import (
    CalibrationService,
    CalibrationRunConfig,
    calibration_service,
)
from app.services.anomaly_service import anomaly_service

client = TestClient(app)


def test_live_only_calibration_and_test_exclusion():
    """Verify calibration operates strictly on LIVE records and excludes TEST records."""
    db = SessionLocal()
    try:
        live_count = db.query(NetworkEvent).filter(NetworkEvent.source_type == "LIVE").count()
        test_count = db.query(NetworkEvent).filter(NetworkEvent.source_type == "TEST").count()
        assert live_count > 100
        assert test_count > 0

        calib_ver = "test_calib_live_only"
        # Idempotency cleanup
        db.query(CalibrationResult).filter(CalibrationResult.calibration_version == calib_ver).delete()
        db.query(CalibrationConfig).filter(CalibrationConfig.calibration_version == calib_ver).delete()
        db.commit()

        cfg = CalibrationRunConfig(
            strategy="quantile",
            percentile=97.0,
            calibration_version=calib_ver,
        )

        res = calibration_service.run_calibration(config=cfg, db=db)
        assert res["status"] == "COMPLETE"
        assert res["training_source"] == "LIVE"
        assert res["test_records_used"] == 0
        assert res["live_observations"] <= live_count

        # Ensure all calibrated results map to valid LIVE events
        results = db.query(CalibrationResult).filter(CalibrationResult.calibration_version == calib_ver).all()
        for r in results:
            ev = db.query(NetworkEvent).filter(NetworkEvent.id == r.event_id).first()
            assert ev is not None, f"CalibrationResult {r.id} must link to a valid NetworkEvent"
            assert ev.source_type == "LIVE", f"Leaked non-LIVE event into calibration: {ev.source_type}"
    finally:
        db.close()


def test_score_ordering_semantics():
    """Verify higher anomaly score consistently corresponds to more unusual / outlier flows."""
    calib_ver = "test_calib_ordering"
    db = SessionLocal()
    try:
        db.query(CalibrationResult).filter(CalibrationResult.calibration_version == calib_ver).delete()
        db.query(CalibrationConfig).filter(CalibrationConfig.calibration_version == calib_ver).delete()
        db.commit()

        cfg = CalibrationRunConfig(
            strategy="model_derived",
            calibration_version=calib_ver,
        )
        res = calibration_service.run_calibration(config=cfg, db=db)

        # In model_derived, threshold is -model.offset_
        threshold = res["selected_threshold"]

        # Examine flagged flows vs non-flagged flows
        flagged = db.query(CalibrationResult).filter(CalibrationResult.calibration_version == calib_ver).all()
        for f in flagged:
            assert f.anomaly_score >= threshold, f"Flagged flow score {f.anomaly_score} must be >= threshold {threshold}"
            assert f.calibrated_status == "ANOMALOUS"

        st = res["score_statistics"]
        assert st["minimum"] <= st["p25"] <= st["median"] <= st["p75"] <= st["p95"] <= st["p99"] <= st["maximum"]
    finally:
        db.close()


def test_percentile_and_threshold_calculations():
    """Verify percentile calculation math and alert fatigue report."""
    db = SessionLocal()
    try:
        calib_ver = "test_calib_percentiles"
        db.query(CalibrationResult).filter(CalibrationResult.calibration_version == calib_ver).delete()
        db.query(CalibrationConfig).filter(CalibrationConfig.calibration_version == calib_ver).delete()
        db.commit()

        cfg = CalibrationRunConfig(
            strategy="quantile",
            percentile=95.0,
            calibration_version=calib_ver,
        )
        res = calibration_service.run_calibration(config=cfg, db=db)

        st = res["score_statistics"]
        assert "iqr" in st
        assert st["iqr"] == round(st["p75"] - st["p25"], 4)
        assert res["selected_threshold"] == st["p95"]

        # Alert fatigue analysis validation
        afa = res["alert_fatigue_analysis"]
        assert len(afa) == 5
        percentiles = [item["percentile"] for item in afa]
        assert percentiles == [90.0, 95.0, 97.0, 98.0, 99.0]

        # Monotonic decrease in flagged count as threshold percentile increases
        flagged_counts = [item["flagged_count"] for item in afa]
        for i in range(len(flagged_counts) - 1):
            assert flagged_counts[i] >= flagged_counts[i + 1]
    finally:
        db.close()


def test_model_derived_decision_threshold():
    """Verify model_derived strategy uses native Isolation Forest decision boundary."""
    db = SessionLocal()
    try:
        calib_ver = "test_calib_model_derived"
        db.query(CalibrationResult).filter(CalibrationResult.calibration_version == calib_ver).delete()
        db.query(CalibrationConfig).filter(CalibrationConfig.calibration_version == calib_ver).delete()
        db.commit()

        cfg = CalibrationRunConfig(
            strategy="model_derived",
            calibration_version=calib_ver,
        )
        res = calibration_service.run_calibration(config=cfg, db=db)
        assert res["selected_strategy"] == "model_derived"
        assert res["selected_threshold"] > 0.5
        assert res["flows_above_threshold"] > 0
    finally:
        db.close()


def test_traffic_category_baselines():
    """Verify category baseline metrics are computed for observed protocols and scopes."""
    calib_ver = "test_calib_categories"
    cfg = CalibrationRunConfig(
        strategy="quantile",
        percentile=97.0,
        calibration_version=calib_ver,
    )
    res = calibration_service.run_calibration(config=cfg)

    cats = res["category_baselines"]
    assert "by_protocol" in cats
    assert "by_traffic_scope" in cats
    assert "by_destination_port" in cats

    # Check TCP baseline
    if "TCP" in cats["by_protocol"]:
        tcp_base = cats["by_protocol"]["TCP"]
        assert tcp_base["count"] > 100
        assert tcp_base["score_mean"] > 0

    # Check scopes
    assert "INTERNAL" in cats["by_traffic_scope"]
    assert "EXTERNAL" in cats["by_traffic_scope"]


def test_raw_score_preservation_and_explainability():
    """Verify that raw model score is preserved unchanged and objective explainability is stored."""
    db = SessionLocal()
    try:
        calib_ver = "test_calib_preservation"
        db.query(CalibrationResult).filter(CalibrationResult.calibration_version == calib_ver).delete()
        db.query(CalibrationConfig).filter(CalibrationConfig.calibration_version == calib_ver).delete()
        db.commit()

        cfg = CalibrationRunConfig(
            strategy="quantile",
            percentile=98.0,
            calibration_version=calib_ver,
        )
        res = calibration_service.run_calibration(config=cfg, db=db)

        results = db.query(CalibrationResult).filter(CalibrationResult.calibration_version == calib_ver).all()
        for r in results:
            # Preserved raw model score
            assert r.anomaly_score >= res["selected_threshold"]
            assert r.model_prediction in (1, -1)
            assert r.threshold_used == res["selected_threshold"]
            assert r.threshold_strategy == "quantile"

            # Explainability
            assert r.explanation is not None
            assert "deviations" in r.explanation
            for d in r.explanation["deviations"]:
                assert "feature" in d
                assert "deviation_iqr" in d
                assert "description" in d
                # Ensure no forbidden terms
                desc_lower = d["description"].lower()
                assert "malware" not in desc_lower
                assert "attack" not in desc_lower
                assert "hacker" not in desc_lower
    finally:
        db.close()


def test_calibration_versioning_and_duplicate_protection():
    """Verify calibration versioning and duplicate protection on repeated runs."""
    db = SessionLocal()
    try:
        calib_ver = "test_calib_dup_version"
        db.query(CalibrationResult).filter(CalibrationResult.calibration_version == calib_ver).delete()
        db.query(CalibrationConfig).filter(CalibrationConfig.calibration_version == calib_ver).delete()
        db.commit()

        cfg = CalibrationRunConfig(
            strategy="quantile",
            percentile=97.0,
            calibration_version=calib_ver,
        )

        # Run 1
        res1 = calibration_service.run_calibration(config=cfg, db=db)
        count1 = db.query(CalibrationResult).filter(CalibrationResult.calibration_version == calib_ver).count()
        assert count1 == res1["flows_above_threshold"]
        assert res1["anomalies_stored_in_db"] == count1

        # Run 2 with same version
        res2 = calibration_service.run_calibration(config=cfg, db=db)
        count2 = db.query(CalibrationResult).filter(CalibrationResult.calibration_version == calib_ver).count()
        # Count remains unchanged, 0 duplicates
        assert count2 == count1
        assert res2["anomalies_stored_in_db"] == 0
    finally:
        db.close()


def test_api_calibration_endpoints():
    """Verify FastAPI calibration API endpoints."""
    # 1. Status
    res_st = client.get("/api/ml/calibration/status")
    assert res_st.status_code == 200

    # 2. Run calibration via API
    run_payload = {
        "strategy": "quantile",
        "percentile": 97.0,
        "calibration_version": "test_api_calib_v1",
        "min_scoring_samples": 100,
    }
    res_run = client.post("/api/ml/calibration/run", json=run_payload)
    assert res_run.status_code == 200
    d_run = res_run.json()
    assert d_run["status"] == "COMPLETE"
    assert d_run["calibration_version"] == "test_api_calib_v1"
    assert d_run["selected_threshold"] > 0

    # 3. Summary
    res_sum = client.get("/api/ml/calibration/summary?calibration_version=test_api_calib_v1")
    assert res_sum.status_code == 200
    d_sum = res_sum.json()
    assert d_sum["is_calibrated"] is True
    assert "score_statistics" in d_sum

    # 4. Distribution
    res_dist = client.get("/api/ml/calibration/distribution?calibration_version=test_api_calib_v1")
    assert res_dist.status_code == 200
    d_dist = res_dist.json()
    assert "score_statistics" in d_dist
    assert "category_baselines" in d_dist

    # 5. Thresholds
    res_thresh = client.get("/api/ml/calibration/thresholds?calibration_version=test_api_calib_v1")
    assert res_thresh.status_code == 200
    d_thresh = res_thresh.json()
    assert "alert_fatigue_analysis" in d_thresh

    # 6. Results
    res_res = client.get("/api/ml/calibration/results?calibration_version=test_api_calib_v1&limit=5")
    assert res_res.status_code == 200
    d_res = res_res.json()
    assert "total" in d_res
    assert "items" in d_res
    if len(d_res["items"]) > 0:
        item = d_res["items"][0]
        assert "anomaly_score" in item
        assert "threshold_used" in item
        assert "explanation" in item
