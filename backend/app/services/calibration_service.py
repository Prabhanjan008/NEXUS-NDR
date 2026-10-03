"""
NEXUS-NDR — Phase 9: Baseline & Anomaly Threshold Calibration Service

Builds a transparent, mathematically grounded, and configurable calibration layer
that converts raw Isolation Forest outputs into defensible anomaly decisions.
Operates strictly on verified LIVE network flow observations, computes empirical score
distribution percentiles, conducts alert fatigue analysis across candidate cutoffs,
constructs category baselines across protocols/scopes/ports, and provides
objective contextual explainability.
"""

from dataclasses import dataclass, field
from datetime import datetime
from typing import Dict, List, Tuple, Optional, Any, Union
import os
import json
import uuid
import logging
import joblib
import numpy as np
import pandas as pd
from sqlalchemy.orm import Session

from app.core.database import SessionLocal
from app.models.network_event import NetworkEvent
from app.models.model_config import ModelConfig
from app.models.calibration import CalibrationConfig, CalibrationResult
from app.services.ml_feature_service import ml_feature_service, FEATURE_COLUMNS, FeatureExtractionResult
from app.services.anomaly_service import anomaly_service

logger = logging.getLogger("nexus.calibration_service")


@dataclass
class CalibrationRunConfig:
    """
    Configuration parameters for score threshold calibration.

    Parameters & Rationale:
    - strategy ('quantile' or 'model_derived'):
        - 'quantile': Establishes the cutoff at an empirical percentile of the real LIVE score distribution.
        - 'model_derived': Establishes the cutoff at the Isolation Forest native decision boundary (-model.offset_).
    - percentile (97.0): Default quantile cutoff. Aligns directly with the model's 3.0% contamination rate
        (100 - 3.0 = 97.0%), translating domain prior into an empirical distribution boundary.
    - model_version (None): Version of the trained Isolation Forest to calibrate against (defaults to active model).
    - calibration_version ('calibration_v1'): Identifier for this calibration run artifact.
    - min_scoring_samples (100): Safety floor ensuring sufficient sample density before calibrating.
    - artifacts_dir ('models/artifacts'): Destination for serialized calibration artifacts.
    """
    strategy: str = "quantile"
    percentile: float = 97.0
    model_version: Optional[str] = None
    calibration_version: str = "calibration_v1"
    min_scoring_samples: int = 100
    artifacts_dir: str = "models/artifacts"


class CalibrationService:
    """
    Enterprise baseline and anomaly threshold calibration engine.
    Computes distribution baselines, evaluates alert fatigue across percentiles,
    establishes defensible decision boundaries, and persists versioned calibration results.
    """

    def __init__(self):
        self.active_calibration_version: Optional[str] = None

    def run_calibration(
        self,
        config: Optional[CalibrationRunConfig] = None,
        db: Optional[Session] = None,
    ) -> Dict[str, Any]:
        """
        Executes full Phase 9 threshold calibration:
        1. Validates strict LIVE data isolation (zero TEST records).
        2. Loads active Isolation Forest model artifact.
        3. Computes raw scores and predictions on real LIVE feature matrix.
        4. Calculates comprehensive score distribution baseline (min, max, mean, median, percentiles, IQR).
        5. Computes alert fatigue analysis across candidate percentiles (P90 to P99).
        6. Derives traffic category baselines (by protocol, traffic_scope, destination port).
        7. Establishes the calibrated decision threshold.
        8. Generates objective contextual explainability for flagged observations.
        9. Persists CalibrationConfig and CalibrationResult records with duplicate protection.
        10. Serializes versioned calibration artifact to disk.
        """
        cfg = config or CalibrationRunConfig()
        owns_session = False
        if db is None:
            db = SessionLocal()
            owns_session = True

        try:
            # 1. Audit database counts & resolve active model version
            live_events_count = db.query(NetworkEvent).filter(NetworkEvent.source_type == "LIVE").count()
            test_events_count = db.query(NetworkEvent).filter(NetworkEvent.source_type == "TEST").count()

            target_model_version = cfg.model_version
            if not target_model_version:
                active_cfg = (
                    db.query(ModelConfig)
                    .filter(ModelConfig.is_active == True)
                    .order_by(ModelConfig.trained_at.desc())
                    .first()
                )
                if not active_cfg:
                    raise RuntimeError("No active Isolation Forest model found in database. Train a model first via Phase 8.")
                target_model_version = active_cfg.model_version

            # 2. Load model artifact
            artifact_path = os.path.join(cfg.artifacts_dir, f"isolation_forest_{target_model_version}.joblib")
            if not os.path.exists(artifact_path):
                raise FileNotFoundError(f"Model artifact not found at {artifact_path}. Re-run model training.")

            artifact = joblib.load(artifact_path)
            model = artifact["model"]

            # 3. Extract features strictly from LIVE records
            feat_result: FeatureExtractionResult = ml_feature_service.extract_live_features(
                db=db,
                scaler_type=artifact.get("scaler_type", "robust"),
            )

            # Strict TEST isolation verification
            if feat_result.test_records_used > 0:
                raise RuntimeError(
                    f"CRITICAL TEST DATA LEAKAGE: {feat_result.test_records_used} TEST records detected in calibration pipeline!"
                )

            n_samples = len(feat_result.event_ids)
            if n_samples < cfg.min_scoring_samples:
                raise ValueError(
                    f"INSUFFICIENT SCORING DATA: Found {n_samples} valid LIVE records, "
                    f"minimum required is {cfg.min_scoring_samples}."
                )

            # 4. Generate actual model predictions and continuous scores
            # score_samples returns opposite of anomaly score (lower = more anomalous)
            raw_score_samples = model.score_samples(feat_result.X_scaled)
            decision_function = model.decision_function(feat_result.X_scaled)
            raw_predictions = model.predict(feat_result.X_scaled)  # +1 inlier, -1 outlier

            # Anomaly score formulation: higher score = more unusual
            anomaly_scores = -raw_score_samples

            # 5. Score Distribution Baseline (Requirement 3)
            score_min = float(round(float(np.min(anomaly_scores)), 4))
            score_max = float(round(float(np.max(anomaly_scores)), 4))
            score_mean = float(round(float(np.mean(anomaly_scores)), 4))
            score_std = float(round(float(np.std(anomaly_scores)), 4))

            p25, p50, p75, p90, p95, p97, p98, p99 = [
                float(round(float(v), 4))
                for v in np.percentile(anomaly_scores, [25, 50, 75, 90, 95, 97, 98, 99])
            ]
            iqr = float(round(p75 - p25, 4))

            score_statistics = {
                "count": n_samples,
                "minimum": score_min,
                "maximum": score_max,
                "mean": score_mean,
                "median": p50,
                "std": score_std,
                "p25": p25,
                "p50": p50,
                "p75": p75,
                "p90": p90,
                "p95": p95,
                "p97": p97,
                "p98": p98,
                "p99": p99,
                "iqr": iqr,
            }

            # 6. Alert Fatigue Analysis (Requirement 6)
            alert_fatigue = []
            for pct in [90.0, 95.0, 97.0, 98.0, 99.0]:
                thresh = float(round(float(np.percentile(anomaly_scores, pct)), 4))
                flagged_count = int(np.sum(anomaly_scores >= thresh))
                flagged_pct = float(round((flagged_count / n_samples) * 100.0, 2))
                alert_fatigue.append({
                    "percentile": pct,
                    "threshold_value": thresh,
                    "flagged_count": flagged_count,
                    "flagged_percentage": flagged_pct,
                })

            # 7. Traffic Characteristics Baseline (Requirement 7)
            df_raw = feat_result.X_raw.copy()
            df_raw["anomaly_score"] = anomaly_scores

            proto_map = {v: k for k, v in feat_result.categorical_mappings.get("protocol", {}).items()}
            df_raw["protocol"] = df_raw["protocol_encoded"].map(proto_map).fillna("UNKNOWN")

            scope_map = {v: k for k, v in feat_result.categorical_mappings.get("traffic_scope", {}).items()}
            df_raw["traffic_scope"] = df_raw["traffic_scope_encoded"].map(scope_map).fillna("UNKNOWN")

            category_baselines: Dict[str, Any] = {
                "by_protocol": {},
                "by_traffic_scope": {},
                "by_destination_port": {},
            }

            # Protocol baselines (>= 10 observations)
            for proto, grp in df_raw.groupby("protocol"):
                if len(grp) >= 10:
                    category_baselines["by_protocol"][str(proto)] = {
                        "count": len(grp),
                        "score_mean": float(round(float(grp["anomaly_score"].mean()), 4)),
                        "score_median": float(round(float(grp["anomaly_score"].median()), 4)),
                        "score_std": float(round(float(grp["anomaly_score"].std()), 4)),
                        "p95": float(round(float(np.percentile(grp["anomaly_score"], 95)), 4)),
                    }

            # Scope baselines (>= 10 observations)
            for scope, grp in df_raw.groupby("traffic_scope"):
                if len(grp) >= 10:
                    category_baselines["by_traffic_scope"][str(scope)] = {
                        "count": len(grp),
                        "score_mean": float(round(float(grp["anomaly_score"].mean()), 4)),
                        "score_median": float(round(float(grp["anomaly_score"].median()), 4)),
                        "score_std": float(round(float(grp["anomaly_score"].std()), 4)),
                        "p95": float(round(float(np.percentile(grp["anomaly_score"], 95)), 4)),
                    }

            # Destination port baselines (>= 25 observations)
            for port, grp in df_raw.groupby("destination_port"):
                if len(grp) >= 25:
                    category_baselines["by_destination_port"][str(int(port))] = {
                        "count": len(grp),
                        "score_mean": float(round(float(grp["anomaly_score"].mean()), 4)),
                        "score_median": float(round(float(grp["anomaly_score"].median()), 4)),
                        "score_std": float(round(float(grp["anomaly_score"].std()), 4)),
                        "p95": float(round(float(np.percentile(grp["anomaly_score"], 95)), 4)),
                    }

            # 8. Calibrated Application Threshold Determination (Requirement 4 & 5)
            if cfg.strategy == "model_derived":
                # Isolation Forest native decision boundary where decision_function == 0
                threshold_value = float(round(float(-model.offset_), 4))
                threshold_percentile = float(round(float((np.sum(anomaly_scores < threshold_value) / n_samples) * 100.0), 2))
            else:
                # Quantile strategy
                threshold_percentile = float(cfg.percentile)
                threshold_value = float(round(float(np.percentile(anomaly_scores, threshold_percentile)), 4))

            # Calibrated decision classification
            calibrated_decisions = np.where(anomaly_scores >= threshold_value, "ANOMALOUS", "NORMAL")
            flows_above_threshold = int(np.sum(anomaly_scores >= threshold_value))
            pct_above_threshold = float(round((flows_above_threshold / n_samples) * 100.0, 2))

            # 9. Explainability Computation (Requirement 8)
            raw_matrix = feat_result.X_raw.values
            col_medians = np.median(raw_matrix, axis=0)
            col_iqrs = np.percentile(raw_matrix, 75, axis=0) - np.percentile(raw_matrix, 25, axis=0)
            col_iqrs = np.where(col_iqrs == 0, 1.0, col_iqrs)

            # Fetch network event objects for contextual enrichment
            anomalous_indices = np.where(calibrated_decisions == "ANOMALOUS")[0]
            anomalous_event_ids = [feat_result.event_ids[idx] for idx in anomalous_indices]

            events_map = {
                e.id: e for e in db.query(NetworkEvent).filter(NetworkEvent.id.in_(anomalous_event_ids)).all()
            }

            # 10. Persist CalibrationResult records with duplicate protection (Requirement 9 & 10)
            # Retrieve existing event_ids for this calibration_version
            existing_calibration_event_ids = set(
                row[0] for row in db.query(CalibrationResult.event_id)
                .filter(CalibrationResult.calibration_version == cfg.calibration_version)
                .all()
            )

            calibration_results_to_insert = []
            calibrated_timestamp = datetime.utcnow()

            for idx in anomalous_indices:
                eid = feat_result.event_ids[idx]
                if eid in existing_calibration_event_ids:
                    continue  # Duplicate protection: skip already persisted calibration result

                ev = events_map.get(eid)
                row_raw = raw_matrix[idx]
                z_scores = np.abs(row_raw - col_medians) / col_iqrs
                top_feature_indices = np.argsort(z_scores)[::-1][:3]

                deviation_details = []
                for f_idx in top_feature_indices:
                    f_name = feat_result.feature_columns[f_idx]
                    f_val = float(row_raw[f_idx])
                    f_med = float(col_medians[f_idx])
                    f_dev = float(round(z_scores[f_idx], 2))

                    # Objective, defensible explanation phrasing (Requirement 8 & 14)
                    if f_name == "byte_count":
                        desc = f"high byte volume relative to observed baseline ({f_val:,.0f} bytes vs median {f_med:,.0f} bytes, +{f_dev} IQR)"
                    elif f_name == "packet_count":
                        desc = f"unusual packet volume relative to observed baseline ({f_val:,.0f} packets vs median {f_med:,.0f} packets, +{f_dev} IQR)"
                    elif f_name == "bytes_per_sec":
                        desc = f"elevated transfer rate relative to observed baseline ({f_val:,.1f} B/s vs median {f_med:,.1f} B/s, +{f_dev} IQR)"
                    elif f_name == "packets_per_sec":
                        desc = f"elevated packet frequency relative to observed baseline ({f_val:,.1f} pkt/s vs median {f_med:,.1f} pkt/s, +{f_dev} IQR)"
                    elif f_name == "duration":
                        desc = f"flow duration deviation relative to observed baseline ({f_val:.2f}s vs median {f_med:.2f}s, +{f_dev} IQR)"
                    elif f_name == "destination_port":
                        desc = f"uncommon destination port relative to observed distribution (port {int(f_val)})"
                    else:
                        desc = f"statistical deviation in {f_name} ({f_val} vs median {f_med}, +{f_dev} IQR)"

                    deviation_details.append({
                        "feature": f_name,
                        "value": f_val,
                        "median": f_med,
                        "deviation_iqr": f_dev,
                        "description": desc,
                    })

                contextual_explanation = {
                    "source_ip": ev.source_ip if ev else None,
                    "destination_ip": ev.destination_ip if ev else None,
                    "source_port": ev.source_port if ev else None,
                    "destination_port": ev.destination_port if ev else None,
                    "protocol": ev.protocol if ev else None,
                    "traffic_scope": ev.traffic_scope if ev else None,
                    "packet_count": ev.packet_count if ev else None,
                    "byte_count": ev.byte_count if ev else None,
                    "duration": ev.duration if ev else None,
                    "packets_per_sec": ev.packets_per_sec if ev else None,
                    "bytes_per_sec": ev.bytes_per_sec if ev else None,
                    "anomaly_score": float(round(anomaly_scores[idx], 4)),
                    "threshold_used": threshold_value,
                    "threshold_strategy": cfg.strategy,
                    "model_prediction": int(raw_predictions[idx]),
                    "calibrated_status": "ANOMALOUS",
                    "deviations": deviation_details,
                }

                rec = CalibrationResult(
                    id=str(uuid.uuid4()),
                    event_id=eid,
                    calibration_version=cfg.calibration_version,
                    model_version=target_model_version,
                    anomaly_score=float(round(anomaly_scores[idx], 4)),
                    model_prediction=int(raw_predictions[idx]),
                    calibrated_status="ANOMALOUS",
                    threshold_used=threshold_value,
                    threshold_strategy=cfg.strategy,
                    explanation=contextual_explanation,
                    created_at=calibrated_timestamp,
                )
                calibration_results_to_insert.append(rec)

            # 11. Register/Update CalibrationConfig in database (Requirement 10)
            existing_config = (
                db.query(CalibrationConfig)
                .filter(CalibrationConfig.calibration_version == cfg.calibration_version)
                .first()
            )

            if not existing_config:
                # Set prior calibrations for this model to inactive
                db.query(CalibrationConfig).filter(CalibrationConfig.model_version == target_model_version).update(
                    {CalibrationConfig.is_active: False}
                )
                db.commit()

                config_rec = CalibrationConfig(
                    calibration_version=cfg.calibration_version,
                    model_version=target_model_version,
                    threshold_strategy=cfg.strategy,
                    threshold_value=threshold_value,
                    threshold_percentile=threshold_percentile,
                    scoring_record_count=n_samples,
                    score_statistics=score_statistics,
                    alert_fatigue_analysis=alert_fatigue,
                    category_baselines=category_baselines,
                    calibrated_at=calibrated_timestamp,
                    is_active=True,
                )
                db.add(config_rec)
                db.commit()
            else:
                existing_config.model_version = target_model_version
                existing_config.threshold_strategy = cfg.strategy
                existing_config.threshold_value = threshold_value
                existing_config.threshold_percentile = threshold_percentile
                existing_config.scoring_record_count = n_samples
                existing_config.score_statistics = score_statistics
                existing_config.alert_fatigue_analysis = alert_fatigue
                existing_config.category_baselines = category_baselines
                existing_config.calibrated_at = calibrated_timestamp
                existing_config.is_active = True
                db.commit()

            if calibration_results_to_insert:
                db.bulk_save_objects(calibration_results_to_insert)
                db.commit()
                logger.info(
                    f"[CALIBRATION] Persisted {len(calibration_results_to_insert)} calibrated anomaly records "
                    f"for version {cfg.calibration_version}."
                )

            # 12. Model Artifact Persistence (Requirement 10)
            os.makedirs(cfg.artifacts_dir, exist_ok=True)
            calib_artifact_path = os.path.join(cfg.artifacts_dir, f"calibration_{cfg.calibration_version}.joblib")
            calib_payload = {
                "calibration_version": cfg.calibration_version,
                "model_version": target_model_version,
                "threshold_strategy": cfg.strategy,
                "threshold_value": threshold_value,
                "threshold_percentile": threshold_percentile,
                "scoring_record_count": n_samples,
                "calibrated_at": calibrated_timestamp.isoformat(),
                "score_statistics": score_statistics,
                "alert_fatigue_analysis": alert_fatigue,
                "category_baselines": category_baselines,
                "flows_above_threshold": flows_above_threshold,
                "percentage_above_threshold": pct_above_threshold,
            }
            joblib.dump(calib_payload, calib_artifact_path)
            self.active_calibration_version = cfg.calibration_version

            # Return complete verified output
            return {
                "status": "COMPLETE",
                "calibration_version": cfg.calibration_version,
                "model_version": target_model_version,
                "training_source": "LIVE",
                "live_observations": n_samples,
                "test_records_used": 0,
                "score_statistics": score_statistics,
                "selected_strategy": cfg.strategy,
                "selected_threshold": threshold_value,
                "threshold_percentile": threshold_percentile,
                "flows_above_threshold": flows_above_threshold,
                "percentage_above_threshold": pct_above_threshold,
                "alert_fatigue_analysis": alert_fatigue,
                "category_baselines": category_baselines,
                "anomalies_stored_in_db": len(calibration_results_to_insert),
                "artifact_path": calib_artifact_path,
                "calibrated_at": calibrated_timestamp.isoformat(),
            }
        finally:
            if owns_session:
                db.close()

    def get_calibration_status(self, db: Optional[Session] = None) -> Dict[str, Any]:
        """Returns the current operational status of the active calibration layer."""
        owns_session = False
        if db is None:
            db = SessionLocal()
            owns_session = True

        try:
            active_cfg = (
                db.query(CalibrationConfig)
                .filter(CalibrationConfig.is_active == True)
                .order_by(CalibrationConfig.calibrated_at.desc())
                .first()
            )

            if not active_cfg:
                return {
                    "is_calibrated": False,
                    "status": "STANDBY",
                    "calibration_version": None,
                    "model_version": None,
                    "detail": "No active calibration configuration has been executed yet.",
                }

            total_flagged = (
                db.query(CalibrationResult)
                .filter(CalibrationResult.calibration_version == active_cfg.calibration_version)
                .count()
            )

            return {
                "is_calibrated": True,
                "status": "ACTIVE",
                "calibration_version": active_cfg.calibration_version,
                "model_version": active_cfg.model_version,
                "threshold_strategy": active_cfg.threshold_strategy,
                "threshold_value": active_cfg.threshold_value,
                "threshold_percentile": active_cfg.threshold_percentile,
                "scoring_record_count": active_cfg.scoring_record_count,
                "total_flagged_observations": total_flagged,
                "calibrated_at": active_cfg.calibrated_at.isoformat(),
            }
        finally:
            if owns_session:
                db.close()

    def get_calibration_summary(
        self,
        calibration_version: Optional[str] = None,
        db: Optional[Session] = None,
    ) -> Dict[str, Any]:
        """Provides full score statistics, alert fatigue analysis, and threshold metadata."""
        owns_session = False
        if db is None:
            db = SessionLocal()
            owns_session = True

        try:
            query = db.query(CalibrationConfig)
            if calibration_version:
                cfg = query.filter(CalibrationConfig.calibration_version == calibration_version).first()
            else:
                cfg = query.filter(CalibrationConfig.is_active == True).order_by(CalibrationConfig.calibrated_at.desc()).first()

            if not cfg:
                return {
                    "is_calibrated": False,
                    "detail": "Calibration configuration not found.",
                }

            total_flagged = (
                db.query(CalibrationResult)
                .filter(CalibrationResult.calibration_version == cfg.calibration_version)
                .count()
            )

            return {
                "is_calibrated": True,
                "calibration_version": cfg.calibration_version,
                "model_version": cfg.model_version,
                "threshold_strategy": cfg.threshold_strategy,
                "threshold_value": cfg.threshold_value,
                "threshold_percentile": cfg.threshold_percentile,
                "scoring_record_count": cfg.scoring_record_count,
                "total_flagged_observations": total_flagged,
                "score_statistics": cfg.score_statistics,
                "alert_fatigue_analysis": cfg.alert_fatigue_analysis,
                "category_baselines": cfg.category_baselines,
                "calibrated_at": cfg.calibrated_at.isoformat(),
            }
        finally:
            if owns_session:
                db.close()

    def get_score_distribution(
        self,
        calibration_version: Optional[str] = None,
        db: Optional[Session] = None,
    ) -> Dict[str, Any]:
        """Returns the distribution percentiles and baseline statistics for the calibration run."""
        summary = self.get_calibration_summary(calibration_version=calibration_version, db=db)
        if not summary.get("is_calibrated"):
            return summary

        return {
            "calibration_version": summary["calibration_version"],
            "model_version": summary["model_version"],
            "scoring_record_count": summary["scoring_record_count"],
            "score_statistics": summary["score_statistics"],
            "category_baselines": summary["category_baselines"],
        }

    def get_threshold_analysis(
        self,
        calibration_version: Optional[str] = None,
        db: Optional[Session] = None,
    ) -> Dict[str, Any]:
        """Returns the alert fatigue analysis and candidate thresholds evaluated."""
        summary = self.get_calibration_summary(calibration_version=calibration_version, db=db)
        if not summary.get("is_calibrated"):
            return summary

        return {
            "calibration_version": summary["calibration_version"],
            "model_version": summary["model_version"],
            "selected_strategy": summary["threshold_strategy"],
            "selected_threshold": summary["threshold_value"],
            "selected_percentile": summary["threshold_percentile"],
            "alert_fatigue_analysis": summary["alert_fatigue_analysis"],
        }

    def get_calibrated_results(
        self,
        calibration_version: Optional[str] = None,
        status_filter: Optional[str] = None,
        limit: int = 50,
        offset: int = 0,
        db: Optional[Session] = None,
    ) -> Dict[str, Any]:
        """Returns paginated calibrated anomaly results stored in the database."""
        owns_session = False
        if db is None:
            db = SessionLocal()
            owns_session = True

        try:
            query = db.query(CalibrationResult)
            if calibration_version:
                query = query.filter(CalibrationResult.calibration_version == calibration_version)
            else:
                active_cfg = (
                    db.query(CalibrationConfig)
                    .filter(CalibrationConfig.is_active == True)
                    .order_by(CalibrationConfig.calibrated_at.desc())
                    .first()
                )
                if active_cfg:
                    query = query.filter(CalibrationResult.calibration_version == active_cfg.calibration_version)

            if status_filter:
                query = query.filter(CalibrationResult.calibrated_status == status_filter.upper())

            total_count = query.count()
            results = (
                query.order_by(CalibrationResult.anomaly_score.desc(), CalibrationResult.created_at.desc())
                .offset(offset)
                .limit(limit)
                .all()
            )

            items = []
            for r in results:
                items.append({
                    "id": r.id,
                    "event_id": r.event_id,
                    "calibration_version": r.calibration_version,
                    "model_version": r.model_version,
                    "anomaly_score": r.anomaly_score,
                    "model_prediction": r.model_prediction,
                    "calibrated_status": r.calibrated_status,
                    "threshold_used": r.threshold_used,
                    "threshold_strategy": r.threshold_strategy,
                    "explanation": r.explanation,
                    "created_at": r.created_at.isoformat() if r.created_at else None,
                })

            return {
                "total": total_count,
                "limit": limit,
                "offset": offset,
                "items": items,
            }
        finally:
            if owns_session:
                db.close()


# Singleton instance
calibration_service = CalibrationService()
