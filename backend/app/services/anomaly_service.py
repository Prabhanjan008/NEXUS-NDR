"""
NEXUS-NDR — Phase 8: Real Isolation Forest Anomaly Detection Service

Trains and manages the unsupervised Isolation Forest model using strictly verified LIVE
network flow records from the Phase 7 ML feature extraction pipeline.
Operates on the scaled 9-feature matrix, persists versioned model artifacts,
records model configurations in the database, and stores detected anomalous observations
with complete event ID mapping and duplicate protection.
"""

from dataclasses import dataclass, field
from datetime import datetime
from typing import Dict, List, Tuple, Optional, Any, Union
import os
import uuid
import logging
import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sqlalchemy.orm import Session

from app.core.database import SessionLocal
from app.models.network_event import NetworkEvent
from app.models.anomaly import Anomaly
from app.models.model_config import ModelConfig
from app.services.ml_feature_service import ml_feature_service, FEATURE_COLUMNS, FeatureExtractionResult

logger = logging.getLogger("nexus.anomaly_service")


@dataclass
class IsolationForestConfig:
    """
    Configuration parameters for Isolation Forest model training.
    
    Parameters & Design Rationale:
    - contamination (0.03): Expected proportion of outliers in normal network traffic (3%).
      Network anomalies are rare events; 3% provides sensitive outlier boundary separation.
    - n_estimators (100): Number of isolation trees in the ensemble. 100 trees provide
      ensemble convergence and stable path-length estimates without prohibitive computational overhead.
    - max_samples ('auto'): Number of samples drawn to train each tree (min(256, n_samples) per Liu et al.).
      Subsampling avoids masking and swamping effects in dense clusters.
    - random_state (42): Deterministic random seed guaranteeing 100% repeatable tree partition splits.
    - min_training_samples (100): Safety floor ensuring sufficient sample density before training.
    - scaler_type ('robust'): Outlier-resilient scaling using median and IQR.
    """
    contamination: float = 0.03
    n_estimators: int = 100
    max_samples: Union[int, float, str] = "auto"
    random_state: int = 42
    min_training_samples: int = 100
    model_version: str = "iso_forest_v1"
    scaler_type: str = "robust"
    artifacts_dir: str = "models/artifacts"


class AnomalyDetectionService:
    """
    Production-grade Isolation Forest anomaly detection engine.
    Integrates directly with Phase 7 MLFeatureService, enforces strict TEST data isolation,
    maps model predictions directly to original NetworkEvent IDs, and saves versioned model artifacts.
    """

    def __init__(self):
        self.active_model_version: Optional[str] = None
        self.active_artifact_path: Optional[str] = None
        self._cached_artifact: Optional[Dict[str, Any]] = None

    def train_isolation_forest(
        self,
        config: Optional[IsolationForestConfig] = None,
        db: Optional[Session] = None,
    ) -> Dict[str, Any]:
        """
        Executes full Phase 8 model training:
        1. Audits database counts (Total, LIVE, TEST).
        2. Ingests scaled feature matrix strictly from LIVE network events via Phase 7 pipeline.
        3. Validates sample size against min_training_samples.
        4. Trains sklearn IsolationForest with deterministic parameters.
        5. Computes predictions and calibrated anomaly scores.
        6. Maps results to NetworkEvent IDs and stores anomalous records with duplicate protection.
        7. Persists model artifact and registers ModelConfig in the database.
        """
        cfg = config or IsolationForestConfig()
        owns_session = False
        if db is None:
            db = SessionLocal()
            owns_session = True

        try:
            # 1. Audit database counts
            total_events = db.query(NetworkEvent).count()
            live_events_count = db.query(NetworkEvent).filter(NetworkEvent.source_type == "LIVE").count()
            test_events_count = db.query(NetworkEvent).filter(NetworkEvent.source_type == "TEST").count()

            # 2. Extract features strictly from LIVE records
            feat_result: FeatureExtractionResult = ml_feature_service.extract_live_features(
                db=db,
                scaler_type=cfg.scaler_type,
            )

            # Strict TEST isolation verification
            if feat_result.test_records_used > 0:
                raise RuntimeError(
                    f"CRITICAL TEST DATA LEAKAGE: {feat_result.test_records_used} TEST records detected in ML pipeline!"
                )

            n_samples = len(feat_result.event_ids)

            # 3. Training validation (Requirement 5)
            if n_samples < cfg.min_training_samples:
                raise ValueError(
                    f"INSUFFICIENT TRAINING DATA: Found {n_samples} valid LIVE records, "
                    f"but minimum required is {cfg.min_training_samples}. Aborting training."
                )

            logger.info(
                f"[ISOLATION FOREST] Training on {n_samples} LIVE samples (0 TEST records). "
                f"Estimators: {cfg.n_estimators}, Contamination: {cfg.contamination}, Random state: {cfg.random_state}"
            )

            # 4. Train IsolationForest model
            model = IsolationForest(
                n_estimators=cfg.n_estimators,
                contamination=cfg.contamination,
                max_samples=cfg.max_samples,
                random_state=cfg.random_state,
                n_jobs=-1,
            )
            model.fit(feat_result.X_scaled)

            # 5. Model scoring & predictions
            # predict: 1 for inlier (normal), -1 for outlier (anomalous)
            raw_predictions = model.predict(feat_result.X_scaled)
            # score_samples: returns -s(x) where s(x) in [0, 1] is the standard Liu et al. anomaly score
            raw_score_samples = model.score_samples(feat_result.X_scaled)
            decision_function = model.decision_function(feat_result.X_scaled)

            # Standard anomaly score s(x) in [0, 1], where values > 0.5 are anomalous
            anomaly_scores = -raw_score_samples

            normal_mask = (raw_predictions == 1)
            anomaly_mask = (raw_predictions == -1)

            normal_count = int(np.sum(normal_mask))
            anomaly_count = int(np.sum(anomaly_mask))
            anomaly_pct = round((anomaly_count / n_samples) * 100.0, 2)

            score_min = float(round(anomaly_scores.min(), 4))
            score_max = float(round(anomaly_scores.max(), 4))
            score_mean = float(round(anomaly_scores.mean(), 4))
            score_median = float(round(np.median(anomaly_scores), 4))
            score_std = float(round(anomaly_scores.std(), 4))

            # 6. Compute distribution medians and IQRs for explainability
            raw_values = feat_result.X_raw.values
            col_medians = np.median(raw_values, axis=0)
            col_iqrs = np.percentile(raw_values, 75, axis=0) - np.percentile(raw_values, 25, axis=0)
            col_iqrs = np.where(col_iqrs == 0, 1.0, col_iqrs)  # Prevent division by zero

            # 7. Persist anomalous records to database with duplicate protection
            # Retrieve existing anomaly records for this model_version to avoid duplicates
            existing_event_ids = set(
                row[0] for row in db.query(Anomaly.event_id)
                .filter(Anomaly.model_version == cfg.model_version)
                .all()
            )

            # Fetch NetworkEvent rows for anomalous instances
            anomalous_indices = np.where(anomaly_mask)[0]
            anomalous_event_ids = [feat_result.event_ids[idx] for idx in anomalous_indices]

            events_map = {
                e.id: e for e in db.query(NetworkEvent).filter(NetworkEvent.id.in_(anomalous_event_ids)).all()
            }

            anomalies_to_insert = []
            for idx in anomalous_indices:
                eid = feat_result.event_ids[idx]
                if eid in existing_event_ids:
                    continue  # Duplicate protection: skip already persisted anomaly

                ev = events_map.get(eid)
                if not ev:
                    continue

                # Identify top deviation factors
                row_raw = raw_values[idx]
                z_scores = np.abs(row_raw - col_medians) / col_iqrs
                top_feature_indices = np.argsort(z_scores)[::-1][:3]
                deviation_factors = [
                    {
                        "feature": feat_result.feature_columns[f_idx],
                        "value": float(row_raw[f_idx]),
                        "median": float(col_medians[f_idx]),
                        "deviation_magnitude": float(round(z_scores[f_idx], 2)),
                    }
                    for f_idx in top_feature_indices
                ]

                features_snapshot = {
                    col: float(row_raw[c_idx]) for c_idx, col in enumerate(feat_result.feature_columns)
                }

                anomaly_rec = Anomaly(
                    id=str(uuid.uuid4()),
                    event_id=eid,
                    device_id=ev.source_device_id,
                    timestamp=ev.timestamp,
                    anomaly_score=float(round(anomaly_scores[idx], 4)),
                    severity="ANOMALOUS",  # Objective statistical descriptor (Requirement 14)
                    model_version=cfg.model_version,
                    features_snapshot=features_snapshot,
                    deviation_factors={
                        "status": "ANOMALOUS",
                        "anomaly_score": float(round(anomaly_scores[idx], 4)),
                        "decision_function": float(round(decision_function[idx], 4)),
                        "top_deviations": deviation_factors,
                    },
                )
                anomalies_to_insert.append(anomaly_rec)

            if anomalies_to_insert:
                db.bulk_save_objects(anomalies_to_insert)
                db.commit()
                logger.info(
                    f"[ISOLATION FOREST] Persisted {len(anomalies_to_insert)} new anomaly records "
                    f"for model {cfg.model_version}."
                )

            # 8. Register ModelConfig metadata in database
            existing_config = (
                db.query(ModelConfig)
                .filter(ModelConfig.model_version == cfg.model_version)
                .first()
            )
            trained_timestamp = datetime.utcnow()
            if not existing_config:
                # Set previous active models to inactive
                db.query(ModelConfig).update({ModelConfig.is_active: False})
                db.commit()

                model_config_rec = ModelConfig(
                    model_name="NEXUS_ISOLATION_FOREST",
                    model_version=cfg.model_version,
                    algorithm="IsolationForest",
                    contamination_rate=cfg.contamination,
                    sensitivity_threshold=0.5,
                    trained_at=trained_timestamp,
                    training_sample_count=n_samples,
                    feature_list=feat_result.feature_columns,
                    is_active=True,
                )
                db.add(model_config_rec)
                db.commit()
            else:
                existing_config.trained_at = trained_timestamp
                existing_config.training_sample_count = n_samples
                existing_config.is_active = True
                db.commit()

            # 9. Model Persistence: Save versioned artifact to disk (Requirement 10)
            os.makedirs(cfg.artifacts_dir, exist_ok=True)
            artifact_filename = f"isolation_forest_{cfg.model_version}.joblib"
            artifact_path = os.path.join(cfg.artifacts_dir, artifact_filename)

            artifact_payload = {
                "model": model,
                "model_version": cfg.model_version,
                "algorithm": "IsolationForest",
                "training_timestamp": trained_timestamp.isoformat(),
                "training_record_count": n_samples,
                "feature_columns": feat_result.feature_columns,
                "categorical_mappings": feat_result.categorical_mappings,
                "scaler": getattr(feat_result, "scaler", None),
                "scaler_type": cfg.scaler_type,
                "configuration": {
                    "n_estimators": cfg.n_estimators,
                    "contamination": cfg.contamination,
                    "max_samples": cfg.max_samples,
                    "random_state": cfg.random_state,
                    "min_training_samples": cfg.min_training_samples,
                },
                "score_statistics": {
                    "minimum": score_min,
                    "maximum": score_max,
                    "mean": score_mean,
                    "median": score_median,
                    "std": score_std,
                },
                "normal_count": normal_count,
                "anomaly_count": anomaly_count,
                "anomaly_percentage": anomaly_pct,
            }
            joblib.dump(artifact_payload, artifact_path)
            logger.info(f"[ISOLATION FOREST] Persisted model artifact to: {artifact_path}")

            self.active_model_version = cfg.model_version
            self.active_artifact_path = artifact_path
            self._cached_artifact = artifact_payload

            # 10. Compile verified operational result
            return {
                "status": "COMPLETE",
                "model_version": cfg.model_version,
                "training_source": "LIVE",
                "total_database_events": total_events,
                "database_live_events": live_events_count,
                "database_test_events": test_events_count,
                "events_used_for_training": n_samples,
                "test_records_used": 0,
                "feature_count": len(feat_result.feature_columns),
                "feature_columns": feat_result.feature_columns,
                "model_name": "IsolationForest",
                "n_estimators": cfg.n_estimators,
                "contamination": cfg.contamination,
                "random_state": cfg.random_state,
                "normal_count": normal_count,
                "anomaly_count": anomaly_count,
                "anomaly_percentage": anomaly_pct,
                "score_minimum": score_min,
                "score_maximum": score_max,
                "score_mean": score_mean,
                "score_median": score_median,
                "score_std": score_std,
                "artifact_path": artifact_path,
                "anomalies_stored_in_db": len(anomalies_to_insert),
                "trained_at": trained_timestamp.isoformat(),
            }

        finally:
            if owns_session:
                db.close()

    def get_model_status(self, db: Optional[Session] = None) -> Dict[str, Any]:
        """Returns the current operational status of the active Isolation Forest model."""
        owns_session = False
        if db is None:
            db = SessionLocal()
            owns_session = True

        try:
            active_config = (
                db.query(ModelConfig)
                .filter(ModelConfig.is_active == True)
                .order_by(ModelConfig.trained_at.desc())
                .first()
            )

            if not active_config:
                return {
                    "is_trained": False,
                    "model_version": None,
                    "algorithm": "IsolationForest",
                    "status": "STANDBY",
                    "detail": "No active Isolation Forest model has been trained yet.",
                }

            total_anomalies = (
                db.query(Anomaly)
                .filter(Anomaly.model_version == active_config.model_version)
                .count()
            )

            artifact_path = os.path.join("models", "artifacts", f"isolation_forest_{active_config.model_version}.joblib")

            return {
                "is_trained": True,
                "status": "ACTIVE",
                "model_name": active_config.model_name,
                "model_version": active_config.model_version,
                "algorithm": active_config.algorithm,
                "contamination_rate": active_config.contamination_rate,
                "training_sample_count": active_config.training_sample_count,
                "trained_at": active_config.trained_at.isoformat(),
                "feature_list": active_config.feature_list,
                "total_anomalies_detected": total_anomalies,
                "artifact_exists": os.path.exists(artifact_path),
                "artifact_path": artifact_path,
            }
        finally:
            if owns_session:
                db.close()

    def get_model_summary(self, db: Optional[Session] = None) -> Dict[str, Any]:
        """Provides high-level performance and score distribution summary of the active model."""
        status = self.get_model_status(db=db)
        if not status["is_trained"]:
            return status

        # Load cached or persisted artifact
        artifact = self.load_model_artifact(status.get("artifact_path"))
        if not artifact:
            return status

        return {
            "model_version": artifact["model_version"],
            "algorithm": artifact["algorithm"],
            "training_source": "LIVE",
            "training_sample_count": artifact["training_record_count"],
            "configuration": artifact["configuration"],
            "normal_flows": artifact["normal_count"],
            "anomalous_flows": artifact["anomaly_count"],
            "anomaly_percentage": artifact["anomaly_percentage"],
            "score_statistics": artifact["score_statistics"],
            "feature_columns": artifact["feature_columns"],
            "categorical_mappings": artifact["categorical_mappings"],
            "artifact_path": status["artifact_path"],
            "trained_at": artifact["training_timestamp"],
        }

    def get_anomaly_results(
        self,
        db: Optional[Session] = None,
        model_version: Optional[str] = None,
        limit: int = 50,
        offset: int = 0,
    ) -> Dict[str, Any]:
        """Returns paginated anomaly detection results stored in the database."""
        owns_session = False
        if db is None:
            db = SessionLocal()
            owns_session = True

        try:
            query = db.query(Anomaly)
            if model_version:
                query = query.filter(Anomaly.model_version == model_version)
            else:
                # Default to latest active model version
                active_cfg = (
                    db.query(ModelConfig)
                    .filter(ModelConfig.is_active == True)
                    .order_by(ModelConfig.trained_at.desc())
                    .first()
                )
                if active_cfg:
                    query = query.filter(Anomaly.model_version == active_cfg.model_version)

            total_count = query.count()
            anomalies = (
                query.order_by(Anomaly.anomaly_score.desc(), Anomaly.timestamp.desc())
                .offset(offset)
                .limit(limit)
                .all()
            )

            items = []
            for a in anomalies:
                items.append({
                    "id": a.id,
                    "event_id": a.event_id,
                    "device_id": a.device_id,
                    "timestamp": a.timestamp.isoformat() if a.timestamp else None,
                    "anomaly_score": a.anomaly_score,
                    "severity": a.severity,
                    "model_version": a.model_version,
                    "features_snapshot": a.features_snapshot,
                    "deviation_factors": a.deviation_factors,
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

    def load_model_artifact(self, artifact_path: Optional[str] = None) -> Optional[Dict[str, Any]]:
        """Loads and caches the versioned model artifact from disk."""
        path = artifact_path or self.active_artifact_path
        if not path or not os.path.exists(path):
            return None
        if self._cached_artifact and self._cached_artifact.get("artifact_path") == path:
            return self._cached_artifact
        try:
            artifact = joblib.load(path)
            self._cached_artifact = artifact
            return artifact
        except Exception as e:
            logger.error(f"[ISOLATION FOREST] Error loading model artifact from {path}: {e}")
            return None


# Singleton instance
anomaly_service = AnomalyDetectionService()
