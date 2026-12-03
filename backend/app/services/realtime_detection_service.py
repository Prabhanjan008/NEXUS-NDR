"""
NEXUS-NDR — Phase 10: Real-Time Live Anomaly Detection Service

Processes real LIVE network flow records continuously as they are captured by Scapy
and finalized by the 5-tuple flow aggregator. Loads the existing trained Isolation Forest
artifact (iso_forest_v1) and calibrated threshold configuration (calibration_v1) without
retraining the model. Strictly enforces LIVE-only processing (TEST data is completely excluded),
computes real mathematical anomaly scores s(x) = -score_samples(X), applies the persisted
calibrated threshold (0.6176), generates objective NORMAL/ANOMALOUS decisions, persists
results with duplicate protection, and maintains full 1:1 NetworkEvent mapping.
"""

from dataclasses import dataclass, field
from datetime import datetime
from typing import Dict, List, Tuple, Optional, Any, Union
import os
import sys
import uuid
import logging
import threading
from collections import deque
import joblib
import numpy as np
import pandas as pd
from sqlalchemy.orm import Session

from app.core.database import SessionLocal
from app.models.network_event import NetworkEvent
from app.models.anomaly import Anomaly
from app.models.alert import Alert
from app.models.calibration import CalibrationConfig, CalibrationResult
from app.models.model_config import ModelConfig
from app.services.alert_service import calculate_severity
from app.services.ml_feature_service import (
    ml_feature_service,
    MLFeaturePipeline,
    CategoricalEncoder,
    FEATURE_COLUMNS,
)

logger = logging.getLogger("nexus.realtime_detection")


from pathlib import Path

_PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent.parent
_DEFAULT_ARTIFACTS_DIR = str(_PROJECT_ROOT / "models" / "artifacts")


@dataclass
class RealtimeDetectionConfig:
    """Configuration for real-time model and calibration loading."""
    model_version: str = "iso_forest_v1"
    calibration_version: str = "calibration_v1"
    artifacts_dir: str = _DEFAULT_ARTIFACTS_DIR


class RealtimeDetectionService:
    """
    Enterprise real-time network anomaly detection engine.
    Loads existing trained Isolation Forest artifact and calibrated threshold,
    transforms new LIVE flows with the canonical Phase 7 feature pipeline,
    computes real anomaly scores, applies threshold decisions, and persists
    results with robust duplicate protection.
    """

    def __init__(self, config: Optional[RealtimeDetectionConfig] = None):
        self.config = config or RealtimeDetectionConfig()
        self.artifacts_dir = self.config.artifacts_dir
        self.model_version = self.config.model_version
        self.calibration_version = self.config.calibration_version

        # Runtime loaded state
        self.model: Optional[Any] = None
        self.pipeline: Optional[MLFeaturePipeline] = None
        self.threshold_value: Optional[float] = None
        self.threshold_strategy: str = "quantile"
        self.threshold_percentile: Optional[float] = None
        self.is_ready: bool = False
        self.load_error: Optional[str] = None
        self.initialized_at: Optional[datetime] = None

        # Thread-safe telemetry counters
        self._lock = threading.RLock()
        self.total_flows_scored: int = 0
        self.normal_flows_count: int = 0
        self.anomalous_flows_count: int = 0
        self.duplicates_prevented: int = 0
        self.test_flows_rejected: int = 0
        self.model_errors_count: int = 0

        # In-memory recent detections cache (fixed maxlen)
        self.recent_detections: deque = deque(maxlen=200)

        # Attempt initial artifact loading
        try:
            self.load_artifacts()
        except Exception as e:
            self.is_ready = False
            self.load_error = str(e)
            logger.warning(f"[REALTIME DETECTION] Initial artifact load deferred: {e}")

    def load_artifacts(
        self,
        artifacts_dir: Optional[str] = None,
        model_version: Optional[str] = None,
        calibration_version: Optional[str] = None,
        db: Optional[Session] = None,
    ) -> Dict[str, Any]:
        """
        Loads the existing trained Isolation Forest model artifact and the
        calibrated threshold without retraining.
        """
        with self._lock:
            if artifacts_dir:
                self.artifacts_dir = artifacts_dir
            if model_version:
                self.model_version = model_version
            if calibration_version:
                self.calibration_version = calibration_version

            # 1. Validate & load model artifact
            model_filename = f"isolation_forest_{self.model_version}.joblib"
            model_path = os.path.join(self.artifacts_dir, model_filename)

            if not os.path.exists(model_path):
                self.is_ready = False
                self.load_error = f"Model artifact file not found: {model_path}"
                raise FileNotFoundError(self.load_error)

            try:
                model_artifact = joblib.load(model_path)
            except Exception as e:
                self.is_ready = False
                self.load_error = f"Failed to deserialize model artifact from {model_path}: {e}"
                raise RuntimeError(self.load_error)

            if "model" not in model_artifact:
                self.is_ready = False
                self.load_error = f"Corrupt model artifact: 'model' key missing in {model_path}"
                raise ValueError(self.load_error)

            self.model = model_artifact["model"]

            # 2. Reconstruct MLFeaturePipeline from artifact metadata
            self.pipeline = MLFeaturePipeline.from_artifact(model_artifact)

            # If scaler was not inside artifact, fit once on LIVE data and cache
            if not self.pipeline.is_fitted or self.pipeline.scaler is None or not hasattr(self.pipeline.scaler, "center_"):
                logger.info("[REALTIME DETECTION] Fitting RobustScaler on LIVE records for feature normalization...")
                feat_result = ml_feature_service.extract_live_features(db=db)
                self.pipeline.scaler = feat_result.scaler
                self.pipeline.is_fitted = True

            # 3. Validate & load calibration artifact
            calib_filename = f"calibration_{self.calibration_version}.joblib"
            calib_path = os.path.join(self.artifacts_dir, calib_filename)

            threshold_val = None
            strategy_val = "quantile"
            percentile_val = 97.0

            if os.path.exists(calib_path):
                try:
                    calib_artifact = joblib.load(calib_path)
                    threshold_val = calib_artifact.get("threshold_value")
                    strategy_val = calib_artifact.get("threshold_strategy", "quantile")
                    percentile_val = calib_artifact.get("threshold_percentile", 97.0)
                except Exception as e:
                    logger.warning(f"[REALTIME DETECTION] Could not read calibration artifact {calib_path}: {e}")

            # Database fallback/verification for threshold if artifact didn't provide it
            if threshold_val is None:
                owns_session = False
                if db is None:
                    db = SessionLocal()
                    owns_session = True
                try:
                    calib_cfg = (
                        db.query(CalibrationConfig)
                        .filter(CalibrationConfig.calibration_version == self.calibration_version)
                        .first()
                    )
                    if calib_cfg:
                        threshold_val = calib_cfg.threshold_value
                        strategy_val = calib_cfg.threshold_strategy
                        percentile_val = calib_cfg.threshold_percentile
                finally:
                    if owns_session:
                        db.close()

            if threshold_val is None:
                self.is_ready = False
                self.load_error = (
                    f"Calibrated threshold not found for version '{self.calibration_version}'. "
                    f"Artifact missing and no configuration found in database."
                )
                raise FileNotFoundError(self.load_error)

            self.threshold_value = float(threshold_val)
            self.threshold_strategy = str(strategy_val)
            self.threshold_percentile = float(percentile_val) if percentile_val is not None else None
            self.is_ready = True
            self.load_error = None
            self.initialized_at = datetime.utcnow()

            logger.info(
                f"[REALTIME DETECTION] Service initialized successfully. "
                f"Model: {self.model_version} | Calibration: {self.calibration_version} | "
                f"Threshold: {self.threshold_value} ({self.threshold_strategy})"
            )

            return {
                "status": "READY",
                "model_version": self.model_version,
                "calibration_version": self.calibration_version,
                "threshold_value": self.threshold_value,
                "threshold_strategy": self.threshold_strategy,
                "threshold_percentile": self.threshold_percentile,
                "feature_count": len(self.pipeline.feature_columns),
                "is_ready": self.is_ready,
            }

    def _log_detection(
        self,
        event_id: str,
        source_ip: str,
        destination_ip: str,
        protocol: str,
        anomaly_score: float,
        threshold: float,
        decision: str,
    ):
        """Compact structured logging without flooding stdout on high-throughput captures."""
        if decision == "ANOMALOUS":
            logger.info(
                f"[REALTIME DETECTION] ID={event_id} | {source_ip} -> {destination_ip} ({protocol}) | "
                f"Score={anomaly_score:.4f} Thresh={threshold:.4f} => {decision} "
                f"[{self.model_version} / {self.calibration_version}]"
            )
        else:
            logger.debug(
                f"[REALTIME DETECTION] ID={event_id} | {source_ip} -> {destination_ip} ({protocol}) | "
                f"Score={anomaly_score:.4f} => NORMAL"
            )

    def score_single_event(
        self,
        event: NetworkEvent,
        db: Optional[Session] = None,
    ) -> Dict[str, Any]:
        """
        Executes real-time anomaly detection on an individual NetworkEvent record.
        Strictly enforces LIVE-only filtering; rejects TEST data.
        Persists decision with duplicate prevention.
        """
        if not self.is_ready:
            raise RuntimeError(f"RealtimeDetectionService is not ready: {self.load_error or 'artifacts not loaded'}")

        # 1. Strict LIVE verification (Requirement 13 & 14)
        if getattr(event, "source_type", None) != "LIVE":
            with self._lock:
                self.test_flows_rejected += 1
            logger.warning(
                f"[REALTIME DETECTION] Rejecting non-LIVE flow: ID={getattr(event, 'id', 'UNKNOWN')} "
                f"source_type={getattr(event, 'source_type', None)}. Only LIVE flows are processed."
            )
            raise ValueError(
                f"TEST and non-LIVE records are strictly excluded from real-time detection. "
                f"Found source_type='{getattr(event, 'source_type', None)}'."
            )

        # 2. Validate and clean flow record
        is_valid, reason, clean_dict = self.pipeline.validate_and_clean_record(event)
        if not is_valid or clean_dict is None:
            with self._lock:
                self.model_errors_count += 1
            raise ValueError(f"Flow validation failed for event {event.id}: {reason}")

        owns_session = False
        if db is None:
            db = SessionLocal()
            owns_session = True

        try:
            event_id = str(event.id)

            # 3. Duplicate Prevention (Requirement 12)
            # Check if this exact event has already been scored for this model & calibration
            existing_result = (
                db.query(CalibrationResult)
                .filter(
                    CalibrationResult.event_id == event_id,
                    CalibrationResult.model_version == self.model_version,
                    CalibrationResult.calibration_version == self.calibration_version,
                )
                .first()
            )

            if existing_result:
                with self._lock:
                    self.duplicates_prevented += 1
                logger.info(
                    f"[REALTIME DETECTION] Duplicate result prevented for Event ID: {event_id} "
                    f"({self.model_version}/{self.calibration_version})."
                )
                return {
                    "event_id": event_id,
                    "model_version": self.model_version,
                    "calibration_version": self.calibration_version,
                    "anomaly_score": existing_result.anomaly_score,
                    "threshold": existing_result.threshold_used,
                    "decision": existing_result.calibrated_status,
                    "model_prediction": existing_result.model_prediction,
                    "timestamp": existing_result.created_at.isoformat(),
                    "duplicate_prevented": True,
                    "source_type": "LIVE",
                }

            # 4. Feature Extraction & Scaling (Requirement 3 & 4)
            X_raw, X_scaled, _ = self.pipeline.transform([clean_dict])

            # 5. Model scoring & Formulation (Requirement 5 & 6)
            # raw score_samples returns opposite of anomaly score
            raw_score = float(self.model.score_samples(X_scaled)[0])
            model_pred = int(self.model.predict(X_scaled)[0])  # +1 inlier, -1 outlier
            anomaly_score = float(round(-raw_score, 4))

            # 6. Calibrated Decision (Requirement 9) + Phase 15 Hybrid Threat Classification
            decision = "ANOMALOUS" if anomaly_score >= self.threshold_value else "NORMAL"
            score_timestamp = datetime.utcnow()

            from app.services.threat_classifier_service import threat_classifier_service

            flow_info = {
                "source_ip": event.source_ip,
                "destination_ip": event.destination_ip,
                "source_port": event.source_port,
                "destination_port": event.destination_port,
                "protocol": event.protocol,
                "traffic_scope": event.traffic_scope,
                "packet_count": event.packet_count,
                "byte_count": event.byte_count,
                "duration": event.duration,
                "packets_per_sec": event.packets_per_sec,
                "bytes_per_sec": event.bytes_per_sec,
            }
            threat_cls = threat_classifier_service.classify_flow(
                flow=flow_info,
                anomaly_score=anomaly_score,
                threshold=self.threshold_value,
            )

            # 7. Build contextual explanation
            explanation = {
                **flow_info,
                "anomaly_score": anomaly_score,
                "threshold_used": self.threshold_value,
                "decision": decision,
                "attack_type": threat_cls["attack_type"],
                "attack_label": threat_cls["attack_label"],
                "mitre_id": threat_cls["mitre_id"],
                "mitre_tactic": threat_cls["mitre_tactic"],
                "confidence": threat_cls["confidence"],
                "risk_score": threat_cls["risk_score"],
            }

            # 8. Persist result (Requirement 11)
            calib_record = CalibrationResult(
                id=str(uuid.uuid4()),
                event_id=event_id,
                calibration_version=self.calibration_version,
                model_version=self.model_version,
                anomaly_score=anomaly_score,
                model_prediction=model_pred,
                calibrated_status=decision,
                threshold_used=self.threshold_value,
                threshold_strategy=self.threshold_strategy,
                explanation=explanation,
                created_at=score_timestamp,
            )
            db.add(calib_record)

            # If ANOMALOUS, also persist Anomaly record if not already recorded
            if decision == "ANOMALOUS":
                existing_anomaly = (
                    db.query(Anomaly)
                    .filter(Anomaly.event_id == event_id, Anomaly.model_version == self.model_version)
                    .first()
                )
                if not existing_anomaly:
                    anomaly_rec = Anomaly(
                        id=str(uuid.uuid4()),
                        event_id=event_id,
                        device_id=event.source_device_id,
                        timestamp=event.timestamp or score_timestamp,
                        anomaly_score=anomaly_score,
                        severity="ANOMALOUS",
                        model_version=self.model_version,
                        features_snapshot=clean_dict,
                        deviation_factors={
                            "status": "ANOMALOUS",
                            "anomaly_score": anomaly_score,
                            "threshold": self.threshold_value,
                            "calibration_version": self.calibration_version,
                            "attack_type": threat_cls["attack_type"],
                            "mitre_id": threat_cls["mitre_id"],
                            "feature_attributions": threat_cls["feature_attributions"],
                        },
                    )
                    db.add(anomaly_rec)

                # Phase 11 + 15: Real Alert Management with Threat Classification + Trusted IP suppression
                if getattr(event, "source_type", None) == "LIVE":
                    from app.models.response_policy import IPPolicy
                    is_trusted = (
                        db.query(IPPolicy)
                        .filter(
                            IPPolicy.action == "TRUSTED",
                            IPPolicy.ip_address.in_([event.source_ip, event.destination_ip]),
                        )
                        .first()
                        is not None
                    )
                    existing_alert = (
                        db.query(Alert)
                        .filter(Alert.event_id == event_id, Alert.model_version == self.model_version)
                        .first()
                    )
                    if not existing_alert and not is_trusted:
                        sev = calculate_severity(anomaly_score, self.threshold_value)
                        alert_rec = Alert(
                            id=str(uuid.uuid4()),
                            session_id=getattr(event, "session_id", None),
                            event_id=event_id,
                            anomaly_score=anomaly_score,
                            threshold=self.threshold_value,
                            severity=sev,
                            status="OPEN",
                            model_version=self.model_version,
                            calibration_version=self.calibration_version,
                            created_at=score_timestamp,
                            attack_type=threat_cls["attack_type"],
                            mitre_id=threat_cls["mitre_id"],
                            mitre_tactic=threat_cls["mitre_tactic"],
                            confidence=threat_cls["confidence"],
                            risk_score=float(threat_cls["risk_score"]),
                        )
                        db.add(alert_rec)

            db.commit()

            # 9. Update metrics & telemetry
            with self._lock:
                self.total_flows_scored += 1
                if decision == "ANOMALOUS":
                    self.anomalous_flows_count += 1
                else:
                    self.normal_flows_count += 1

                result_payload = {
                    "event_id": event_id,
                    "model_version": self.model_version,
                    "calibration_version": self.calibration_version,
                    "anomaly_score": anomaly_score,
                    "threshold": self.threshold_value,
                    "decision": decision,
                    "model_prediction": model_pred,
                    "timestamp": score_timestamp.isoformat(),
                    "source_ip": event.source_ip,
                    "destination_ip": event.destination_ip,
                    "protocol": event.protocol,
                    "traffic_scope": event.traffic_scope,
                    "duplicate_prevented": False,
                    "source_type": "LIVE",
                }
                self.recent_detections.appendleft(result_payload)

            # 10. Structured logging (Requirement 20)
            self._log_detection(
                event_id=event_id,
                source_ip=str(event.source_ip),
                destination_ip=str(event.destination_ip),
                protocol=str(event.protocol),
                anomaly_score=anomaly_score,
                threshold=self.threshold_value,
                decision=decision,
            )

            return result_payload

        except Exception as e:
            db.rollback()
            with self._lock:
                self.model_errors_count += 1
            logger.error(f"[REALTIME DETECTION] Error scoring event {event.id}: {e}")
            raise
        finally:
            if owns_session:
                db.close()

    def score_batch(
        self,
        events: List[NetworkEvent],
        db: Optional[Session] = None,
    ) -> List[Dict[str, Any]]:
        """
        Processes a batch of newly completed network flows from the flow aggregator.
        Filters strictly LIVE records, scores valid flows, persists results with
        duplicate prevention, and logs detection telemetry without interrupting capture.
        """
        if not events:
            return []

        if not self.is_ready:
            with self._lock:
                self.model_errors_count += len(events)
            logger.error(f"[REALTIME DETECTION] Cannot score batch: service not ready ({self.load_error})")
            return []

        # 1. Filter strictly LIVE records (Requirement 13 & 14)
        live_events: List[NetworkEvent] = []
        for e in events:
            if getattr(e, "source_type", None) == "LIVE":
                live_events.append(e)
            else:
                with self._lock:
                    self.test_flows_rejected += 1
                logger.warning(
                    f"[REALTIME DETECTION] BATCH: Excluding non-LIVE record ID={getattr(e, 'id', 'UNKNOWN')} "
                    f"source_type={getattr(e, 'source_type', None)}."
                )

        if not live_events:
            return []

        owns_session = False
        if db is None:
            db = SessionLocal()
            owns_session = True

        results = []
        try:
            # 2. Check duplicates for batch
            event_ids = [str(e.id) for e in live_events]
            existing_event_ids = set(
                row[0] for row in db.query(CalibrationResult.event_id)
                .filter(
                    CalibrationResult.event_id.in_(event_ids),
                    CalibrationResult.model_version == self.model_version,
                    CalibrationResult.calibration_version == self.calibration_version,
                )
                .all()
            )

            events_to_score = [e for e in live_events if str(e.id) not in existing_event_ids]
            duplicate_count = len(live_events) - len(events_to_score)
            if duplicate_count > 0:
                with self._lock:
                    self.duplicates_prevented += duplicate_count
                logger.info(f"[REALTIME DETECTION] BATCH: Prevented {duplicate_count} duplicate flow results.")

            if not events_to_score:
                return []

            # 3. Clean and transform valid flows
            X_raw, X_scaled, valid_eids, valid_records = self.pipeline.transform_events(events_to_score)
            if len(valid_eids) == 0:
                return []

            # 4. Batch scoring
            raw_scores = self.model.score_samples(X_scaled)
            model_preds = self.model.predict(X_scaled)
            anomaly_scores = -raw_scores

            score_timestamp = datetime.utcnow()
            calib_records_to_insert = []
            anomalies_to_insert = []
            alerts_to_insert = []

            # Duplicate protection + Trusted IP suppression for batch alerts
            from app.models.response_policy import IPPolicy
            from app.services.threat_classifier_service import threat_classifier_service

            trusted_ips = {
                row[0] for row in db.query(IPPolicy.ip_address).filter(IPPolicy.action == "TRUSTED").all()
            }
            existing_alert_event_ids = set(
                row[0] for row in db.query(Alert.event_id)
                .filter(
                    Alert.event_id.in_(valid_eids),
                    Alert.model_version == self.model_version,
                )
                .all()
            )

            events_map = {str(e.id): e for e in events_to_score}

            for idx, eid in enumerate(valid_eids):
                score = float(round(float(anomaly_scores[idx]), 4))
                pred = int(model_preds[idx])
                decision = "ANOMALOUS" if score >= self.threshold_value else "NORMAL"
                ev = events_map.get(eid)
                clean_rec = valid_records[idx]

                threat_cls = None
                if decision == "ANOMALOUS" and ev:
                    threat_cls = threat_classifier_service.classify_flow(
                        flow={
                            "source_ip": ev.source_ip,
                            "destination_ip": ev.destination_ip,
                            "source_port": ev.source_port,
                            "destination_port": ev.destination_port,
                            "protocol": ev.protocol,
                            "traffic_scope": ev.traffic_scope,
                            "packet_count": ev.packet_count,
                            "byte_count": ev.byte_count,
                            "duration": ev.duration,
                            "packets_per_sec": ev.packets_per_sec,
                            "bytes_per_sec": ev.bytes_per_sec,
                        },
                        anomaly_score=score,
                        threshold=self.threshold_value,
                    )

                explanation = {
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
                    "anomaly_score": score,
                    "threshold_used": self.threshold_value,
                    "decision": decision,
                    "attack_type": threat_cls["attack_type"] if threat_cls else "BENIGN_NORMAL",
                    "attack_label": threat_cls["attack_label"] if threat_cls else "Normal Baseline Traffic",
                    "mitre_id": threat_cls["mitre_id"] if threat_cls else "NONE",
                    "mitre_tactic": threat_cls["mitre_tactic"] if threat_cls else "Baseline",
                    "confidence": threat_cls["confidence"] if threat_cls else None,
                    "risk_score": threat_cls["risk_score"] if threat_cls else None,
                }

                calib_rec = CalibrationResult(
                    id=str(uuid.uuid4()),
                    event_id=eid,
                    calibration_version=self.calibration_version,
                    model_version=self.model_version,
                    anomaly_score=score,
                    model_prediction=pred,
                    calibrated_status=decision,
                    threshold_used=self.threshold_value,
                    threshold_strategy=self.threshold_strategy,
                    explanation=explanation,
                    created_at=score_timestamp,
                )
                calib_records_to_insert.append(calib_rec)

                if decision == "ANOMALOUS" and ev:
                    anomaly_rec = Anomaly(
                        id=str(uuid.uuid4()),
                        event_id=eid,
                        device_id=ev.source_device_id,
                        timestamp=ev.timestamp or score_timestamp,
                        anomaly_score=score,
                        severity="ANOMALOUS",
                        model_version=self.model_version,
                        features_snapshot=clean_rec,
                        deviation_factors={
                            "status": "ANOMALOUS",
                            "anomaly_score": score,
                            "threshold": self.threshold_value,
                            "calibration_version": self.calibration_version,
                        },
                    )
                    anomalies_to_insert.append(anomaly_rec)

                    # Phase 11 + 15: Real Alert Management with Trusted IP, Broadcast & Cloud CDN suppression
                    is_trusted_pair = (ev.source_ip in trusted_ips) or (ev.destination_ip in trusted_ips)
                    is_broadcast_noise = (
                        str(ev.destination_ip).startswith(("224.", "239.", "255.", "ff02:", "fe80:"))
                        or str(ev.source_ip).startswith(("fe80:", "ff02:"))
                        or getattr(ev, "destination_port", 0) in (5353, 1900, 137, 138, 5355)
                    )
                    src_rep = threat_intel_service.enrich_ip(ev.source_ip, resolve_dns=False).get("reputation")
                    dst_rep = threat_intel_service.enrich_ip(ev.destination_ip, resolve_dns=False).get("reputation")
                    is_trusted_cloud = (src_rep == "TRUSTED") or (dst_rep == "TRUSTED")
                    if (
                        ev.source_type == "LIVE"
                        and eid not in existing_alert_event_ids
                        and not is_trusted_pair
                        and not is_broadcast_noise
                        and not is_trusted_cloud
                    ):
                        sev = calculate_severity(score, self.threshold_value)
                        alert_rec = Alert(
                            id=str(uuid.uuid4()),
                            session_id=getattr(ev, "session_id", None),
                            event_id=eid,
                            anomaly_score=score,
                            threshold=self.threshold_value,
                            severity=sev,
                            status="OPEN",
                            model_version=self.model_version,
                            calibration_version=self.calibration_version,
                            created_at=score_timestamp,
                            attack_type=threat_cls["attack_type"] if threat_cls else None,
                            mitre_id=threat_cls["mitre_id"] if threat_cls else None,
                            mitre_tactic=threat_cls["mitre_tactic"] if threat_cls else None,
                            confidence=threat_cls["confidence"] if threat_cls else None,
                            risk_score=float(threat_cls["risk_score"]) if threat_cls else None,
                        )
                        alerts_to_insert.append(alert_rec)
                        existing_alert_event_ids.add(eid)

                res = {
                    "event_id": eid,
                    "model_version": self.model_version,
                    "calibration_version": self.calibration_version,
                    "anomaly_score": score,
                    "threshold": self.threshold_value,
                    "decision": decision,
                    "model_prediction": pred,
                    "timestamp": score_timestamp.isoformat(),
                    "source_ip": ev.source_ip if ev else None,
                    "destination_ip": ev.destination_ip if ev else None,
                    "protocol": ev.protocol if ev else None,
                    "traffic_scope": ev.traffic_scope if ev else None,
                    "duplicate_prevented": False,
                    "source_type": "LIVE",
                }
                results.append(res)

                # Requirement 20 logging
                self._log_detection(
                    event_id=eid,
                    source_ip=str(ev.source_ip if ev else "UNKNOWN"),
                    destination_ip=str(ev.destination_ip if ev else "UNKNOWN"),
                    protocol=str(ev.protocol if ev else "UNKNOWN"),
                    anomaly_score=score,
                    threshold=self.threshold_value,
                    decision=decision,
                )

            # Persist batch
            if calib_records_to_insert:
                db.bulk_save_objects(calib_records_to_insert)
            if anomalies_to_insert:
                db.bulk_save_objects(anomalies_to_insert)
            if alerts_to_insert:
                db.bulk_save_objects(alerts_to_insert)
            db.commit()

            # Update telemetry
            with self._lock:
                for r in results:
                    self.total_flows_scored += 1
                    if r["decision"] == "ANOMALOUS":
                        self.anomalous_flows_count += 1
                    else:
                        self.normal_flows_count += 1
                    self.recent_detections.appendleft(r)

            return results

        except Exception as e:
            db.rollback()
            with self._lock:
                self.model_errors_count += len(events_to_score)
            logger.error(f"[REALTIME DETECTION] Error scoring batch: {e}")
            return []
        finally:
            if owns_session:
                db.close()

    def detect_flow_by_id(self, event_id: str, db: Optional[Session] = None) -> Dict[str, Any]:
        """Loads a NetworkEvent by primary key and performs real-time anomaly detection."""
        owns_session = False
        if db is None:
            db = SessionLocal()
            owns_session = True
        try:
            event = db.query(NetworkEvent).filter(NetworkEvent.id == event_id).first()
            if not event:
                raise ValueError(f"NetworkEvent with id '{event_id}' not found.")
            return self.score_single_event(event=event, db=db)
        finally:
            if owns_session:
                db.close()

    def get_detection_status(
        self,
        session_only: bool = False,
        session_id: Optional[str] = None,
        db: Optional[Session] = None,
    ) -> Dict[str, Any]:
        """Provides current operational status, session telemetry, and cumulative telemetry counters."""
        owns_session = False
        if db is None:
            db = SessionLocal()
            owns_session = True

        try:
            from app.services.session_service import session_service
            active_session = session_service.get_active_session(db=db)
            target_session = None
            if session_id:
                target_session = session_service.get_session_by_id(session_id, db=db)
            elif session_only or active_session:
                target_session = active_session

            # Cumulative database totals
            db_total = (
                db.query(CalibrationResult)
                .filter(CalibrationResult.calibration_version == self.calibration_version)
                .count()
            )
            db_anom = (
                db.query(CalibrationResult)
                .filter(
                    CalibrationResult.calibration_version == self.calibration_version,
                    CalibrationResult.calibrated_status == "ANOMALOUS",
                )
                .count()
            )
            db_normal = max(0, db_total - db_anom)

            if target_session:
                sess_query = (
                    db.query(CalibrationResult)
                    .join(NetworkEvent, CalibrationResult.event_id == NetworkEvent.id)
                    .filter(
                        CalibrationResult.calibration_version == self.calibration_version,
                        NetworkEvent.session_id == target_session.id,
                    )
                )
                session_total = sess_query.count()
                session_anom = sess_query.filter(CalibrationResult.calibrated_status == "ANOMALOUS").count()
                session_normal = max(0, session_total - session_anom)

                total_scored = session_total
                anomalous_count = session_anom
                normal_count = session_normal
            else:
                total_scored = db_total
                anomalous_count = db_anom
                normal_count = db_normal
                session_total = 0
                session_anom = 0
                session_normal = 0

            return {
                "status": "READY" if self.is_ready else "ERROR",
                "is_ready": self.is_ready,
                "model_version": self.model_version,
                "calibration_version": self.calibration_version,
                "threshold_used": self.threshold_value,
                "threshold_strategy": self.threshold_strategy,
                "threshold_percentile": self.threshold_percentile,
                "total_flows_scored": total_scored,
                "normal_flows_count": normal_count,
                "anomalous_flows_count": anomalous_count,
                "session_id": target_session.id if target_session else None,
                "session_flows_scored": session_total,
                "session_normal_count": session_normal,
                "session_anomalous_count": session_anom,
                "duplicates_prevented": self.duplicates_prevented,
                "test_flows_rejected": self.test_flows_rejected,
                "model_errors_count": self.model_errors_count,
                "recent_detections_cached": len(self.recent_detections),
                "initialized_at": self.initialized_at.isoformat() if self.initialized_at else None,
                "load_error": self.load_error,
                "source_type_filter": "LIVE",
                "sample_data_used": False,
                "historical": {
                    "total_flows_scored": db_total,
                    "normal_flows_count": db_normal,
                    "anomalous_flows_count": db_anom,
                },
            }
        finally:
            if owns_session:
                db.close()

    def get_recent_results(
        self,
        limit: int = 50,
        offset: int = 0,
        status_filter: Optional[str] = None,
        session_only: bool = False,
        session_id: Optional[str] = None,
        db: Optional[Session] = None,
    ) -> Dict[str, Any]:
        """
        Retrieves recent detection results from the database with pagination,
        status filtering, and optional session isolation.
        """
        owns_session = False
        if db is None:
            db = SessionLocal()
            owns_session = True

        try:
            query = (
                db.query(CalibrationResult, NetworkEvent)
                .join(NetworkEvent, CalibrationResult.event_id == NetworkEvent.id)
                .filter(
                    CalibrationResult.calibration_version == self.calibration_version,
                    NetworkEvent.source_type == "LIVE",
                )
            )

            if session_id:
                query = query.filter(NetworkEvent.session_id == session_id)
            elif session_only:
                from app.services.session_service import session_service
                active = session_service.get_active_session(db=db)
                if active:
                    query = query.filter(NetworkEvent.session_id == active.id)
                else:
                    query = query.filter(NetworkEvent.session_id == "__NONE__")

            if status_filter:
                query = query.filter(CalibrationResult.calibrated_status == status_filter.upper())

            total_count = query.count()
            rows = (
                query.order_by(CalibrationResult.created_at.desc())
                .offset(offset)
                .limit(limit)
                .all()
            )

            from app.services.threat_classifier_service import threat_classifier_service
            from app.services.threat_intel_service import threat_intel_service

            items = []
            for calib, event in rows:
                expl = calib.explanation if isinstance(calib.explanation, dict) else {}
                atk_type = expl.get("attack_type")
                atk_label = expl.get("attack_label")
                mitre_id = expl.get("mitre_id")
                mitre_tactic = expl.get("mitre_tactic")
                confidence = expl.get("confidence")
                risk_score = expl.get("risk_score")

                if not atk_type and calib.calibrated_status == "ANOMALOUS":
                    cls = threat_classifier_service.classify_flow(
                        flow={
                            "source_ip": event.source_ip,
                            "destination_ip": event.destination_ip,
                            "source_port": event.source_port,
                            "destination_port": event.destination_port,
                            "protocol": event.protocol,
                            "traffic_scope": event.traffic_scope,
                            "packet_count": event.packet_count,
                            "byte_count": event.byte_count,
                            "duration": event.duration,
                            "packets_per_sec": event.packets_per_sec,
                            "bytes_per_sec": event.bytes_per_sec,
                        },
                        anomaly_score=calib.anomaly_score,
                        threshold=calib.threshold_used,
                    )
                    atk_type = cls["attack_type"]
                    atk_label = cls["attack_label"]
                    mitre_id = cls["mitre_id"]
                    mitre_tactic = cls["mitre_tactic"]
                    confidence = cls["confidence"]
                    risk_score = cls["risk_score"]

                src_intel = threat_intel_service.enrich_ip(event.source_ip)
                dst_intel = threat_intel_service.enrich_ip(event.destination_ip)
                port_intel = threat_intel_service.get_port_intel(event.destination_port, event.protocol)

                items.append({
                    "id": calib.id,
                    "event_id": calib.event_id,
                    "session_id": event.session_id,
                    "timestamp": calib.created_at.isoformat() if calib.created_at else None,
                    "source_ip": event.source_ip,
                    "source_name": src_intel["org_hint"],
                    "destination_ip": event.destination_ip,
                    "destination_name": dst_intel["org_hint"],
                    "source_port": event.source_port,
                    "destination_port": event.destination_port,
                    "service_name": port_intel["service"],
                    "protocol": event.protocol,
                    "traffic_scope": event.traffic_scope,
                    "packet_count": event.packet_count,
                    "byte_count": event.byte_count,
                    "duration": event.duration,
                    "packets_per_sec": event.packets_per_sec,
                    "bytes_per_sec": event.bytes_per_sec,
                    "anomaly_score": calib.anomaly_score,
                    "threshold": calib.threshold_used,
                    "decision": calib.calibrated_status,
                    "model_prediction": calib.model_prediction,
                    "model_version": calib.model_version,
                    "calibration_version": calib.calibration_version,
                    "source_type": "LIVE",
                    "attack_type": atk_type or "BENIGN_NORMAL",
                    "attack_label": atk_label or ("Normal Baseline Traffic" if calib.calibrated_status == "NORMAL" else "Behavioral Anomaly"),
                    "mitre_id": mitre_id or "NONE",
                    "mitre_tactic": mitre_tactic or "Baseline",
                    "confidence": confidence,
                    "risk_score": risk_score,
                })

            return {
                "total": total_count,
                "limit": limit,
                "offset": offset,
                "status_filter": status_filter,
                "session_id": session_id,
                "session_only": session_only,
                "model_version": self.model_version,
                "calibration_version": self.calibration_version,
                "threshold_used": self.threshold_value,
                "results": items,
                "items": items,
            }
        finally:
            if owns_session:
                db.close()


# Singleton real-time detection service instance
realtime_detection_service = RealtimeDetectionService()
