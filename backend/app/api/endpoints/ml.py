from typing import Dict, Any, Optional, Union
from pydantic import BaseModel, Field
from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.services.ml_feature_service import ml_feature_service
from app.services.anomaly_service import anomaly_service, IsolationForestConfig

router = APIRouter(prefix="/ml", tags=["Machine Learning Pipeline"])


class TrainIsolationForestRequest(BaseModel):
    contamination: float = Field(0.03, ge=0.0001, le=0.5, description="Expected proportion of outliers in the data")
    n_estimators: int = Field(100, ge=10, le=1000, description="Number of isolation trees in the ensemble")
    max_samples: Union[int, float, str] = Field("auto", description="Subsampling size per tree ('auto' or integer)")
    random_state: int = Field(42, description="Random seed for deterministic tree construction")
    min_training_samples: int = Field(100, ge=10, description="Minimum LIVE samples required to permit training")
    model_version: str = Field("iso_forest_v1", description="Identifier for this model artifact version")
    scaler_type: str = Field("robust", description="Feature scaling strategy: 'robust' or 'standard'")


@router.get("/features/summary")
def get_ml_features_summary(
    scaler: str = Query("robust", description="Feature scaling strategy: 'robust' or 'standard'"),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    """
    Extracts and summarizes Phase 7 production ML features from verified LIVE network events.
    Strictly excludes all TEST records from processing.
    """
    try:
        result = ml_feature_service.extract_live_features(db=db, scaler_type=scaler)
        return result.to_summary()
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to generate ML feature summary: {str(e)}"
        )


@router.get("/features/statistics")
def get_ml_feature_statistics(db: Session = Depends(get_db)) -> Dict[str, Any]:
    """
    Returns verified distribution statistics (min, max, mean, median, std)
    for every numerical ML feature derived from real LIVE records.
    """
    try:
        result = ml_feature_service.extract_live_features(db=db)
        return {
            "feature_statistics": result.feature_statistics,
            "feature_columns": result.feature_columns,
            "categorical_mappings": result.categorical_mappings,
            "valid_records_count": result.valid_ml_records,
            "total_live_records": result.total_live_records,
            "source_type": "LIVE",
        }
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to compute ML feature statistics: {str(e)}"
        )


@router.get("/features/isolation")
def verify_ml_test_isolation(db: Session = Depends(get_db)) -> Dict[str, Any]:
    """
    Audits the database to verify that zero TEST records are utilized by the ML pipeline.
    """
    try:
        return ml_feature_service.verify_test_isolation(db=db)
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Test isolation check failed: {str(e)}"
        )


# =========================================================================
# Phase 8: Isolation Forest Anomaly Detection Endpoints
# =========================================================================

@router.post("/isolation/train")
def train_isolation_forest(
    request: Optional[TrainIsolationForestRequest] = None,
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    """
    Trains the Isolation Forest model strictly using verified LIVE network flows.
    Enforces TEST data exclusion, records model configurations, persists anomalous
    observations to the database with duplicate protection, and saves a versioned artifact.
    """
    try:
        req = request or TrainIsolationForestRequest()
        cfg = IsolationForestConfig(
            contamination=req.contamination,
            n_estimators=req.n_estimators,
            max_samples=req.max_samples,
            random_state=req.random_state,
            min_training_samples=req.min_training_samples,
            model_version=req.model_version,
            scaler_type=req.scaler_type,
        )
        result = anomaly_service.train_isolation_forest(config=cfg, db=db)
        return result
    except ValueError as ve:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(ve),
        )
    except RuntimeError as re:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(re),
        )
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to train Isolation Forest: {str(e)}",
        )


@router.get("/isolation/status")
def get_isolation_forest_status(db: Session = Depends(get_db)) -> Dict[str, Any]:
    """
    Returns the current operational status of the active Isolation Forest model.
    """
    try:
        return anomaly_service.get_model_status(db=db)
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to fetch model status: {str(e)}",
        )


@router.get("/isolation/summary")
def get_isolation_forest_summary(db: Session = Depends(get_db)) -> Dict[str, Any]:
    """
    Returns score statistics and anomaly distributions for the active Isolation Forest model.
    """
    try:
        return anomaly_service.get_model_summary(db=db)
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to fetch model summary: {str(e)}",
        )


@router.get("/isolation/results")
def get_isolation_forest_results(
    model_version: Optional[str] = Query(None, description="Filter by model version (defaults to active model)"),
    limit: int = Query(50, ge=1, le=1000, description="Maximum number of anomaly records to return"),
    offset: int = Query(0, ge=0, description="Record pagination offset"),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    """
    Returns paginated anomalous flow observations identified by the Isolation Forest.
    """
    try:
        return anomaly_service.get_anomaly_results(
            db=db,
            model_version=model_version,
            limit=limit,
            offset=offset,
        )
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to fetch anomaly results: {str(e)}",
        )


# =========================================================================
# Phase 9: Baseline & Anomaly Threshold Calibration Endpoints
# =========================================================================

class RunCalibrationRequest(BaseModel):
    strategy: str = Field("quantile", description="Calibration strategy: 'quantile' or 'model_derived'")
    percentile: float = Field(97.0, ge=50.0, le=99.99, description="Quantile cutoff percentile (e.g. 97.0 for 3% anomaly rate)")
    model_version: Optional[str] = Field(None, description="Target model version (defaults to active model)")
    calibration_version: str = Field("calibration_v1", description="Identifier for this calibration run artifact")
    min_scoring_samples: int = Field(100, ge=10, description="Minimum LIVE samples required to permit calibration")


@router.post("/calibration/run")
def run_anomaly_calibration(
    request: Optional[RunCalibrationRequest] = None,
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    """
    Executes Phase 9 baseline and threshold calibration against real LIVE flow observations.
    Computes distribution percentiles, evaluates alert fatigue across candidate cutoffs,
    and establishes a defensible, versioned anomaly decision boundary.
    """
    from app.services.calibration_service import calibration_service, CalibrationRunConfig
    try:
        req = request or RunCalibrationRequest()
        cfg = CalibrationRunConfig(
            strategy=req.strategy,
            percentile=req.percentile,
            model_version=req.model_version,
            calibration_version=req.calibration_version,
            min_scoring_samples=req.min_scoring_samples,
        )
        return calibration_service.run_calibration(config=cfg, db=db)
    except ValueError as ve:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(ve),
        )
    except RuntimeError as re:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(re),
        )
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to execute threshold calibration: {str(e)}",
        )


@router.get("/calibration/status")
def get_calibration_status(db: Session = Depends(get_db)) -> Dict[str, Any]:
    """
    Returns the current operational status of the active calibration layer.
    """
    from app.services.calibration_service import calibration_service
    try:
        return calibration_service.get_calibration_status(db=db)
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to fetch calibration status: {str(e)}",
        )


@router.get("/calibration/summary")
def get_calibration_summary(
    calibration_version: Optional[str] = Query(None, description="Filter by calibration version (defaults to active)"),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    """
    Provides comprehensive score distribution statistics, alert fatigue analysis, and threshold metadata.
    """
    from app.services.calibration_service import calibration_service
    try:
        return calibration_service.get_calibration_summary(calibration_version=calibration_version, db=db)
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to fetch calibration summary: {str(e)}",
        )


@router.get("/calibration/distribution")
def get_score_distribution(
    calibration_version: Optional[str] = Query(None, description="Filter by calibration version (defaults to active)"),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    """
    Returns score distribution percentiles (P25 to P99, IQR) and category baselines for real LIVE data.
    """
    from app.services.calibration_service import calibration_service
    try:
        return calibration_service.get_score_distribution(calibration_version=calibration_version, db=db)
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to fetch score distribution: {str(e)}",
        )


@router.get("/calibration/thresholds")
def get_calibration_thresholds(
    calibration_version: Optional[str] = Query(None, description="Filter by calibration version (defaults to active)"),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    """
    Returns alert fatigue analysis and candidate thresholds evaluated against the actual LIVE score distribution.
    """
    from app.services.calibration_service import calibration_service
    try:
        return calibration_service.get_threshold_analysis(calibration_version=calibration_version, db=db)
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to fetch threshold analysis: {str(e)}",
        )


@router.get("/calibration/results")
def get_calibrated_results(
    calibration_version: Optional[str] = Query(None, description="Filter by calibration version (defaults to active)"),
    status_filter: Optional[str] = Query(None, description="Filter by status: 'ANOMALOUS' or 'NORMAL'"),
    limit: int = Query(50, ge=1, le=1000, description="Maximum number of records to return"),
    offset: int = Query(0, ge=0, description="Record pagination offset"),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    """
    Returns paginated calibrated anomaly decisions with objective contextual explanations.
    """
    from app.services.calibration_service import calibration_service
    try:
        return calibration_service.get_calibrated_results(
            calibration_version=calibration_version,
            status_filter=status_filter,
            limit=limit,
            offset=offset,
            db=db,
        )
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to fetch calibrated results: {str(e)}",
        )


# =========================================================================
# Phase 10: Real-Time Live Anomaly Detection Endpoints
# =========================================================================

class DetectLiveFlowRequest(BaseModel):
    event_id: Optional[str] = Field(None, description="NetworkEvent ID of the LIVE flow to detect")
    source_ip: Optional[str] = Field(None, description="Source IP for ad-hoc flow detection")
    destination_ip: Optional[str] = Field(None, description="Destination IP")
    source_port: Optional[int] = Field(0, description="Source port")
    destination_port: Optional[int] = Field(0, description="Destination port")
    protocol: Optional[str] = Field("TCP", description="Protocol")
    packet_count: Optional[int] = Field(1, ge=1, description="Packet count")
    byte_count: Optional[int] = Field(64, ge=0, description="Byte count")
    duration: Optional[float] = Field(0.01, ge=0.0, description="Flow duration in seconds")
    traffic_scope: Optional[str] = Field("EXTERNAL", description="Traffic scope: 'INTERNAL' or 'EXTERNAL'")


@router.post("/detect/live-flow")
def detect_live_flow(
    request: Optional[DetectLiveFlowRequest] = None,
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    """
    Executes real-time anomaly detection on a real LIVE network flow.
    Loads the existing Isolation Forest model artifact and calibrated threshold.
    Strictly excludes TEST data. Decides NORMAL or ANOMALOUS, and persists the result.
    """
    from app.services.realtime_detection_service import realtime_detection_service
    from app.models.network_event import NetworkEvent
    from app.models.device import Device
    import uuid

    if not realtime_detection_service.is_ready:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=f"Real-time detection engine is not ready: {realtime_detection_service.load_error or 'artifacts missing'}",
        )

    try:
        req = request or DetectLiveFlowRequest()
        if req.event_id:
            # Query existing NetworkEvent by ID
            event = db.query(NetworkEvent).filter(NetworkEvent.id == req.event_id).first()
            if not event:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail=f"NetworkEvent with id '{req.event_id}' not found.",
                )
            if event.source_type != "LIVE":
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail=f"Only LIVE network events can be processed. Found source_type='{event.source_type}'.",
                )
        else:
            # Create a real LIVE network event record for the specified parameters
            src_ip = req.source_ip or "192.168.1.100"
            dev = db.query(Device).filter(Device.ip_address == src_ip).first()
            if not dev:
                clean_ip = src_ip.replace(".", "-").replace(":", "-")
                dev = Device(
                    id=str(uuid.uuid4()),
                    device_id=f"DEV-{clean_ip}",
                    ip_address=src_ip,
                    mac_address="UNKNOWN",
                    hostname="UNKNOWN",
                    device_type="HOST",
                    status="ACTIVE",
                    source_type="LIVE",
                )
                db.add(dev)
                db.flush()

            safe_duration = max(req.duration or 0.001, 0.001)
            pps = round(req.packet_count / safe_duration, 2)
            bps = round(req.byte_count / safe_duration, 2)

            event = NetworkEvent(
                id=str(uuid.uuid4()),
                source_device_id=dev.id,
                source_ip=src_ip,
                destination_ip=req.destination_ip or "8.8.8.8",
                source_port=req.source_port or 0,
                destination_port=req.destination_port or 0,
                protocol=req.protocol or "TCP",
                packet_count=req.packet_count or 1,
                byte_count=req.byte_count or 64,
                duration=round(req.duration or 0.01, 4),
                duration_ms=round((req.duration or 0.01) * 1000.0, 2),
                packets_per_sec=pps,
                bytes_per_sec=bps,
                traffic_scope=req.traffic_scope or "EXTERNAL",
                is_external=(req.traffic_scope == "EXTERNAL"),
                source_type="LIVE",  # Strictly LIVE
            )
            db.add(event)
            db.commit()
            db.refresh(event)

        result = realtime_detection_service.score_single_event(event=event, db=db)
        return result

    except HTTPException:
        raise
    except ValueError as ve:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(ve),
        )
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Real-time detection failed: {str(e)}",
        )


@router.get("/detection/status")
def get_realtime_detection_status(
    session_only: Optional[bool] = Query(False, description="Filter to current session only"),
    session_id: Optional[str] = Query(None, description="Filter by session ID"),
    db: Session = Depends(get_db)
) -> Dict[str, Any]:
    """
    Returns current operational status, threshold used, session telemetry,
    and cumulative detection telemetry from the real-time anomaly detection engine.
    """
    from app.services.realtime_detection_service import realtime_detection_service
    try:
        return realtime_detection_service.get_detection_status(
            session_only=session_only or False,
            session_id=session_id,
            db=db,
        )
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to fetch real-time detection status: {str(e)}",
        )


@router.get("/detection/results")
def get_realtime_detection_results(
    limit: int = Query(50, ge=1, le=1000, description="Maximum number of detection records to return"),
    offset: int = Query(0, ge=0, description="Record pagination offset"),
    status_filter: Optional[str] = Query(None, description="Filter by decision: 'ANOMALOUS' or 'NORMAL'"),
    session_only: Optional[bool] = Query(False, description="Filter to current session only"),
    session_id: Optional[str] = Query(None, description="Filter by session ID"),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    """
    Returns recent real-time flow detection results with anomaly scores,
    threshold decisions, and flow parameters.
    Supports session isolation (Phase 14).
    """
    from app.services.realtime_detection_service import realtime_detection_service
    try:
        return realtime_detection_service.get_recent_results(
            limit=limit,
            offset=offset,
            status_filter=status_filter,
            session_only=session_only or False,
            session_id=session_id,
            db=db,
        )
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to fetch detection results: {str(e)}",
        )


# ============================================================================
# Phase 11: Real Alert Management Endpoints
# ============================================================================

@router.get("/alerts")
def get_alerts(
    limit: int = Query(50, ge=1, le=1000, description="Maximum number of alerts to return"),
    offset: int = Query(0, ge=0, description="Pagination offset"),
    status: Optional[str] = Query(None, description="Filter by status: 'OPEN', 'ACKNOWLEDGED', 'RESOLVED'"),
    severity: Optional[str] = Query(None, description="Filter by severity: 'MEDIUM', 'HIGH', 'CRITICAL'"),
    session_only: Optional[bool] = Query(False, description="Filter to current session only"),
    session_id: Optional[str] = Query(None, description="Filter by session ID"),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    """
    Returns paginated real alerts originating from authentic LIVE network events.
    Supports session isolation (Phase 14).
    """
    from app.services.alert_service import alert_service
    try:
        return alert_service.get_alerts(
            limit=limit,
            offset=offset,
            status_filter=status,
            severity_filter=severity,
            session_only=session_only or False,
            session_id=session_id,
            db=db,
        )
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to fetch alerts: {str(e)}",
        )


@router.get("/alerts/summary")
def get_alerts_summary(
    session_only: Optional[bool] = Query(False, description="Filter to current session only"),
    session_id: Optional[str] = Query(None, description="Filter by session ID"),
    db: Session = Depends(get_db)
) -> Dict[str, Any]:
    """
    Returns aggregated real alert metrics directly from the database:
    total_open, total_acknowledged, total_resolved, medium_count, high_count, critical_count.
    Supports session isolation (Phase 14).
    """
    from app.services.alert_service import alert_service
    try:
        return alert_service.get_alerts_summary(
            session_only=session_only or False,
            session_id=session_id,
            db=db,
        )
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to fetch alerts summary: {str(e)}",
        )
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to fetch alerts summary: {str(e)}",
        )


@router.get("/alerts/{alert_id}")
def get_alert_details(alert_id: str, db: Session = Depends(get_db)) -> Dict[str, Any]:
    """
    Returns full details of an individual alert and its linked authentic LIVE NetworkEvent.
    """
    from app.services.alert_service import alert_service
    try:
        details = alert_service.get_alert_details(alert_id=alert_id, db=db)
        if not details:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Alert '{alert_id}' not found.",
            )
        return details
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to fetch alert details: {str(e)}",
        )


@router.get("/alerts/{alert_id}/evidence")
def get_alert_evidence(alert_id: str, db: Session = Depends(get_db)) -> Dict[str, Any]:
    """
    Returns complete evidence package for one persisted alert (Phase 14).
    """
    from app.services.alert_service import alert_service
    try:
        evidence = alert_service.get_alert_evidence(alert_id=alert_id, db=db)
        if not evidence:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Alert '{alert_id}' not found.",
            )
        return evidence
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to fetch alert evidence: {str(e)}",
        )


@router.get("/alerts/{alert_id}/history")
def get_alert_history(alert_id: str, db: Session = Depends(get_db)) -> Dict[str, Any]:
    """
    Returns chronological audit history for an alert (Phase 14).
    """
    from app.services.alert_service import alert_service
    try:
        history = alert_service.get_alert_history(alert_id=alert_id, db=db)
        if not history:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Alert '{alert_id}' not found.",
            )
        return history
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to fetch alert history: {str(e)}",
        )


@router.post("/alerts/{alert_id}/acknowledge")
def acknowledge_alert(alert_id: str, db: Session = Depends(get_db)) -> Dict[str, Any]:
    """
    Acknowledge an OPEN alert, transitioning it to ACKNOWLEDGED state.
    """
    from app.services.alert_service import alert_service
    try:
        alert = alert_service.acknowledge_alert(alert_id=alert_id, db=db)
        return {
            "id": alert.id,
            "status": alert.status,
            "acknowledged_at": alert.acknowledged_at.isoformat() if alert.acknowledged_at else None,
            "message": "Alert acknowledged successfully.",
        }
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to acknowledge alert: {str(e)}",
        )


@router.post("/alerts/{alert_id}/resolve")
def resolve_alert(alert_id: str, db: Session = Depends(get_db)) -> Dict[str, Any]:
    """
    Resolve an OPEN or ACKNOWLEDGED alert, transitioning it to RESOLVED state.
    """
    from app.services.alert_service import alert_service
    try:
        alert = alert_service.resolve_alert(alert_id=alert_id, db=db)
        return {
            "id": alert.id,
            "status": alert.status,
            "resolved_at": alert.resolved_at.isoformat() if alert.resolved_at else None,
            "message": "Alert resolved successfully.",
        }
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to resolve alert: {str(e)}",
        )


@router.post("/alerts/{alert_id}/reopen")
def reopen_alert(alert_id: str, db: Session = Depends(get_db)) -> Dict[str, Any]:
    """
    Reopen an ACKNOWLEDGED or RESOLVED alert, transitioning it back to OPEN state.
    """
    from app.services.alert_service import alert_service
    try:
        alert = alert_service.reopen_alert(alert_id=alert_id, db=db)
        return {
            "id": alert.id,
            "status": alert.status,
            "message": "Alert reopened successfully.",
        }
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to reopen alert: {str(e)}",
        )





