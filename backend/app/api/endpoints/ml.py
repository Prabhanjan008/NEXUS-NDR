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


