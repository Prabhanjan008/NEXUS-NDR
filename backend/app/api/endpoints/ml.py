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

