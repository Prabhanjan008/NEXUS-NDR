from typing import Dict, Any, Optional
from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.services.ml_feature_service import ml_feature_service

router = APIRouter(prefix="/ml", tags=["Machine Learning Pipeline"])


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
