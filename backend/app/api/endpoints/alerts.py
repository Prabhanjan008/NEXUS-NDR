import logging
from typing import Optional, Dict, Any
from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.services.alert_service import alert_service

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/alerts", tags=["SOC Alert Investigation & Response"])


@router.get("", response_model=None)
@router.get("/", response_model=None)
def get_alerts(
    limit: int = Query(50, ge=1, le=1000, description="Maximum number of alerts to return"),
    offset: int = Query(0, ge=0, description="Pagination offset"),
    status: Optional[str] = Query(None, description="Filter by status: 'OPEN', 'ACKNOWLEDGED', 'RESOLVED'"),
    severity: Optional[str] = Query(None, description="Filter by severity: 'MEDIUM', 'HIGH', 'CRITICAL'"),
    session_only: Optional[bool] = Query(False, description="Filter to current session alerts only"),
    session_id: Optional[str] = Query(None, description="Filter by session ID"),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    """
    Returns paginated real alerts originating from authentic LIVE network events.
    Sorted strictly by CRITICAL -> HIGH -> MEDIUM, and newest first within each severity.
    Supports session isolation (Phase 14).
    """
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
        logger.error(f"Error fetching alerts: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to fetch alerts: {str(e)}",
        )


@router.get("/summary", response_model=None)
def get_alerts_summary(
    session_only: Optional[bool] = Query(False, description="Filter to current session alerts only"),
    session_id: Optional[str] = Query(None, description="Filter by session ID"),
    db: Session = Depends(get_db)
) -> Dict[str, Any]:
    """
    Returns aggregated real alert metrics directly from the database:
    CRITICAL, HIGH, MEDIUM, OPEN, ACKNOWLEDGED, RESOLVED.
    Supports session isolation (Phase 14).
    """
    try:
        return alert_service.get_alerts_summary(
            session_only=session_only or False,
            session_id=session_id,
            db=db,
        )
    except Exception as e:
        logger.error(f"Error fetching alert summary: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to fetch alerts summary: {str(e)}",
        )


@router.get("/{alert_id}", response_model=None)
def get_alert_details(alert_id: str, db: Session = Depends(get_db)) -> Dict[str, Any]:
    """
    Returns full details of an individual alert and its linked authentic LIVE NetworkEvent,
    including objective anomaly explanation.
    """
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
        logger.error(f"Error fetching alert details: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to fetch alert details: {str(e)}",
        )


@router.get("/{alert_id}/evidence", response_model=None)
def get_alert_evidence(alert_id: str, db: Session = Depends(get_db)) -> Dict[str, Any]:
    """
    Returns the complete evidence package for one persisted alert (Phase 14).
    Contains Alert Information, Network Flow, Flow Metrics, ML Evidence, Objective Explanation,
    and LIVE source verification.
    """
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
        logger.error(f"Error fetching alert evidence: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to fetch alert evidence: {str(e)}",
        )


@router.get("/{alert_id}/history", response_model=None)
def get_alert_history(alert_id: str, db: Session = Depends(get_db)) -> Dict[str, Any]:
    """
    Returns the chronological audit history for an alert (Phase 14).
    Ordering: chronological ascending (oldest first: ALERT_CREATED -> ACKNOWLEDGED -> RESOLVED -> REOPENED).
    """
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
        logger.error(f"Error fetching alert history: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to fetch alert history: {str(e)}",
        )


@router.post("/{alert_id}/acknowledge", response_model=None)
def acknowledge_alert(alert_id: str, db: Session = Depends(get_db)) -> Dict[str, Any]:
    """
    Acknowledge an OPEN alert, transitioning it to ACKNOWLEDGED state.
    """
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
        logger.error(f"Error acknowledging alert: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to acknowledge alert: {str(e)}",
        )


@router.post("/{alert_id}/resolve", response_model=None)
def resolve_alert(alert_id: str, db: Session = Depends(get_db)) -> Dict[str, Any]:
    """
    Resolve an OPEN or ACKNOWLEDGED alert, transitioning it to RESOLVED state.
    """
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
        logger.error(f"Error resolving alert: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to resolve alert: {str(e)}",
        )


@router.post("/{alert_id}/reopen", response_model=None)
def reopen_alert(alert_id: str, db: Session = Depends(get_db)) -> Dict[str, Any]:
    """
    Reopen an ACKNOWLEDGED or RESOLVED alert, transitioning it back to OPEN state.
    """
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
        logger.error(f"Error reopening alert: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to reopen alert: {str(e)}",
        )
