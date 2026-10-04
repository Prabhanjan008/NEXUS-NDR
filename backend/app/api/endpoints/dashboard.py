from typing import Dict, Any, List
from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session
from sqlalchemy import func, desc

from app.core.database import get_db
from app.models.device import Device
from app.models.network_event import NetworkEvent
from app.models.anomaly import Anomaly
from app.models.model_config import ModelConfig
from app.services.ingestion_service import tracker

router = APIRouter(prefix="/dashboard", tags=["SOC Dashboard Telemetry"])


@router.get("/stats", response_model=Dict[str, Any])
def get_dashboard_stats(
    source_type: str = "LIVE",
    session_only: bool = False,
    db: Session = Depends(get_db)
):
    """
    Returns real, computed SOC statistics directly from PostgreSQL / SQLite.
    In production, strictly aggregates LIVE network traffic flows.
    Supports session isolation (Phase 14).
    """
    from app.services.session_service import session_service

    event_query = db.query(NetworkEvent)
    device_query = db.query(Device)
    if source_type and source_type.upper() != "ALL":
        event_query = event_query.filter(NetworkEvent.source_type == source_type.upper())
        device_query = device_query.filter(Device.source_type == source_type.upper())

    devices_count = device_query.count()
    hist_events_count = event_query.count()
    hist_total_bytes = event_query.with_entities(func.sum(NetworkEvent.byte_count)).scalar() or 0
    hist_total_packets = event_query.with_entities(func.sum(NetworkEvent.packet_count)).scalar() or 0

    internal_flows = event_query.filter(NetworkEvent.traffic_scope == "INTERNAL").count()
    external_flows = event_query.filter(NetworkEvent.traffic_scope == "EXTERNAL").count()

    latest_event = event_query.order_by(desc(NetworkEvent.timestamp)).first()
    last_ingestion_ts = latest_event.timestamp.isoformat() if latest_event and latest_event.timestamp else None

    # Top source devices
    top_devices_query = (
        device_query
        .order_by(desc(Device.event_count))
        .limit(5)
        .all()
    )
    top_devices = [
        {
            "device_id": d.device_id or f"DEV-{d.ip_address.replace('.', '-')}",
            "ip_address": d.ip_address,
            "event_count": d.event_count,
            "bytes_sent": d.bytes_sent,
            "status": d.status,
        }
        for d in top_devices_query
    ]

    # Active ML model query
    active_model = (
        db.query(ModelConfig)
        .filter(ModelConfig.is_active == True)
        .order_by(ModelConfig.trained_at.desc())
        .first()
    )
    if active_model:
        anomaly_count = db.query(Anomaly).filter(Anomaly.model_version == active_model.model_version).count()
        ml_status = "ACTIVE"
        ml_note = f"{active_model.algorithm} ({active_model.model_version}) Active — {anomaly_count} Statistical Outliers"
    else:
        ml_status = "STANDBY"
        ml_note = "Awaiting Phase 8: Isolation Forest Training"

    # Monitoring Session Telemetry
    session_data = session_service.get_session_telemetry(db=db)
    active_session = session_service.get_active_session(db=db)

    # Determine counts: if session_only requested or session is RUNNING, report session counts as primary
    if session_only or (active_session and active_session.status == "RUNNING"):
        events_count = session_data["flow_count"]
        total_bytes = session_data["byte_count"]
        total_packets = session_data["packet_count"]
    else:
        events_count = hist_events_count
        total_bytes = hist_total_bytes
        total_packets = hist_total_packets

    return {
        "status": "online",
        "source_type": source_type.upper() if source_type else "LIVE",
        "devices_count": devices_count,
        "events_count": events_count,
        "total_bytes": int(total_bytes),
        "total_packets": int(total_packets),
        "internal_flows": internal_flows,
        "external_flows": external_flows,
        "last_ingestion": last_ingestion_ts or tracker.completed_at,
        "traffic_pipeline_status": "ACTIVE" if events_count > 0 else "READY",
        "ml_engine_status": ml_status,
        "ml_engine_note": ml_note,
        "top_devices": top_devices,
        "session": session_data,
        "historical": {
            "total_flows": hist_events_count,
            "total_bytes": int(hist_total_bytes),
            "total_packets": int(hist_total_packets),
            "total_anomalies": anomaly_count if active_model else 0,
        },
    }

