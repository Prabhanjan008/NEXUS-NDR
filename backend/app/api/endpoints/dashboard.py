from typing import Dict, Any, List
from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session
from sqlalchemy import func, desc

from app.core.database import get_db
from app.models.device import Device
from app.models.network_event import NetworkEvent
from app.services.ingestion_service import tracker

router = APIRouter(prefix="/dashboard", tags=["SOC Dashboard Telemetry"])


@router.get("/stats", response_model=Dict[str, Any])
def get_dashboard_stats(db: Session = Depends(get_db)):
    """
    Returns real, computed SOC statistics directly from PostgreSQL / SQLite:
    Devices, Network Events, Volume, Ingestion state, and ML component status.
    """
    devices_count = db.query(func.count(Device.id)).scalar() or 0
    events_count = db.query(func.count(NetworkEvent.id)).scalar() or 0
    total_bytes = db.query(func.sum(NetworkEvent.byte_count)).scalar() or 0
    total_packets = db.query(func.sum(NetworkEvent.packet_count)).scalar() or 0

    internal_flows = db.query(func.count(NetworkEvent.id)).filter(NetworkEvent.traffic_scope == "INTERNAL").scalar() or 0
    external_flows = db.query(func.count(NetworkEvent.id)).filter(NetworkEvent.traffic_scope == "EXTERNAL").scalar() or 0

    latest_event = db.query(NetworkEvent.timestamp).order_by(desc(NetworkEvent.timestamp)).first()
    last_ingestion_ts = latest_event[0].isoformat() if latest_event else None

    # Top source devices
    top_devices_query = (
        db.query(Device)
        .order_by(desc(Device.event_count))
        .limit(5)
        .all()
    )
    top_devices = [
        {
            "device_id": d.device_id or d.hostname,
            "ip_address": d.ip_address,
            "event_count": d.event_count,
            "bytes_sent": d.bytes_sent,
            "status": d.status,
        }
        for d in top_devices_query
    ]

    return {
        "status": "online",
        "devices_count": devices_count,
        "events_count": events_count,
        "total_bytes": int(total_bytes),
        "total_packets": int(total_packets),
        "internal_flows": internal_flows,
        "external_flows": external_flows,
        "last_ingestion": last_ingestion_ts or tracker.completed_at,
        "traffic_pipeline_status": "ACTIVE" if events_count > 0 else "READY",
        "ml_engine_status": "STANDBY",
        "ml_engine_note": "Awaiting Phase 4: AI Anomaly Detection",
        "top_devices": top_devices,
    }
