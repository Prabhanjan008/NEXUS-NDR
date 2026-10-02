import os
from typing import Optional, List, Dict, Any
from datetime import datetime
from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session
from sqlalchemy import func, desc

from app.core.database import get_db
from app.models.network_event import NetworkEvent
from app.models.device import Device
from app.schemas.network_event import NetworkEventResponse, PaginatedEventsResponse
from app.services.ingestion_service import IngestionService, tracker, IngestionStatusTracker

router = APIRouter(prefix="/traffic", tags=["Traffic Analytics & Ingestion"])


class IngestRequest(BaseModel):
    file_path: str = Field(default="data/samples/sample_flows.csv", description="Path to network-flow CSV file")
    dataset_type: Optional[str] = Field(default=None, description="Schema profile: CIC-IDS2017, standard, zeek, or generic")


class IngestResponse(BaseModel):
    status: str
    dataset: str
    events_stored: int
    devices_found: int
    statistics: Dict[str, Any]


@router.post("/ingest", response_model=IngestResponse, status_code=status.HTTP_200_OK)
def trigger_ingest(request: IngestRequest, db: Session = Depends(get_db)):
    """
    Triggers network flow dataset ingestion and feature engineering.
    Restricted to datasets located in approved data directories.
    """
    service = IngestionService(db=db)
    try:
        result = service.run_pipeline(file_path=request.file_path, dataset_type=request.dataset_type)
        return result
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Ingestion failed: {str(e)}"
        )


@router.post("/capture-live", response_model=IngestResponse, status_code=status.HTTP_200_OK)
def capture_live_traffic(db: Session = Depends(get_db)):
    """
    Captures actual active TCP/UDP network connections from this host machine and ingests them into the database.
    """
    from app.services.live_collector import capture_host_network_flows
    try:
        csv_path = capture_host_network_flows("data/raw/live_capture.csv")
        service = IngestionService(db=db)
        result = service.run_pipeline(csv_path, dataset_type="standard")
        return result
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Live network capture failed: {str(e)}"
        )


@router.get("/ingestion/status", response_model=Dict[str, Any])
def get_ingestion_status():
    """
    Returns the current status, statistics, and metadata of the ingestion pipeline.
    """
    return tracker.to_dict()


@router.get("", response_model=PaginatedEventsResponse)
def get_traffic_flows(
    page: int = Query(1, ge=1, description="Page number"),
    limit: int = Query(50, ge=1, le=500, description="Items per page"),
    device_id: Optional[str] = Query(None, description="Filter by device ID or source IP"),
    protocol: Optional[str] = Query(None, description="Filter by protocol (TCP, UDP, ICMP)"),
    traffic_scope: Optional[str] = Query(None, description="Filter by scope: INTERNAL or EXTERNAL"),
    db: Session = Depends(get_db),
):
    """
    Retrieves paginated network flow records with optional filtering.
    """
    query = db.query(NetworkEvent)

    if device_id:
        query = query.filter((NetworkEvent.source_device_id == device_id) | (NetworkEvent.source_ip == device_id))
    if protocol:
        query = query.filter(NetworkEvent.protocol == protocol.upper())
    if traffic_scope:
        query = query.filter(NetworkEvent.traffic_scope == traffic_scope.upper())

    total = query.count()
    total_pages = max(1, (total + limit - 1) // limit)
    offset = (page - 1) * limit

    items = query.order_by(desc(NetworkEvent.timestamp)).offset(offset).limit(limit).all()

    return {
        "total": total,
        "page": page,
        "limit": limit,
        "total_pages": total_pages,
        "items": items,
    }


@router.get("/analytics", response_model=Dict[str, Any])
def get_traffic_analytics(db: Session = Depends(get_db)):
    """
    Calculates aggregated network traffic metrics:
    Protocol distribution, internal vs external volumes, and top communicating devices.
    """
    total_events = db.query(func.count(NetworkEvent.id)).scalar() or 0
    total_bytes = db.query(func.sum(NetworkEvent.byte_count)).scalar() or 0
    total_packets = db.query(func.sum(NetworkEvent.packet_count)).scalar() or 0

    internal_flows = db.query(func.count(NetworkEvent.id)).filter(NetworkEvent.traffic_scope == "INTERNAL").scalar() or 0
    external_flows = db.query(func.count(NetworkEvent.id)).filter(NetworkEvent.traffic_scope == "EXTERNAL").scalar() or 0

    # Protocol breakdown
    proto_query = (
        db.query(NetworkEvent.protocol, func.count(NetworkEvent.id))
        .group_by(NetworkEvent.protocol)
        .order_by(desc(func.count(NetworkEvent.id)))
        .all()
    )
    protocol_distribution = [{"protocol": proto, "count": count} for proto, count in proto_query]

    # Top source devices by byte volume
    top_sources_query = (
        db.query(NetworkEvent.source_ip, func.count(NetworkEvent.id), func.sum(NetworkEvent.byte_count))
        .group_by(NetworkEvent.source_ip)
        .order_by(desc(func.sum(NetworkEvent.byte_count)))
        .limit(5)
        .all()
    )
    top_sources = []
    for ip, count, b_sum in top_sources_query:
        dev = db.query(Device).filter(Device.ip_address == ip).first()
        top_sources.append({
            "ip": ip,
            "device_id": dev.device_id if dev and dev.device_id else "UNKNOWN",
            "events": count,
            "total_bytes": int(b_sum or 0)
        })

    # Top destination endpoints
    top_dest_query = (
        db.query(NetworkEvent.destination_ip, func.count(NetworkEvent.id))
        .group_by(NetworkEvent.destination_ip)
        .order_by(desc(func.count(NetworkEvent.id)))
        .limit(5)
        .all()
    )
    top_destinations = [{"ip": ip, "count": count} for ip, count in top_dest_query]

    return {
        "total_events": total_events,
        "total_bytes": int(total_bytes),
        "total_packets": int(total_packets),
        "internal_flows": internal_flows,
        "external_flows": external_flows,
        "protocol_distribution": protocol_distribution,
        "top_source_devices": top_sources,
        "top_destinations": top_destinations,
    }
