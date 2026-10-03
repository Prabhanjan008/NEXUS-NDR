from datetime import datetime
from typing import Optional, List, Dict, Any
from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel
from sqlalchemy.orm import Session
from sqlalchemy import desc

from app.core.database import get_db
from app.models.device import Device
from app.models.network_event import NetworkEvent
from app.schemas.device import DeviceResponse
from app.schemas.network_event import NetworkEventResponse

router = APIRouter(prefix="/devices", tags=["Device Inventory & Monitoring"])


class PaginatedDevicesResponse(BaseModel):
    total: int
    page: int
    limit: int
    total_pages: int
    items: List[DeviceResponse]


class DeviceDetailResponse(BaseModel):
    id: str
    device_id: Optional[str] = None
    ip_address: str
    first_seen: datetime
    last_seen: datetime
    event_count: int = 0
    unique_destinations: int = 0
    bytes_sent: int = 0
    packets_sent: int = 0
    device: DeviceResponse
    recent_events: List[NetworkEventResponse]


@router.get("", response_model=PaginatedDevicesResponse)
def list_devices(
    page: int = Query(1, ge=1, description="Page number"),
    limit: int = Query(50, ge=1, le=200, description="Items per page"),
    search: Optional[str] = Query(None, description="Search by IP, hostname, or Device ID"),
    source_type: Optional[str] = Query("LIVE", description="Filter by source type: LIVE, TEST, or ALL"),
    db: Session = Depends(get_db),
):
    """
    Retrieves the monitored enterprise device inventory with real aggregated metrics.
    Defaults to LIVE production devices.
    """
    query = db.query(Device)

    if source_type and source_type.upper() != "ALL":
        query = query.filter(Device.source_type == source_type.upper())

    if search:
        s = f"%{search.strip()}%"
        query = query.filter(
            (Device.ip_address.ilike(s)) | (Device.hostname.ilike(s)) | (Device.device_id.ilike(s))
        )

    total = query.count()
    total_pages = max(1, (total + limit - 1) // limit)
    offset = (page - 1) * limit

    items = query.order_by(desc(Device.event_count)).offset(offset).limit(limit).all()

    return {
        "total": total,
        "page": page,
        "limit": limit,
        "total_pages": total_pages,
        "items": items,
    }


@router.get("/{device_id}", response_model=DeviceDetailResponse)
def get_device(device_id: str, db: Session = Depends(get_db)):
    """
    Retrieves a single device's profile and its recent communication history.
    """
    dev = (
        db.query(Device)
        .filter((Device.id == device_id) | (Device.device_id == device_id) | (Device.ip_address == device_id))
        .first()
    )

    if not dev:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Device not found with identifier: {device_id}"
        )

    recent_events = (
        db.query(NetworkEvent)
        .filter(NetworkEvent.source_device_id == dev.id)
        .order_by(desc(NetworkEvent.timestamp))
        .limit(20)
        .all()
    )

    return {
        "id": dev.id,
        "device_id": dev.device_id,
        "ip_address": dev.ip_address,
        "first_seen": dev.first_seen,
        "last_seen": dev.last_seen,
        "event_count": dev.event_count,
        "unique_destinations": dev.unique_destinations,
        "bytes_sent": dev.bytes_sent,
        "packets_sent": dev.packets_sent,
        "device": dev,
        "recent_events": recent_events,
    }
