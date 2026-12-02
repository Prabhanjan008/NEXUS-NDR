"""
NEXUS-NDR — Live Apps & Home Wi-Fi Device Scanner REST Endpoints
"""

from typing import Dict, Any
from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.services.live_discovery_service import live_discovery_service

router = APIRouter(prefix="/live", tags=["Live Apps & Wi-Fi Scanner"])


@router.get("/apps")
def get_live_apps(
    refresh: bool = Query(False, description="Bypass short 1.5s cache"),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    """Returns real Windows apps currently connected to the internet and which websites/services they are talking to."""
    return live_discovery_service.get_live_apps_traffic(db=db, force_refresh=refresh)


@router.get("/wifi-devices")
def get_wifi_devices(
    probe: bool = Query(False, description="Run fast active /24 subnet sweep to wake sleeping devices"),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    """Discovers all real devices connected to your local Wi-Fi network (router, laptop, phones, smart devices) and flags unknown devices."""
    return live_discovery_service.scan_wifi_devices(db=db, active_probe=probe)
