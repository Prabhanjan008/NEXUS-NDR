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
    file_path: str = Field(..., description="Path to network-flow CSV file")
    dataset_type: Optional[str] = Field(default=None, description="Schema profile: CIC-IDS2017, standard, zeek, or generic")
    source_type: Optional[str] = Field(default=None, description="Data origin: LIVE or TEST")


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
        result = service.run_pipeline(
            file_path=request.file_path,
            dataset_type=request.dataset_type,
            source_type=request.source_type
        )
        return result
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Ingestion failed: {str(e)}"
        )


@router.post("/capture-live", response_model=IngestResponse, status_code=status.HTTP_200_OK)
def capture_live_traffic(db: Session = Depends(get_db)):
    """
    Captures actual active TCP/UDP network connections from this host machine and ingests them as LIVE traffic.
    """
    from app.services.live_collector import capture_host_network_flows
    try:
        csv_path = capture_host_network_flows("data/raw/live_capture.csv")
        service = IngestionService(db=db)
        result = service.run_pipeline(csv_path, dataset_type="standard", source_type="LIVE")
        return result
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Live network capture failed: {str(e)}"
        )


@router.post("/simulate-attacks", tags=["Traffic Analytics & Ingestion"])
def simulate_attacks(db: Session = Depends(get_db)):
    """
    Runs the Red-Team Adversarial Threat Simulation and ingests realistic cyber attacks into the live session.
    """
    import subprocess
    import sys
    try:
        script_path = os.path.abspath("backend/run_threat_simulation.py")
        if not os.path.exists(script_path):
            script_path = os.path.abspath("run_threat_simulation.py")
        res = subprocess.run([sys.executable, script_path], capture_output=True, text=True, timeout=30)
        return {"status": "SUCCESS", "message": "Adversarial threat campaign loaded into live session", "output": res.stdout[:500]}
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Simulation failed: {str(e)}")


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
    source_type: Optional[str] = Query("LIVE", description="Filter by source type: LIVE, TEST, or ALL"),
    session_only: Optional[bool] = Query(False, description="Filter to current active session only"),
    session_id: Optional[str] = Query(None, description="Filter by monitoring session ID"),
    db: Session = Depends(get_db),
):
    """
    Retrieves paginated network flow records with optional filtering.
    Defaults to LIVE production traffic only. Supports session isolation (Phase 14).
    """
    query = db.query(NetworkEvent)

    if source_type and source_type.upper() != "ALL":
        query = query.filter(NetworkEvent.source_type == source_type.upper())
    if session_id:
        query = query.filter(NetworkEvent.session_id == session_id)
    elif session_only:
        from app.services.session_service import session_service
        active = session_service.get_active_session(db=db)
        if active:
            query = query.filter(NetworkEvent.session_id == active.id)
        else:
            query = query.filter(NetworkEvent.session_id == "__NONE__")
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
def get_traffic_analytics(
    source_type: Optional[str] = Query("LIVE", description="Filter by source type: LIVE, TEST, or ALL"),
    session_only: Optional[bool] = Query(False, description="Filter to current active session only"),
    session_id: Optional[str] = Query(None, description="Filter by monitoring session ID"),
    db: Session = Depends(get_db)
):
    """
    Calculates aggregated network traffic metrics for LIVE production traffic:
    Protocol distribution, internal vs external volumes, and top communicating devices.
    Supports session isolation (Phase 14).
    """
    base_query = db.query(NetworkEvent)
    if source_type and source_type.upper() != "ALL":
        base_query = base_query.filter(NetworkEvent.source_type == source_type.upper())

    if session_id:
        base_query = base_query.filter(NetworkEvent.session_id == session_id)
    elif session_only:
        from app.services.session_service import session_service
        active = session_service.get_active_session(db=db)
        if active:
            base_query = base_query.filter(NetworkEvent.session_id == active.id)
        else:
            base_query = base_query.filter(NetworkEvent.session_id == "__NONE__")

    total_events = base_query.count()
    total_bytes = base_query.with_entities(func.sum(NetworkEvent.byte_count)).scalar() or 0
    total_packets = base_query.with_entities(func.sum(NetworkEvent.packet_count)).scalar() or 0

    internal_flows = base_query.filter(NetworkEvent.traffic_scope == "INTERNAL").count()
    external_flows = base_query.filter(NetworkEvent.traffic_scope == "EXTERNAL").count()

    # Protocol breakdown
    proto_query = (
        base_query.with_entities(NetworkEvent.protocol, func.count(NetworkEvent.id))
        .group_by(NetworkEvent.protocol)
        .order_by(desc(func.count(NetworkEvent.id)))
        .all()
    )
    protocol_distribution = [{"protocol": proto, "count": count} for proto, count in proto_query]

    # Top source devices by byte volume
    top_sources_query = (
        base_query.with_entities(NetworkEvent.source_ip, func.count(NetworkEvent.id), func.sum(NetworkEvent.byte_count))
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
            "device_id": dev.device_id if dev and dev.device_id else f"DEV-{ip.replace('.', '-')}",
            "events": count,
            "total_bytes": int(b_sum or 0)
        })

    # Top destination endpoints
    top_dest_query = (
        base_query.with_entities(NetworkEvent.destination_ip, func.count(NetworkEvent.id))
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


# ============================================================================
# PHASE 4: REAL PYTHON PACKET CAPTURE (SCAPY)
# ============================================================================

class PacketCaptureStartRequest(BaseModel):
    iface: Optional[str] = Field(default=None, description="Network interface name (e.g. 'Wi-Fi')")
    count: Optional[int] = Field(default=20, description="Packet count limit (0 for continuous)")
    timeout: Optional[int] = Field(default=15, description="Timeout in seconds")


@router.get("/packet-capture/status", tags=["Packet Capture"])
def get_packet_capture_status():
    """Returns real-time status and telemetry of Scapy packet capture engine."""
    from app.services.packet_capture import capture_service
    return capture_service.get_status()


@router.get("/packet-capture/interfaces", tags=["Packet Capture"])
def get_packet_capture_interfaces():
    """Lists all detected host network interfaces with their addresses and active status."""
    from app.services.packet_capture import list_network_interfaces, get_default_interface
    return {
        "interfaces": list_network_interfaces(),
        "default_interface": get_default_interface(),
    }


@router.post("/packet-capture/start", tags=["Packet Capture"])
def start_packet_capture(req: PacketCaptureStartRequest = PacketCaptureStartRequest()):
    """Starts asynchronous real packet capture using Scapy and sniff(..., store=False)."""
    from app.services.packet_capture import capture_service
    try:
        res = capture_service.start_capture(
            iface=req.iface,
            count=req.count or 0,
            timeout=req.timeout,
            blocking=False,
        )
        return res
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Failed to start packet capture: {str(e)}"
        )


@router.post("/packet-capture/stop", tags=["Packet Capture"])
def stop_packet_capture():
    """Stops the active Scapy packet capture engine."""
    from app.services.packet_capture import capture_service
    return capture_service.stop_capture()


# ============================================================================
# PHASE 5: REAL PACKET-TO-FLOW ENGINE
# ============================================================================

class LiveFlowRequest(BaseModel):
    iface: Optional[str] = Field(default=None, description="Network interface name")
    count: Optional[int] = Field(default=20, description="Number of packets to capture and aggregate")
    timeout: Optional[int] = Field(default=8, description="Capture timeout in seconds")
    inactivity_timeout: Optional[float] = Field(default=2.0, description="Flow inactivity timeout in seconds")


@router.post("/live-flow", tags=["Packet to Flow"])
def execute_live_flow_engine(req: LiveFlowRequest = LiveFlowRequest(), db: Session = Depends(get_db)):
    """
    Executes Phase 5 Real Packet-to-Flow capture:
    Sniffs real packets, aggregates by 5-tuple, calculates metrics,
    and commits completed flows into the database as LIVE NetworkEvents.
    """
    from app.services.flow_aggregator import run_live_flow_engine
    try:
        res = run_live_flow_engine(
            iface=req.iface,
            packet_count=req.count or 20,
            timeout_sec=req.timeout or 8,
            inactivity_timeout=req.inactivity_timeout or 2.0,
            db=db,
        )
        return res
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Live flow engine failed: {str(e)}"
        )


# ============================================================================
# PHASE 6: CONTINUOUS LIVE MONITORING PIPELINE
# ============================================================================

class LiveMonitorStartRequest(BaseModel):
    iface: Optional[str] = Field(default=None, description="Target network interface name")
    inactivity_timeout: Optional[float] = Field(default=2.0, description="Flow inactivity timeout in seconds")


@router.get("/live-monitor/status", tags=["Continuous Live Monitor"])
def get_live_monitor_status(db: Session = Depends(get_db)):
    """
    Returns real-time operational status and metrics of continuous live monitor.
    States: STOPPED, STARTING, RUNNING, STOPPING, ERROR.
    Includes active session telemetry (Phase 14).
    """
    from app.services.flow_aggregator import live_monitor
    from app.services.session_service import session_service
    status_data = live_monitor.get_status()
    session_data = session_service.get_session_telemetry(db=db)
    status_data["session"] = session_data
    return status_data


@router.get("/live-monitor/session", tags=["Continuous Live Monitor"])
def get_live_monitor_session(session_id: Optional[str] = None, db: Session = Depends(get_db)):
    """
    Returns current or latest isolated monitoring session telemetry (Phase 14).
    All numbers originate strictly from authentic persisted session data.
    """
    from app.services.session_service import session_service
    return session_service.get_session_telemetry(session_id=session_id, db=db)


@router.post("/live-monitor/start", tags=["Continuous Live Monitor"])
def start_live_monitor(req: LiveMonitorStartRequest = LiveMonitorStartRequest()):
    """
    Starts continuous live network flow monitoring on the selected interface.
    Prevents duplicate capture sessions if already running.
    """
    from app.services.flow_aggregator import live_monitor
    try:
        res = live_monitor.start_monitoring(
            iface=req.iface,
            inactivity_timeout=req.inactivity_timeout or 2.0,
        )
        return res
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Failed to start continuous live monitor: {str(e)}"
        )


@router.post("/live-monitor/stop", tags=["Continuous Live Monitor"])
def stop_live_monitor():
    """
    Gracefully stops continuous live monitor, sweeps all active flows,
    flushes completed flows into the database, and closes resources.
    """
    from app.services.flow_aggregator import live_monitor
    return live_monitor.stop_monitoring()



