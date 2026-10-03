import time
import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.services.flow_aggregator import live_monitor

client = TestClient(app)


def test_live_monitor_initial_status():
    """Verify continuous live monitor initial state."""
    status = live_monitor.get_status()
    assert status["status"] in ("STOPPED", "RUNNING")
    assert "packets_received" in status
    assert "active_flows" in status
    assert "completed_flows" in status
    assert "flows_written_to_database" in status
    assert "capture_duration_sec" in status
    assert status["source_type"] == "LIVE"


def test_live_monitor_api_endpoints():
    """Test start, duplicate prevention, status check, and graceful stop via FastAPI."""
    # 1. Check status
    res = client.get("/api/traffic/live-monitor/status")
    assert res.status_code == 200
    data = res.json()
    assert data["source_type"] == "LIVE"

    # 2. Start monitor
    start_res = client.post(
        "/api/traffic/live-monitor/start",
        json={"inactivity_timeout": 1.5}
    )
    assert start_res.status_code == 200
    start_data = start_res.json()
    assert start_data["status"] == "RUNNING"
    assert start_data["selected_interface"] is not None

    # 3. Test duplicate capture prevention (Requirement 10)
    dup_res = client.post(
        "/api/traffic/live-monitor/start",
        json={"inactivity_timeout": 1.5}
    )
    assert dup_res.status_code == 200
    dup_data = dup_res.json()
    assert dup_data["status"] == "RUNNING"
    assert "already active" in dup_data.get("message", "").lower()

    # Let monitor capture any background traffic for 2 seconds
    time.sleep(2.0)

    # 4. Check status during capture
    st_res = client.get("/api/traffic/live-monitor/status")
    assert st_res.status_code == 200
    st_data = st_res.json()
    assert st_data["status"] == "RUNNING"
    assert st_data["capture_duration_sec"] >= 1.5

    # 5. Stop monitor gracefully (Requirement 6)
    stop_res = client.post("/api/traffic/live-monitor/stop")
    assert stop_res.status_code == 200
    stop_data = stop_res.json()
    assert stop_data["status"] == "STOPPED"
    assert stop_data["active_flows"] == 0
    assert stop_data["capture_duration_sec"] > 0
    assert stop_data["source_type"] == "LIVE"
