import os
import pytest
from fastapi.testclient import TestClient
from app.main import app
from app.services.ingestion_service import IngestionService
from app.core.database import SessionLocal

client = TestClient(app)


@pytest.fixture(autouse=True)
def seed_data():
    sample_path = "data/samples/sample_flows.csv"
    if not os.path.exists(sample_path):
        sample_path = "../data/samples/sample_flows.csv"
    
    db = SessionLocal()
    service = IngestionService(db=db)
    service.run_pipeline(sample_path)
    db.close()


def test_api_traffic_pagination():
    res = client.get("/api/traffic?page=1&limit=10")
    assert res.status_code == 200
    data = res.json()
    assert "total" in data
    assert "items" in data
    assert len(data["items"]) <= 10
    assert data["page"] == 1


def test_api_traffic_filters():
    # Filter by protocol
    res_tcp = client.get("/api/traffic?protocol=TCP")
    assert res_tcp.status_code == 200
    data_tcp = res_tcp.json()
    assert all(item["protocol"] == "TCP" for item in data_tcp["items"])

    # Filter by scope
    res_ext = client.get("/api/traffic?traffic_scope=EXTERNAL")
    assert res_ext.status_code == 200
    data_ext = res_ext.json()
    assert all(item["traffic_scope"] == "EXTERNAL" for item in data_ext["items"])


def test_api_traffic_analytics():
    res = client.get("/api/traffic/analytics")
    assert res.status_code == 200
    data = res.json()
    assert data["total_events"] > 0
    assert data["total_bytes"] > 0
    assert "protocol_distribution" in data
    assert "top_source_devices" in data


def test_api_ingestion_status():
    res = client.get("/api/traffic/ingestion/status")
    assert res.status_code == 200
    data = res.json()
    assert "status" in data
    assert "rows_processed" in data


def test_api_devices_list():
    res = client.get("/api/devices")
    assert res.status_code == 200
    data = res.json()
    assert data["total"] > 0
    assert len(data["items"]) > 0

    first_dev = data["items"][0]
    # Test device detail
    dev_id = first_dev["id"]
    res_det = client.get(f"/api/devices/{dev_id}")
    assert res_det.status_code == 200
    det = res_det.json()
    assert det["device"]["id"] == dev_id
    assert "recent_events" in det


def test_api_dashboard_stats():
    res = client.get("/api/dashboard/stats")
    assert res.status_code == 200
    data = res.json()
    assert data["devices_count"] > 0
    assert data["events_count"] > 0
    assert data["ml_engine_status"] in ("STANDBY", "ACTIVE")
