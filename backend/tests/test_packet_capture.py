import pytest
from fastapi.testclient import TestClient
from app.main import app
from app.services.packet_capture import (
    check_pcap_environment,
    list_network_interfaces,
    get_default_interface,
    capture_service,
)

client = TestClient(app)


def test_packet_capture_environment():
    env = check_pcap_environment()
    assert isinstance(env, dict)
    assert "scapy_installed" in env
    assert "pcap_available" in env
    assert "provider" in env
    assert env["scapy_installed"] is True
    assert env["pcap_available"] is True


def test_list_network_interfaces():
    ifaces = list_network_interfaces()
    assert isinstance(ifaces, list)
    assert len(ifaces) > 0
    first = ifaces[0]
    assert "name" in first
    assert "description" in first
    assert "ips" in first
    assert "is_active" in first


def test_get_default_interface():
    default_iface = get_default_interface()
    assert default_iface is not None
    assert isinstance(default_iface, str)


def test_api_packet_capture_status():
    res = client.get("/api/traffic/packet-capture/status")
    assert res.status_code == 200
    data = res.json()
    assert "is_running" in data
    assert "packets_captured" in data
    assert "environment" in data


def test_api_packet_capture_interfaces():
    res = client.get("/api/traffic/packet-capture/interfaces")
    assert res.status_code == 200
    data = res.json()
    assert "interfaces" in data
    assert "default_interface" in data
    assert len(data["interfaces"]) > 0


def test_api_packet_capture_lifecycle():
    # Start capture with timeout 2 seconds
    res_start = client.post(
        "/api/traffic/packet-capture/start",
        json={"count": 5, "timeout": 2}
    )
    assert res_start.status_code == 200
    data_start = res_start.json()
    assert data_start["status"] in ("STARTED", "ALREADY_RUNNING")

    # Stop capture
    res_stop = client.post("/api/traffic/packet-capture/stop")
    assert res_stop.status_code == 200
    data_stop = res_stop.json()
    assert data_stop["status"] in ("STOPPED", "NOT_RUNNING")
