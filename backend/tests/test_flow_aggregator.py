import time
import pytest
from scapy.all import IP, TCP, UDP, ICMP
from fastapi.testclient import TestClient

from app.main import app
from app.core.database import SessionLocal
from app.models.network_event import NetworkEvent
from app.services.flow_aggregator import (
    FlowRecord,
    FlowAggregator,
    is_ip_internal,
)

client = TestClient(app)


def test_is_ip_internal():
    assert is_ip_internal("127.0.0.1") is True
    assert is_ip_internal("192.168.1.1") is True
    assert is_ip_internal("10.0.0.5") is True
    assert is_ip_internal("172.16.0.1") is True
    assert is_ip_internal("8.8.8.8") is False
    assert is_ip_internal("142.250.190.46") is False


def test_flow_record_metrics():
    flow = FlowRecord(
        source_ip="192.168.100.10",
        destination_ip="172.217.114.4",
        source_port=54321,
        destination_port=443,
        protocol="TCP",
        packet_count=10,
        byte_count=1500,
        first_seen=100.0,
        last_seen=102.0,
    )
    assert flow.duration == 2.0
    assert flow.packets_per_sec == 5.0
    assert flow.bytes_per_sec == 750.0
    assert flow.traffic_scope == "EXTERNAL"
    assert flow.key == ("192.168.100.10", "172.217.114.4", 54321, 443, "TCP")


def test_flow_aggregator_packet_processing():
    db = SessionLocal()
    aggregator = FlowAggregator(inactivity_timeout=0.2, db_session=db)

    # Synthetic scapy packet objects for deterministic unit testing
    pkt1 = IP(src="192.168.100.10", dst="1.1.1.1") / TCP(sport=50000, dport=443)
    pkt2 = IP(src="192.168.100.10", dst="1.1.1.1") / TCP(sport=50000, dport=443)
    pkt3 = IP(src="192.168.100.10", dst="8.8.8.8") / UDP(sport=5353, dport=53)

    aggregator.process_packet(pkt1)
    aggregator.process_packet(pkt2)
    aggregator.process_packet(pkt3)

    assert aggregator.packets_received == 3
    assert len(aggregator.active_flows) == 2

    # Flow 1 should have 2 packets
    key1 = ("192.168.100.10", "1.1.1.1", 50000, 443, "TCP")
    assert aggregator.active_flows[key1].packet_count == 2
    assert aggregator.active_flows[key1].byte_count == len(pkt1) + len(pkt2)

    # Wait for timeout and sweep
    time.sleep(0.3)
    completed = aggregator.sweep_timed_out_flows()
    assert len(completed) == 2
    assert len(aggregator.active_flows) == 0

    # Flush to database
    inserted = aggregator.flush_completed_to_database(db=db)
    assert inserted == 2

    # Verify rows in database
    latest_events = (
        db.query(NetworkEvent)
        .filter(NetworkEvent.source_type == "LIVE")
        .order_by(NetworkEvent.timestamp.desc())
        .limit(2)
        .all()
    )
    assert len(latest_events) == 2
    for ev in latest_events:
        assert ev.source_type == "LIVE"
        assert ev.packet_count in (1, 2)
        assert ev.duration is not None

    db.close()


def test_api_live_flow_endpoint():
    res = client.post(
        "/api/traffic/live-flow",
        json={"count": 5, "timeout": 3, "inactivity_timeout": 1.0}
    )
    assert res.status_code == 200
    data = res.json()
    assert data["status"] == "COMPLETE"
    assert data["source_type"] == "LIVE"
    assert data["sample_data_used"] is False
    assert "packets_captured" in data
    assert "flows_written_to_db" in data
