import os
import pytest
from app.core.database import SessionLocal, Base, engine
from app.models.device import Device
from app.models.network_event import NetworkEvent
from app.services.ingestion_service import IngestionService, tracker


@pytest.fixture
def db_session():
    # Setup fresh tables
    Base.metadata.create_all(bind=engine)
    session = SessionLocal()
    yield session
    session.close()


def test_ingestion_pipeline_run(db_session):
    sample_path = "data/samples/sample_flows.csv"
    if not os.path.exists(sample_path):
        sample_path = "../data/samples/sample_flows.csv"

    service = IngestionService(db=db_session)
    result = service.run_pipeline(sample_path)

    assert result["status"] == "COMPLETE"
    assert result["events_stored"] > 0
    assert result["devices_found"] > 0

    stats = result["statistics"]
    assert stats["total_flows"] > 0
    assert stats["valid_flows"] > 0
    assert stats["unique_devices"] > 0
    assert stats["total_bytes"] > 0

    # Verify database persistence
    dev_count = db_session.query(Device).count()
    event_count = db_session.query(NetworkEvent).count()
    assert dev_count >= result["devices_found"]
    assert event_count >= result["events_stored"]

    # Verify device identification
    iot_device = db_session.query(Device).filter(Device.ip_address == "10.0.0.51").first()
    assert iot_device is not None
    assert iot_device.device_id == "DEV-IOT-07"
    assert iot_device.event_count > 0

    # Verify tracker state
    assert tracker.status == "COMPLETE"
    assert tracker.events_stored > 0
