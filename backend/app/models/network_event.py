import uuid
from datetime import datetime
from sqlalchemy import Column, String, Integer, BigInteger, Float, Boolean, DateTime, ForeignKey
from sqlalchemy.orm import relationship
from app.core.database import Base


class NetworkEvent(Base):
    __tablename__ = "network_events"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    timestamp = Column(DateTime, default=datetime.utcnow, index=True, nullable=False)
    source_device_id = Column(String(36), ForeignKey("devices.id"), nullable=False)
    source_ip = Column(String(45), nullable=False)
    destination_ip = Column(String(45), nullable=False)
    source_port = Column(Integer, nullable=True)
    destination_port = Column(Integer, nullable=True)
    protocol = Column(String(16), nullable=False)  # TCP, UDP, ICMP
    packet_count = Column(Integer, nullable=False)
    byte_count = Column(BigInteger, nullable=False)
    duration = Column(Float, default=0.0, nullable=True)  # duration in seconds
    duration_ms = Column(Float, default=0.0, nullable=False)
    packets_per_sec = Column(Float, default=0.0, nullable=False)
    bytes_per_sec = Column(Float, default=0.0, nullable=False)
    traffic_scope = Column(String(16), default="INTERNAL", nullable=False)  # INTERNAL, EXTERNAL, MIXED, UNKNOWN
    is_external = Column(Boolean, default=False, nullable=False)
    source_type = Column(String(16), default="LIVE", nullable=False, index=True)  # LIVE, TEST
    session_id = Column(String(36), ForeignKey("monitoring_sessions.id", ondelete="SET NULL"), nullable=True, index=True)

    # Relationships
    device = relationship("Device", back_populates="events")
    anomaly = relationship("Anomaly", back_populates="event", uselist=False)
    alert = relationship("Alert", back_populates="event", uselist=False)
    session = relationship("MonitoringSession", back_populates="events")

