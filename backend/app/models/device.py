from datetime import datetime
from sqlalchemy import Column, String, Float, Integer, BigInteger, DateTime
from sqlalchemy.orm import relationship
from app.core.database import Base


class Device(Base):
    __tablename__ = "devices"

    id = Column(String(36), primary_key=True, index=True)
    ip_address = Column(String(45), unique=True, index=True, nullable=False)
    mac_address = Column(String(17), nullable=True)
    hostname = Column(String(128), nullable=False)
    device_type = Column(String(64), nullable=False)  # IOT_GATEWAY, WORKSTATION, SERVER, etc.
    device_id = Column(String(64), index=True, nullable=True)
    first_seen = Column(DateTime, default=datetime.utcnow, nullable=False)
    last_seen = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow, nullable=False)
    risk_score = Column(Float, default=0.0, nullable=False)
    anomaly_count = Column(Integer, default=0, nullable=False)
    event_count = Column(Integer, default=0, nullable=False)
    bytes_sent = Column(BigInteger, default=0, nullable=False)
    packets_sent = Column(Integer, default=0, nullable=False)
    unique_destinations = Column(Integer, default=0, nullable=False)
    status = Column(String(32), default="ACTIVE", nullable=False)  # ACTIVE, ISOLATED, INVESTIGATING
    source_type = Column(String(16), default="LIVE", nullable=False, index=True)  # LIVE, TEST

    # Relationships
    events = relationship("NetworkEvent", back_populates="device", cascade="all, delete-orphan")
    anomalies = relationship("Anomaly", back_populates="device", cascade="all, delete-orphan")
    alerts = relationship("Alert", back_populates="device", cascade="all, delete-orphan")
