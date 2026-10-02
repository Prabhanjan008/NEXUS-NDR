from datetime import datetime
from sqlalchemy import Column, String, Text, DateTime, ForeignKey
from sqlalchemy.orm import relationship
from app.core.database import Base


class Alert(Base):
    __tablename__ = "alerts"

    id = Column(String(32), primary_key=True)  # E.g. ALT-2026-0042
    anomaly_id = Column(String(36), ForeignKey("anomalies.id"), nullable=False, unique=True)
    device_id = Column(String(36), ForeignKey("devices.id"), nullable=False)
    timestamp = Column(DateTime, default=datetime.utcnow, index=True, nullable=False)
    severity = Column(String(16), nullable=False)  # LOW, MEDIUM, HIGH, CRITICAL
    status = Column(String(32), default="OPEN", nullable=False)  # OPEN, INVESTIGATING, RESOLVED, FALSE_POSITIVE
    title = Column(String(255), nullable=False)
    summary = Column(Text, nullable=False)
    observed_behavior = Column(Text, nullable=False)
    baseline_behavior = Column(Text, nullable=False)
    assigned_analyst = Column(String(64), nullable=True)
    analyst_notes = Column(Text, nullable=True)
    resolved_at = Column(DateTime, nullable=True)

    # Relationships
    anomaly = relationship("Anomaly", back_populates="alert")
    device = relationship("Device", back_populates="alerts")
