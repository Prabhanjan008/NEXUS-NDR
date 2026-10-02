import uuid
from datetime import datetime
from sqlalchemy import Column, String, Float, DateTime, ForeignKey, JSON
from sqlalchemy.orm import relationship
from app.core.database import Base


class Anomaly(Base):
    __tablename__ = "anomalies"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    event_id = Column(String(36), ForeignKey("network_events.id"), nullable=True)
    device_id = Column(String(36), ForeignKey("devices.id"), nullable=False)
    timestamp = Column(DateTime, default=datetime.utcnow, index=True, nullable=False)
    anomaly_score = Column(Float, nullable=False)
    severity = Column(String(16), nullable=False)  # LOW, MEDIUM, HIGH, CRITICAL
    model_version = Column(String(32), nullable=False)
    features_snapshot = Column(JSON, nullable=False)
    deviation_factors = Column(JSON, nullable=False)

    # Relationships
    device = relationship("Device", back_populates="anomalies")
    event = relationship("NetworkEvent", back_populates="anomaly")
    alert = relationship("Alert", back_populates="anomaly", uselist=False)
