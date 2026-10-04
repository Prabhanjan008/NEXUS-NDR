import uuid
from datetime import datetime
from sqlalchemy import Column, String, Integer, BigInteger, DateTime
from sqlalchemy.orm import relationship
from app.core.database import Base


class MonitoringSession(Base):
    """
    Persistent Monitoring Session model (Phase 14 - True Real-Time Isolation).
    Every press of [ START LIVE MONITOR ] creates a brand new session record.
    Dashboard and analytics isolate metrics to the active session.
    """
    __tablename__ = "monitoring_sessions"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    started_at = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)
    stopped_at = Column(DateTime, nullable=True)
    status = Column(String(16), default="RUNNING", nullable=False, index=True)  # RUNNING, STOPPED
    interface = Column(String(128), nullable=True)
    packet_count = Column(Integer, default=0, nullable=False)
    flow_count = Column(Integer, default=0, nullable=False)
    normal_count = Column(Integer, default=0, nullable=False)
    anomalous_count = Column(Integer, default=0, nullable=False)
    byte_count = Column(BigInteger, default=0, nullable=False)

    # Relationships
    events = relationship("NetworkEvent", back_populates="session", foreign_keys="NetworkEvent.session_id")
    alerts = relationship("Alert", back_populates="session", foreign_keys="Alert.session_id")
