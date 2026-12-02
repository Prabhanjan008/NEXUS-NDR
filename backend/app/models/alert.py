import uuid
from datetime import datetime
from sqlalchemy import Column, String, Float, DateTime, ForeignKey, UniqueConstraint
from sqlalchemy.orm import relationship
from app.core.database import Base


class Alert(Base):
    """
    Persistent Alert model for REAL anomalous network detections (Phase 11).
    Linked directly to the authentic NetworkEvent via event_id.
    """
    __tablename__ = "alerts"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    event_id = Column(String(36), ForeignKey("network_events.id"), nullable=False, index=True)
    anomaly_score = Column(Float, nullable=False)
    threshold = Column(Float, nullable=False)
    severity = Column(String(16), nullable=False)  # MEDIUM, HIGH, CRITICAL
    status = Column(String(16), default="OPEN", nullable=False, index=True)  # OPEN, ACKNOWLEDGED, RESOLVED
    model_version = Column(String(32), default="iso_forest_v1", nullable=False)
    calibration_version = Column(String(32), default="calibration_v1", nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)
    acknowledged_at = Column(DateTime, nullable=True)
    resolved_at = Column(DateTime, nullable=True)
    session_id = Column(String(36), ForeignKey("monitoring_sessions.id", ondelete="SET NULL"), nullable=True, index=True)
    # Phase 15: Hybrid Threat Classification & MITRE ATT&CK fields
    attack_type = Column(String(64), nullable=True, index=True)
    mitre_id = Column(String(32), nullable=True)
    mitre_tactic = Column(String(64), nullable=True)
    confidence = Column(Float, nullable=True)
    risk_score = Column(Float, nullable=True)

    __table_args__ = (
        UniqueConstraint("event_id", "model_version", name="uq_alert_event_model"),
    )

    # Relationships
    event = relationship("NetworkEvent", foreign_keys=[event_id], back_populates="alert")
    audit_logs = relationship("AlertAuditLog", back_populates="alert", cascade="all, delete-orphan", order_by="AlertAuditLog.timestamp.asc()")
    session = relationship("MonitoringSession", back_populates="alerts")


class AlertAuditLog(Base):
    """
    Persistent SOC Alert Audit Trail model (Phase 14).
    Records every analyst action and alert lifecycle transition for compliance and forensic review.
    """
    __tablename__ = "alert_audit_logs"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    alert_id = Column(String(36), ForeignKey("alerts.id", ondelete="CASCADE"), nullable=False, index=True)
    action = Column(String(32), nullable=False)  # ALERT_CREATED, ACKNOWLEDGED, RESOLVED, REOPENED
    previous_status = Column(String(32), nullable=False)  # NONE, OPEN, ACKNOWLEDGED, RESOLVED
    new_status = Column(String(32), nullable=False)  # OPEN, ACKNOWLEDGED, RESOLVED
    timestamp = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)
    model_version = Column(String(32), default="iso_forest_v1", nullable=True)
    calibration_version = Column(String(32), default="calibration_v1", nullable=True)

    # Relationship back to Alert
    alert = relationship("Alert", back_populates="audit_logs")

