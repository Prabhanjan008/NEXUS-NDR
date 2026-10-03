import uuid
from datetime import datetime
from sqlalchemy import Column, Integer, String, Float, Boolean, DateTime, ForeignKey, JSON
from sqlalchemy.orm import relationship
from app.core.database import Base


class CalibrationConfig(Base):
    """
    Stores calibration run configuration and score distribution metadata.
    Enables versioned calibration strategies (e.g. calibration_v1) tied to specific ML model versions.
    """
    __tablename__ = "calibration_configs"

    id = Column(Integer, primary_key=True, autoincrement=True)
    calibration_version = Column(String(32), unique=True, index=True, nullable=False)
    model_version = Column(String(32), nullable=False)
    threshold_strategy = Column(String(32), nullable=False)  # 'quantile' or 'model_derived'
    threshold_value = Column(Float, nullable=False)
    threshold_percentile = Column(Float, nullable=True)  # e.g. 97.0
    scoring_record_count = Column(Integer, nullable=False)
    score_statistics = Column(JSON, nullable=False)  # min, max, mean, median, std, p25, p50, p75, p90, p95, p97, p98, p99, iqr
    alert_fatigue_analysis = Column(JSON, nullable=False)  # thresholds and flow counts across percentiles
    category_baselines = Column(JSON, nullable=False)  # baseline distributions across protocol, scope, ports
    calibrated_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    is_active = Column(Boolean, default=True, nullable=False)

    # Relationships
    results = relationship("CalibrationResult", back_populates="config", cascade="all, delete-orphan")


class CalibrationResult(Base):
    """
    Stores the calibrated anomaly decision for an individual network flow event.
    Preserves the raw model score, model prediction, and threshold used.
    """
    __tablename__ = "calibration_results"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    event_id = Column(String(36), ForeignKey("network_events.id"), index=True, nullable=False)
    calibration_version = Column(String(32), ForeignKey("calibration_configs.calibration_version"), index=True, nullable=False)
    model_version = Column(String(32), nullable=False)
    anomaly_score = Column(Float, nullable=False)  # Raw continuous model score preserved
    model_prediction = Column(Integer, nullable=False)  # 1 for inlier, -1 for outlier from model.predict()
    calibrated_status = Column(String(32), nullable=False)  # 'ANOMALOUS' or 'NORMAL' based on calibrated threshold
    threshold_used = Column(Float, nullable=False)
    threshold_strategy = Column(String(32), nullable=False)
    explanation = Column(JSON, nullable=True)  # Contextual features and baseline deviations
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)

    # Relationships
    config = relationship("CalibrationConfig", back_populates="results")
    event = relationship("NetworkEvent")
