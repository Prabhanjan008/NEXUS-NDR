from datetime import datetime
from sqlalchemy import Column, Integer, String, Float, Boolean, DateTime, JSON
from app.core.database import Base


class ModelConfig(Base):
    __tablename__ = "model_configs"

    id = Column(Integer, primary_key=True, autoincrement=True)
    model_name = Column(String(64), nullable=False)
    model_version = Column(String(32), nullable=False)
    algorithm = Column(String(64), nullable=False)  # IsolationForest
    contamination_rate = Column(Float, nullable=False, default=0.03)
    sensitivity_threshold = Column(Float, nullable=False, default=0.65)
    trained_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    training_sample_count = Column(Integer, nullable=False)
    feature_list = Column(JSON, nullable=False)
    is_active = Column(Boolean, default=True, nullable=False)
