from datetime import datetime
from typing import Optional, Dict, Any
from pydantic import BaseModel, Field, ConfigDict


class AnomalyResponse(BaseModel):
    id: str
    event_id: Optional[str]
    device_id: str
    timestamp: datetime
    anomaly_score: float = Field(..., ge=0.0, le=1.0)
    severity: str
    model_version: str
    features_snapshot: Dict[str, Any]
    deviation_factors: Dict[str, Any]

    model_config = ConfigDict(from_attributes=True)

