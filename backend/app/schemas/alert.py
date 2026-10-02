from datetime import datetime
from typing import Optional
from pydantic import BaseModel, Field, ConfigDict


class AlertBase(BaseModel):
    device_id: str
    severity: str
    title: str
    summary: str
    observed_behavior: str
    baseline_behavior: str


class AlertCreate(AlertBase):
    id: str
    anomaly_id: str


class AlertUpdate(BaseModel):
    status: Optional[str] = Field(None, description="OPEN, INVESTIGATING, RESOLVED, FALSE_POSITIVE")
    assigned_analyst: Optional[str] = None
    analyst_notes: Optional[str] = None


class AlertResponse(AlertBase):
    id: str
    anomaly_id: str
    timestamp: datetime
    status: str
    assigned_analyst: Optional[str]
    analyst_notes: Optional[str]
    resolved_at: Optional[datetime]

    model_config = ConfigDict(from_attributes=True)

