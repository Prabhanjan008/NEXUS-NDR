from datetime import datetime
from typing import List, Optional
from pydantic import BaseModel, Field, ConfigDict


class ModelConfigResponse(BaseModel):
    id: int
    model_name: str
    model_version: str
    algorithm: str
    contamination_rate: float
    sensitivity_threshold: float
    trained_at: datetime
    training_sample_count: int
    feature_list: List[str]
    is_active: bool

    model_config = ConfigDict(from_attributes=True)


class ModelSettingsUpdate(BaseModel):
    sensitivity_threshold: Optional[float] = Field(None, ge=0.1, le=0.99, description="Decision threshold for alert generation")
    contamination_rate: Optional[float] = Field(None, ge=0.001, le=0.2, description="Expected ratio of outliers in baseline")

