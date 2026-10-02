from datetime import datetime
from typing import Optional
from pydantic import BaseModel, Field


class NetworkEventBase(BaseModel):
    source_ip: str
    destination_ip: str
    source_port: int = Field(..., ge=0, le=65535)
    destination_port: int = Field(..., ge=0, le=65535)
    protocol: str
    packet_count: int = Field(..., ge=0)
    byte_count: int = Field(..., ge=0)
    duration_ms: float = Field(..., ge=0.0)
    is_external: bool = False


class NetworkEventCreate(NetworkEventBase):
    timestamp: Optional[datetime] = None
    device_id: Optional[str] = None


class NetworkEventResponse(NetworkEventBase):
    id: str
    timestamp: datetime
    source_device_id: str

    class Config:
        from_attributes = True


class BatchIngestRequest(BaseModel):
    events: list[NetworkEventCreate]
