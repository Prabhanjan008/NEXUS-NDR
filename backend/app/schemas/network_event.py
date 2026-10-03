from datetime import datetime
from typing import Optional
from pydantic import BaseModel, Field, ConfigDict


class NetworkEventBase(BaseModel):
    source_ip: str
    destination_ip: str
    source_port: Optional[int] = Field(default=None, ge=0, le=65535)
    destination_port: Optional[int] = Field(default=None, ge=0, le=65535)
    protocol: str
    packet_count: int = Field(..., ge=0)
    byte_count: int = Field(..., ge=0)
    duration: Optional[float] = 0.0
    duration_ms: float = Field(default=0.0, ge=0.0)
    packets_per_sec: float = 0.0
    bytes_per_sec: float = 0.0
    traffic_scope: str = "INTERNAL"
    is_external: bool = False
    source_type: str = "LIVE"


class NetworkEventCreate(NetworkEventBase):
    timestamp: Optional[datetime] = None
    device_id: Optional[str] = None


class NetworkEventResponse(NetworkEventBase):
    id: str
    timestamp: datetime
    source_device_id: str

    model_config = ConfigDict(from_attributes=True)



class PaginatedEventsResponse(BaseModel):
    total: int
    page: int
    limit: int
    total_pages: int
    items: list[NetworkEventResponse]


class BatchIngestRequest(BaseModel):
    events: list[NetworkEventCreate]

