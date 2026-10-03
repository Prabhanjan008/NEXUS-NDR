from datetime import datetime
from typing import Optional, List
from pydantic import BaseModel, Field, ConfigDict


class DeviceBase(BaseModel):
    ip_address: str = Field(..., description="IPv4 or IPv6 address")
    mac_address: Optional[str] = Field(None, description="MAC hardware address")
    hostname: str = Field(..., description="Network hostname")
    device_type: str = Field(..., description="Classification (IOT_GATEWAY, WORKSTATION, SERVER, etc.)")
    status: str = Field("ACTIVE", description="ACTIVE, ISOLATED, INVESTIGATING")
    source_type: str = Field("LIVE", description="LIVE, TEST")


class DeviceCreate(DeviceBase):
    id: str = Field(..., description="Unique Device Identifier")


class DeviceUpdate(BaseModel):
    hostname: Optional[str] = None
    device_type: Optional[str] = None
    status: Optional[str] = None
    risk_score: Optional[float] = None


class DeviceResponse(DeviceBase):
    id: str
    device_id: Optional[str] = None
    first_seen: datetime
    last_seen: datetime
    risk_score: float
    anomaly_count: int
    event_count: int = 0
    bytes_sent: int = 0
    packets_sent: int = 0
    unique_destinations: int = 0

    model_config = ConfigDict(from_attributes=True)


