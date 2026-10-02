from datetime import datetime
from typing import Optional, List
from pydantic import BaseModel, Field


class DeviceBase(BaseModel):
    ip_address: str = Field(..., description="IPv4 or IPv6 address")
    mac_address: Optional[str] = Field(None, description="MAC hardware address")
    hostname: str = Field(..., description="Network hostname")
    device_type: str = Field(..., description="Classification (IOT_GATEWAY, WORKSTATION, SERVER, etc.)")
    status: str = Field("ACTIVE", description="ACTIVE, ISOLATED, INVESTIGATING")


class DeviceCreate(DeviceBase):
    id: str = Field(..., description="Unique Device Identifier")


class DeviceUpdate(BaseModel):
    hostname: Optional[str] = None
    device_type: Optional[str] = None
    status: Optional[str] = None
    risk_score: Optional[float] = None


class DeviceResponse(DeviceBase):
    id: str
    first_seen: datetime
    last_seen: datetime
    risk_score: float
    anomaly_count: int

    class Config:
        from_attributes = True
