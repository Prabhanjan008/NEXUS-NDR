import uuid
from datetime import datetime
from sqlalchemy import Column, String, Boolean, DateTime
from app.core.database import Base


class IPPolicy(Base):
    """
    Persistent active defense policy for IP addresses:
    - BLOCKED: Attacker IP blocked/quarantined (optional Windows Firewall rule applied).
    - TRUSTED: Allowlisted IP suppressed from future anomaly alerts.
    """
    __tablename__ = "ip_policies"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    ip_address = Column(String(45), unique=True, nullable=False, index=True)
    action = Column(String(16), nullable=False, index=True)  # BLOCKED or TRUSTED
    reason = Column(String(255), nullable=True)
    firewall_rule_name = Column(String(128), nullable=True)
    firewall_applied = Column(Boolean, default=False, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
