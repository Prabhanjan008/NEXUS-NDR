"""
NEXUS-NDR — Active Response, Incident Grouping, IP Blocklist/Trustlist & Cleanup APIs

Solves alert fatigue by:
1. Grouping duplicate alerts from the same (source_ip, destination_ip, attack_type) into 1 clean Incident.
2. Providing real 1-click actions: Block IP (with optional Windows Firewall rule), Trust IP (whitelist),
   Resolve Incident (resolves all alerts in group), and Clear Old Alerts.
3. Enriching every IP and port with human-readable names (Google, Cloudflare, SSH, HTTPS, Your LAN).
"""

import os
import re
import subprocess
import uuid
import logging
from datetime import datetime
from typing import Dict, Any, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.models.alert import Alert, AlertAuditLog
from app.models.network_event import NetworkEvent
from app.models.response_policy import IPPolicy
from app.services.threat_classifier_service import threat_classifier_service, THREAT_CATALOG
from app.services.threat_intel_service import threat_intel_service

logger = logging.getLogger("nexus.api.response")

router = APIRouter(prefix="/response", tags=["Active Response & Incident Management"])

_IP_SAFE_PATTERN = re.compile(r"^[0-9a-fA-F:.]{2,45}$")


class IPPolicyRequest(BaseModel):
    ip: str = Field(..., description="IPv4 or IPv6 address")
    reason: Optional[str] = Field(None, description="Reason for blocking or trusting")
    apply_firewall: bool = Field(True, description="Attempt to add Windows Firewall block rule when blocking")


class ResolveIncidentRequest(BaseModel):
    alert_ids: List[str] = Field(..., min_length=1, description="List of alert IDs belonging to the incident")


def _try_windows_firewall_block(ip: str, rule_name: str) -> Dict[str, Any]:
    """
    Attempts to add inbound + outbound Windows Firewall block rules for an IP.
    Never raises: if not running elevated (Administrator), returns firewall_applied=False
    plus the exact command an admin can run.
    """
    cmd_in = [
        "netsh", "advfirewall", "firewall", "add", "rule",
        f"name={rule_name} (IN)", "dir=in", "action=block", f"remoteip={ip}",
    ]
    cmd_out = [
        "netsh", "advfirewall", "firewall", "add", "rule",
        f"name={rule_name} (OUT)", "dir=out", "action=block", f"remoteip={ip}",
    ]
    manual_cmd = (
        f'netsh advfirewall firewall add rule name="{rule_name} (IN)" dir=in action=block remoteip={ip} && '
        f'netsh advfirewall firewall add rule name="{rule_name} (OUT)" dir=out action=block remoteip={ip}'
    )

    if os.name != "nt" or not _IP_SAFE_PATTERN.match(ip):
        return {"applied": False, "note": "Policy saved in NEXUS-NDR blocklist.", "manual_command": manual_cmd}

    try:
        r1 = subprocess.run(cmd_in, capture_output=True, text=True, timeout=5)
        r2 = subprocess.run(cmd_out, capture_output=True, text=True, timeout=5)
        if r1.returncode == 0 and r2.returncode == 0:
            return {
                "applied": True,
                "note": "Blocked in Windows Firewall (inbound & outbound) and NEXUS-NDR.",
                "manual_command": manual_cmd,
            }
        return {
            "applied": False,
            "note": "Blocked in NEXUS-NDR. Run backend as Administrator to auto-apply Windows Firewall rules.",
            "manual_command": manual_cmd,
        }
    except Exception as exc:
        logger.debug(f"Firewall block skipped for {ip}: {exc}")
        return {
            "applied": False,
            "note": "Blocked in NEXUS-NDR (Windows Firewall requires Administrator privileges).",
            "manual_command": manual_cmd,
        }


def _try_windows_firewall_unblock(rule_name: Optional[str]) -> bool:
    if os.name != "nt" or not rule_name:
        return False
    try:
        subprocess.run(
            ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={rule_name} (IN)"],
            capture_output=True, text=True, timeout=5,
        )
        subprocess.run(
            ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={rule_name} (OUT)"],
            capture_output=True, text=True, timeout=5,
        )
        return True
    except Exception:
        return False


def _resolve_alerts_for_ip(db: Session, ip: str) -> int:
    """Marks all open/acknowledged alerts involving this IP as RESOLVED."""
    rows = (
        db.query(Alert)
        .join(NetworkEvent, Alert.event_id == NetworkEvent.id)
        .filter(
            Alert.status != "RESOLVED",
            (NetworkEvent.source_ip == ip) | (NetworkEvent.destination_ip == ip),
        )
        .all()
    )
    now = datetime.utcnow()
    for alert in rows:
        prev = alert.status
        alert.status = "RESOLVED"
        alert.resolved_at = now
        db.add(
            AlertAuditLog(
                id=str(uuid.uuid4()),
                alert_id=alert.id,
                action="RESOLVED",
                previous_status=prev,
                new_status="RESOLVED",
                timestamp=now,
                model_version=alert.model_version,
                calibration_version=alert.calibration_version,
            )
        )
    return len(rows)


@router.get("/incidents")
def get_grouped_incidents(
    status_filter: Optional[str] = Query("OPEN", alias="status", description="OPEN, RESOLVED, or ALL"),
    limit: int = Query(40, ge=1, le=200),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    """
    Groups noisy individual alerts into clean, human-readable Incidents keyed by
    (source_ip, destination_ip, attack_type). Automatically hides TRUSTED IPs.
    """
    policies = {p.ip_address: p for p in db.query(IPPolicy).all()}
    trusted_ips = {ip for ip, p in policies.items() if p.action == "TRUSTED"}
    blocked_ips = {ip for ip, p in policies.items() if p.action == "BLOCKED"}

    query = (
        db.query(Alert, NetworkEvent)
        .join(NetworkEvent, Alert.event_id == NetworkEvent.id)
        .filter(NetworkEvent.source_type == "LIVE")
    )
    if status_filter and status_filter.upper() == "OPEN":
        query = query.filter(Alert.status != "RESOLVED")
    elif status_filter and status_filter.upper() == "RESOLVED":
        query = query.filter(Alert.status == "RESOLVED")

    rows = query.order_by(Alert.created_at.desc()).limit(250).all()

    sev_rank = {"CRITICAL": 3, "HIGH": 2, "MEDIUM": 1, "LOW": 0}
    grouped: Dict[str, Dict[str, Any]] = {}
    dirty_alerts = False

    for alert, event in rows:
        # Skip alerts belonging to user-trusted IPs
        if event.source_ip in trusted_ips or event.destination_ip in trusted_ips:
            continue

        atk_type = alert.attack_type
        mitre_id = alert.mitre_id
        confidence = alert.confidence
        risk_score = alert.risk_score

        if not atk_type:
            cls = threat_classifier_service.classify_flow(
                flow={
                    "source_ip": event.source_ip,
                    "destination_ip": event.destination_ip,
                    "source_port": event.source_port,
                    "destination_port": event.destination_port,
                    "protocol": event.protocol,
                    "traffic_scope": event.traffic_scope,
                    "packet_count": event.packet_count,
                    "byte_count": event.byte_count,
                    "duration": event.duration,
                    "packets_per_sec": event.packets_per_sec,
                    "bytes_per_sec": event.bytes_per_sec,
                },
                anomaly_score=alert.anomaly_score,
                threshold=alert.threshold,
            )
            atk_type = cls["attack_type"]
            mitre_id = cls["mitre_id"]
            confidence = cls["confidence"]
            risk_score = cls["risk_score"]
            # Cache classification back to DB so future polls are instant (<10ms)
            alert.attack_type = atk_type
            alert.mitre_id = mitre_id
            alert.mitre_tactic = cls["mitre_tactic"]
            alert.confidence = confidence
            alert.risk_score = float(risk_score)
            dirty_alerts = True

        meta = THREAT_CATALOG.get(atk_type, THREAT_CATALOG["ZERO_DAY_ANOMALY"])
        key = f"{event.source_ip}|{event.destination_ip}|{atk_type}"

        if key not in grouped:
            src_intel = threat_intel_service.enrich_ip(event.source_ip)
            dst_intel = threat_intel_service.enrich_ip(event.destination_ip)
            port_intel = threat_intel_service.get_port_intel(event.destination_port, event.protocol)

            # Decide which IP is the actionable external/attacker IP to block or trust
            if src_intel["scope"] == "EXTERNAL":
                actionable_ip = event.source_ip
                actionable_label = src_intel["org_hint"]
            elif dst_intel["scope"] == "EXTERNAL":
                actionable_ip = event.destination_ip
                actionable_label = dst_intel["org_hint"]
            else:
                actionable_ip = event.source_ip
                actionable_label = src_intel["org_hint"]

            is_blocked = event.source_ip in blocked_ips or event.destination_ip in blocked_ips

            grouped[key] = {
                "incident_key": key,
                "sample_alert_id": alert.id,
                "alert_ids": [],
                "open_alert_ids": [],
                "attack_type": atk_type,
                "attack_label": meta["label"],
                "mitre_id": mitre_id or meta["mitre_id"],
                "mitre_tactic": meta["mitre_tactic"],
                "description": meta["description"],
                "remediation_first_step": meta["remediation"][0] if meta["remediation"] else "",
                "severity": alert.severity,
                "risk_score": int(round(risk_score if risk_score is not None else 65)),
                "confidence": round(float(confidence if confidence is not None else 0.75), 3),
                "max_anomaly_score": float(alert.anomaly_score),
                "source_ip": event.source_ip,
                "source_name": src_intel["org_hint"],
                "source_reputation": src_intel["reputation"],
                "destination_ip": event.destination_ip,
                "destination_name": dst_intel["org_hint"],
                "destination_reputation": dst_intel["reputation"],
                "destination_port": event.destination_port,
                "service_name": port_intel["service"],
                "protocol": event.protocol,
                "actionable_ip": actionable_ip,
                "actionable_label": actionable_label,
                "is_blocked": is_blocked,
                "hit_count": 0,
                "open_count": 0,
                "total_bytes": 0,
                "total_packets": 0,
                "first_seen": (event.timestamp or alert.created_at).isoformat(),
                "last_seen": (event.timestamp or alert.created_at).isoformat(),
            }

        inc = grouped[key]
        inc["alert_ids"].append(alert.id)
        inc["hit_count"] += 1
        inc["total_bytes"] += int(event.byte_count or 0)
        inc["total_packets"] += int(event.packet_count or 0)
        if alert.status != "RESOLVED":
            inc["open_count"] += 1
            inc["open_alert_ids"].append(alert.id)
        if sev_rank.get(alert.severity, 0) > sev_rank.get(inc["severity"], 0):
            inc["severity"] = alert.severity
        if alert.anomaly_score > inc["max_anomaly_score"]:
            inc["max_anomaly_score"] = float(alert.anomaly_score)
        if risk_score is not None and int(round(risk_score)) > inc["risk_score"]:
            inc["risk_score"] = int(round(risk_score))

        ts_iso = (event.timestamp or alert.created_at).isoformat()
        if ts_iso < inc["first_seen"]:
            inc["first_seen"] = ts_iso
        if ts_iso > inc["last_seen"]:
            inc["last_seen"] = ts_iso

    if dirty_alerts:
        try:
            db.commit()
        except Exception:
            db.rollback()

    all_incidents = []
    open_incidents_total = 0
    resolved_incidents_total = 0

    for inc in grouped.values():
        inc["status"] = "OPEN" if inc["open_count"] > 0 else "RESOLVED"
        if inc["status"] == "OPEN":
            open_incidents_total += 1
        else:
            resolved_incidents_total += 1

        if status_filter and status_filter.upper() != "ALL":
            if inc["status"] != status_filter.upper():
                continue
        all_incidents.append(inc)

    all_incidents.sort(
        key=lambda x: (
            1 if x["status"] == "OPEN" else 0,
            sev_rank.get(x["severity"], 0),
            x["risk_score"],
            x["last_seen"],
        ),
        reverse=True,
    )

    return {
        "total": len(all_incidents),
        "open_incidents": open_incidents_total,
        "resolved_incidents": resolved_incidents_total,
        "blocked_ips_count": len(blocked_ips),
        "trusted_ips_count": len(trusted_ips),
        "incidents": all_incidents[:limit],
    }


@router.get("/policies")
def list_ip_policies(db: Session = Depends(get_db)) -> Dict[str, Any]:
    """Lists all user-configured Blocked and Trusted IP rules."""
    rows = db.query(IPPolicy).order_by(IPPolicy.created_at.desc()).all()
    items = []
    for p in rows:
        intel = threat_intel_service.enrich_ip(p.ip_address)
        items.append({
            "id": p.id,
            "ip": p.ip_address,
            "action": p.action,
            "reason": p.reason,
            "org_hint": intel["org_hint"],
            "firewall_applied": p.firewall_applied,
            "firewall_rule_name": p.firewall_rule_name,
            "created_at": p.created_at.isoformat() if p.created_at else None,
        })
    return {
        "total": len(items),
        "blocked": [i for i in items if i["action"] == "BLOCKED"],
        "trusted": [i for i in items if i["action"] == "TRUSTED"],
        "policies": items,
    }


@router.post("/block")
def block_ip(request: IPPolicyRequest, db: Session = Depends(get_db)) -> Dict[str, Any]:
    """Blocks an attacker IP, applies Windows Firewall rule if elevated, and resolves all open alerts from it."""
    ip = request.ip.strip()
    if not _IP_SAFE_PATTERN.match(ip):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid IP address format.")

    rule_name = f"NEXUS-NDR Block {ip}"
    fw = _try_windows_firewall_block(ip, rule_name) if request.apply_firewall else {
        "applied": False,
        "note": "Blocked in NEXUS-NDR blocklist.",
        "manual_command": None,
    }

    existing = db.query(IPPolicy).filter(IPPolicy.ip_address == ip).first()
    if existing:
        existing.action = "BLOCKED"
        existing.reason = request.reason or "Blocked by analyst from threat incident"
        existing.firewall_rule_name = rule_name
        existing.firewall_applied = fw["applied"]
    else:
        db.add(
            IPPolicy(
                id=str(uuid.uuid4()),
                ip_address=ip,
                action="BLOCKED",
                reason=request.reason or "Blocked by analyst from threat incident",
                firewall_rule_name=rule_name,
                firewall_applied=fw["applied"],
            )
        )

    resolved_count = _resolve_alerts_for_ip(db, ip)
    db.commit()

    return {
        "status": "BLOCKED",
        "ip": ip,
        "alerts_resolved": resolved_count,
        "firewall_applied": fw["applied"],
        "message": fw["note"],
        "manual_command": fw.get("manual_command"),
    }


@router.post("/trust")
def trust_ip(request: IPPolicyRequest, db: Session = Depends(get_db)) -> Dict[str, Any]:
    """Marks an IP as Trusted (allowlisted), clears its open alerts, and suppresses future alerts."""
    ip = request.ip.strip()
    if not _IP_SAFE_PATTERN.match(ip):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid IP address format.")

    existing = db.query(IPPolicy).filter(IPPolicy.ip_address == ip).first()
    if existing:
        if existing.action == "BLOCKED" and existing.firewall_applied:
            _try_windows_firewall_unblock(existing.firewall_rule_name)
        existing.action = "TRUSTED"
        existing.reason = request.reason or "Marked as safe/trusted by user"
        existing.firewall_applied = False
        existing.firewall_rule_name = None
    else:
        db.add(
            IPPolicy(
                id=str(uuid.uuid4()),
                ip_address=ip,
                action="TRUSTED",
                reason=request.reason or "Marked as safe/trusted by user",
                firewall_applied=False,
            )
        )

    resolved_count = _resolve_alerts_for_ip(db, ip)
    db.commit()

    return {
        "status": "TRUSTED",
        "ip": ip,
        "alerts_resolved": resolved_count,
        "message": f"{ip} is now trusted. Future alerts from this IP will be suppressed.",
    }


@router.delete("/policy/{ip_address:path}")
def remove_ip_policy(ip_address: str, db: Session = Depends(get_db)) -> Dict[str, Any]:
    """Removes a Block or Trust rule for an IP (and removes its Windows Firewall rule if applied)."""
    ip = ip_address.strip()
    existing = db.query(IPPolicy).filter(IPPolicy.ip_address == ip).first()
    if not existing:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"No policy found for {ip}.")

    if existing.action == "BLOCKED" and existing.firewall_applied:
        _try_windows_firewall_unblock(existing.firewall_rule_name)

    db.delete(existing)
    db.commit()
    return {"status": "REMOVED", "ip": ip, "message": f"Policy removed for {ip}."}


@router.post("/incidents/resolve")
def resolve_incident_alerts(request: ResolveIncidentRequest, db: Session = Depends(get_db)) -> Dict[str, Any]:
    """Resolves every alert in a grouped incident in a single click."""
    alerts = db.query(Alert).filter(Alert.id.in_(request.alert_ids), Alert.status != "RESOLVED").all()
    now = datetime.utcnow()
    for a in alerts:
        prev = a.status
        a.status = "RESOLVED"
        a.resolved_at = now
        db.add(
            AlertAuditLog(
                id=str(uuid.uuid4()),
                alert_id=a.id,
                action="RESOLVED",
                previous_status=prev,
                new_status="RESOLVED",
                timestamp=now,
                model_version=a.model_version,
                calibration_version=a.calibration_version,
            )
        )
    db.commit()
    return {"status": "RESOLVED", "resolved_count": len(alerts)}


@router.post("/clear-open-alerts")
def clear_all_open_alerts(db: Session = Depends(get_db)) -> Dict[str, Any]:
    """Resolves all currently open alerts in one click so the user gets a clean slate."""
    open_alerts = db.query(Alert).filter(Alert.status != "RESOLVED").all()
    now = datetime.utcnow()
    for a in open_alerts:
        prev = a.status
        a.status = "RESOLVED"
        a.resolved_at = now
        db.add(
            AlertAuditLog(
                id=str(uuid.uuid4()),
                alert_id=a.id,
                action="RESOLVED",
                previous_status=prev,
                new_status="RESOLVED",
                timestamp=now,
                model_version=a.model_version,
                calibration_version=a.calibration_version,
            )
        )
    db.commit()
    return {"status": "CLEARED", "resolved_count": len(open_alerts)}
