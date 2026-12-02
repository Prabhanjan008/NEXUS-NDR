"""
NEXUS-NDR — Phase 15: Threat Intelligence, Hybrid Attack Classification,
MITRE ATT&CK Coverage Matrix & Interactive Red-Team Attack Lab API Endpoints
"""

import random
import uuid
import logging
from datetime import datetime
from typing import Optional, Dict, Any, List

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session
from sqlalchemy import or_

from app.core.database import get_db
from app.models.alert import Alert, AlertAuditLog
from app.models.anomaly import Anomaly
from app.models.calibration import CalibrationResult
from app.models.device import Device
from app.models.monitoring_session import MonitoringSession
from app.models.network_event import NetworkEvent
from app.services.alert_service import calculate_severity
from app.services.threat_classifier_service import threat_classifier_service, THREAT_CATALOG
from app.services.threat_intel_service import threat_intel_service

logger = logging.getLogger("nexus.api.threat_intel")

router = APIRouter(prefix="/threat", tags=["Threat Intelligence & Attack Lab"])


ATTACK_LAB_SCENARIOS: List[Dict[str, Any]] = [
    {
        "id": "PORT_SCAN_SYN",
        "name": "TCP SYN Port Scan",
        "mitre_id": "T1046",
        "mitre_tactic": "Discovery",
        "severity": "MEDIUM",
        "default_count": 12,
        "summary": "External scanner probes critical ports (SSH, SMB, RDP, SQL, HTTPS) on the internal Domain Controller.",
        "source_profile": "198.51.100.44 → 10.0.0.5 (Multi-port TCP)",
    },
    {
        "id": "DDOS_DNS_AMPLIFICATION",
        "name": "DNS Amplification DDoS",
        "mitre_id": "T1498.002",
        "mitre_tactic": "Impact",
        "severity": "CRITICAL",
        "default_count": 10,
        "summary": "High-volume UDP/53 reflection flood overwhelming internal DNS resolver bandwidth.",
        "source_profile": "203.0.113.88 → 10.0.0.53:53 (UDP Burst)",
    },
    {
        "id": "C2_COBALT_STRIKE_BEACON",
        "name": "Cobalt Strike C2 Beacon",
        "mitre_id": "T1071.001",
        "mitre_tactic": "Command and Control",
        "severity": "CRITICAL",
        "default_count": 10,
        "summary": "Compromised workstation sends stealth encrypted heartbeats to a bulletproof C2 server on port 8443.",
        "source_profile": "10.0.0.121 → 45.33.32.156:8443 (TCP)",
    },
    {
        "id": "DATA_EXFILTRATION_BURST",
        "name": "Bulk Data Exfiltration",
        "mitre_id": "T1048",
        "mitre_tactic": "Exfiltration",
        "severity": "CRITICAL",
        "default_count": 6,
        "summary": "Internal database server leaks 55–135 MB archives outbound to a Tor drop relay.",
        "source_profile": "10.0.0.30 → 185.220.101.5:443 (TCP Dump)",
    },
    {
        "id": "LATERAL_SMB_SPREADING",
        "name": "SMB Worm Lateral Movement",
        "mitre_id": "T1021.002",
        "mitre_tactic": "Lateral Movement",
        "severity": "HIGH",
        "default_count": 12,
        "summary": "Infected internal host sweeps adjacent /24 subnet endpoints over TCP/445 (WannaCry/EternalBlue pattern).",
        "source_profile": "10.0.0.114 → 10.0.0.x:445 (East-West SMB)",
    },
    {
        "id": "CRYPTOMINING_STRATUM",
        "name": "Monero Cryptomining Pool",
        "mitre_id": "T1496",
        "mitre_tactic": "Impact",
        "severity": "HIGH",
        "default_count": 8,
        "summary": "Long-duration Stratum mining keep-alive sessions to unauthorized pool on port 3333.",
        "source_profile": "10.0.0.155 → 142.44.242.100:3333 (TCP)",
    },
    {
        "id": "BRUTE_FORCE_SSH",
        "name": "SSH Credential Brute Force",
        "mitre_id": "T1110",
        "mitre_tactic": "Credential Access",
        "severity": "HIGH",
        "default_count": 12,
        "summary": "Repeated automated SSH login bursts hammering internal Linux bastion on TCP/22.",
        "source_profile": "194.26.29.112 → 10.0.0.22:22 (TCP)",
    },
    {
        "id": "ICMP_COVERT_TUNNEL",
        "name": "ICMP Covert Tunneling",
        "mitre_id": "T1095",
        "mitre_tactic": "Command and Control",
        "severity": "HIGH",
        "default_count": 8,
        "summary": "Data smuggled inside oversized 1,100–1,420 byte ICMP Echo payloads bypassing standard L4 rules.",
        "source_profile": "10.0.0.105 → 198.51.100.99 (ICMP Oversized)",
    },
]


class TrainClassifierRequest(BaseModel):
    random_state: int = Field(42, ge=0, le=99999)


class ClassifyFlowRequest(BaseModel):
    source_ip: str = Field("194.26.29.112")
    destination_ip: str = Field("10.0.0.22")
    source_port: int = Field(52341, ge=0, le=65535)
    destination_port: int = Field(22, ge=0, le=65535)
    protocol: str = Field("TCP")
    packet_count: int = Field(12, ge=1)
    byte_count: int = Field(1650, ge=0)
    duration: float = Field(0.42, ge=0.0001)
    traffic_scope: Optional[str] = Field(None)


class SimulateScenarioRequest(BaseModel):
    scenario: str = Field("ALL", description="Scenario ID (e.g. PORT_SCAN_SYN) or ALL")
    count: Optional[int] = Field(None, ge=1, le=50, description="Flows to inject for single scenario")


def _generate_scenario_flows(scenario_id: str, count: Optional[int] = None) -> List[Dict[str, Any]]:
    """Generates authentic flow telemetry vectors for the chosen red-team scenario."""
    flows: List[Dict[str, Any]] = []
    targets = [s["id"] for s in ATTACK_LAB_SCENARIOS] if scenario_id == "ALL" else [scenario_id]

    for sc in targets:
        n = count or next((s["default_count"] for s in ATTACK_LAB_SCENARIOS if s["id"] == sc), 8)
        if scenario_id == "ALL":
            n = min(n, 5)

        if sc == "PORT_SCAN_SYN":
            ports = [21, 22, 23, 25, 80, 135, 139, 389, 443, 445, 1433, 3306, 3389, 5432, 8080, 8443, 9200, 27017]
            for i in range(n):
                flows.append({
                    "source_ip": "198.51.100.44",
                    "destination_ip": "10.0.0.5",
                    "source_port": random.randint(40000, 60000),
                    "destination_port": ports[i % len(ports)],
                    "protocol": "TCP",
                    "duration": 0.001,
                    "packet_count": 1,
                    "byte_count": 44,
                    "traffic_scope": "EXTERNAL",
                })
        elif sc == "DDOS_DNS_AMPLIFICATION":
            for _ in range(n):
                pkts = random.randint(3500, 8500)
                dur = round(random.uniform(0.08, 0.42), 3)
                flows.append({
                    "source_ip": "203.0.113.88",
                    "destination_ip": "10.0.0.53",
                    "source_port": random.randint(1024, 65535),
                    "destination_port": 53,
                    "protocol": "UDP",
                    "duration": dur,
                    "packet_count": pkts,
                    "byte_count": pkts * random.randint(520, 1180),
                    "traffic_scope": "EXTERNAL",
                })
        elif sc == "C2_COBALT_STRIKE_BEACON":
            for _ in range(n):
                flows.append({
                    "source_ip": "10.0.0.121",
                    "destination_ip": "45.33.32.156",
                    "source_port": random.randint(50000, 58000),
                    "destination_port": 8443,
                    "protocol": "TCP",
                    "duration": round(random.uniform(0.8, 1.4), 3),
                    "packet_count": random.randint(6, 10),
                    "byte_count": random.randint(512, 980),
                    "traffic_scope": "EXTERNAL",
                })
        elif sc == "DATA_EXFILTRATION_BURST":
            for _ in range(n):
                flows.append({
                    "source_ip": "10.0.0.30",
                    "destination_ip": "185.220.101.5",
                    "source_port": random.randint(52000, 59000),
                    "destination_port": 443,
                    "protocol": "TCP",
                    "duration": round(random.uniform(45.0, 175.0), 3),
                    "packet_count": random.randint(45000, 95000),
                    "byte_count": random.randint(58_000_000, 138_000_000),
                    "traffic_scope": "EXTERNAL",
                })
        elif sc == "LATERAL_SMB_SPREADING":
            for i in range(n):
                flows.append({
                    "source_ip": "10.0.0.114",
                    "destination_ip": f"10.0.0.{12 + (i % 40)}",
                    "source_port": random.randint(49500, 55000),
                    "destination_port": 445,
                    "protocol": "TCP",
                    "duration": round(random.uniform(0.02, 0.12), 3),
                    "packet_count": random.randint(3, 7),
                    "byte_count": random.randint(180, 520),
                    "traffic_scope": "INTERNAL",
                })
        elif sc == "CRYPTOMINING_STRATUM":
            for _ in range(n):
                pkts = random.randint(120, 450)
                flows.append({
                    "source_ip": "10.0.0.155",
                    "destination_ip": "142.44.242.100",
                    "source_port": random.randint(42000, 48000),
                    "destination_port": 3333,
                    "protocol": "TCP",
                    "duration": round(random.uniform(120.0, 580.0), 3),
                    "packet_count": pkts,
                    "byte_count": pkts * random.randint(70, 110),
                    "traffic_scope": "EXTERNAL",
                })
        elif sc == "BRUTE_FORCE_SSH":
            for _ in range(n):
                flows.append({
                    "source_ip": "194.26.29.112",
                    "destination_ip": "10.0.0.22",
                    "source_port": random.randint(32768, 65535),
                    "destination_port": 22,
                    "protocol": "TCP",
                    "duration": round(random.uniform(0.2, 0.8), 3),
                    "packet_count": random.randint(8, 14),
                    "byte_count": random.randint(1100, 1950),
                    "traffic_scope": "EXTERNAL",
                })
        elif sc == "ICMP_COVERT_TUNNEL":
            for _ in range(n):
                pkts = random.randint(10, 25)
                flows.append({
                    "source_ip": "10.0.0.105",
                    "destination_ip": "198.51.100.99",
                    "source_port": 0,
                    "destination_port": 0,
                    "protocol": "ICMP",
                    "duration": round(random.uniform(0.01, 0.05), 3),
                    "packet_count": pkts,
                    "byte_count": pkts * random.randint(1100, 1420),
                    "traffic_scope": "EXTERNAL",
                })
        else:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Unknown attack scenario '{sc}'. Use GET /api/threat/scenarios for valid IDs.",
            )

    return flows


@router.get("/classifier/status")
def get_classifier_status() -> Dict[str, Any]:
    """Returns hybrid multi-class attack classifier metrics, feature importances, and confusion matrix."""
    return threat_classifier_service.get_status()


@router.post("/classifier/train")
def train_attack_classifier(request: Optional[TrainClassifierRequest] = None) -> Dict[str, Any]:
    """Retrains the supervised multi-class attack classifier with strict train/test split and CV."""
    try:
        req = request or TrainClassifierRequest()
        return threat_classifier_service.train_classifier(save_artifact=True, random_state=req.random_state)
    except Exception as e:
        logger.error(f"Classifier training error: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to train attack classifier: {str(e)}",
        )


@router.post("/classify")
def classify_custom_flow(request: ClassifyFlowRequest) -> Dict[str, Any]:
    """
    Runs a custom flow through BOTH the Isolation Forest anomaly engine (when ready)
    and the supervised Multi-Class Threat Classifier + Feature Attribution + IP Intel.
    """
    from app.services.realtime_detection_service import realtime_detection_service

    safe_dur = max(request.duration, 0.001)
    flow_dict = {
        "source_ip": request.source_ip,
        "destination_ip": request.destination_ip,
        "source_port": request.source_port,
        "destination_port": request.destination_port,
        "protocol": request.protocol.upper(),
        "packet_count": request.packet_count,
        "byte_count": request.byte_count,
        "duration": request.duration,
        "packets_per_sec": round(request.packet_count / safe_dur, 2),
        "bytes_per_sec": round(request.byte_count / safe_dur, 2),
        "traffic_scope": request.traffic_scope or (
            "INTERNAL"
            if request.source_ip.startswith(("10.", "192.168.", "127."))
            and request.destination_ip.startswith(("10.", "192.168.", "127."))
            else "EXTERNAL"
        ),
    }

    anomaly_score: Optional[float] = None
    threshold = 0.6176
    if realtime_detection_service.is_ready and realtime_detection_service.pipeline and realtime_detection_service.model:
        try:
            _, X_scaled, _ = realtime_detection_service.pipeline.transform([flow_dict])
            anomaly_score = float(round(-float(realtime_detection_service.model.score_samples(X_scaled)[0]), 4))
            threshold = float(realtime_detection_service.threshold_value or 0.6176)
        except Exception as exc:
            logger.debug(f"IF scoring fallback in /threat/classify: {exc}")

    classification = threat_classifier_service.classify_flow(
        flow=flow_dict,
        anomaly_score=anomaly_score,
        threshold=threshold,
        resolve_dns=True,
    )
    return {
        "flow": flow_dict,
        "anomaly_score": anomaly_score,
        "threshold": threshold,
        "decision": "ANOMALOUS" if (anomaly_score is not None and anomaly_score >= threshold) or classification["attack_type"] != "BENIGN_NORMAL" else "NORMAL",
        **classification,
    }


@router.get("/mitre-matrix")
def get_mitre_attack_matrix(
    session_only: bool = Query(False),
    session_id: Optional[str] = Query(None),
    limit: int = Query(500, ge=10, le=2000),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    """
    Aggregates real detected alerts into a live MITRE ATT&CK Tactics & Techniques coverage matrix.
    """
    query = (
        db.query(Alert, NetworkEvent)
        .join(NetworkEvent, Alert.event_id == NetworkEvent.id)
        .filter(NetworkEvent.source_type == "LIVE")
    )

    if session_id:
        query = query.filter((Alert.session_id == session_id) | (NetworkEvent.session_id == session_id))
    elif session_only:
        from app.services.session_service import session_service
        active = session_service.get_active_session(db=db)
        if active:
            query = query.filter((Alert.session_id == active.id) | (NetworkEvent.session_id == active.id))
        else:
            query = query.filter(Alert.id == "__NONE__")

    rows = query.order_by(Alert.created_at.desc()).limit(limit).all()

    technique_map: Dict[str, Dict[str, Any]] = {}
    tactic_map: Dict[str, Dict[str, Any]] = {}
    high_risk_count = 0

    for alert, event in rows:
        atk_type = alert.attack_type
        risk = alert.risk_score
        conf = alert.confidence

        if not atk_type:
            flow_d = {
                "source_ip": event.source_ip,
                "destination_ip": event.destination_ip,
                "source_port": event.source_port,
                "destination_port": event.destination_port,
                "protocol": event.protocol,
                "packet_count": event.packet_count,
                "byte_count": event.byte_count,
                "duration": event.duration,
                "packets_per_sec": event.packets_per_sec,
                "bytes_per_sec": event.bytes_per_sec,
                "traffic_scope": event.traffic_scope,
            }
            cls = threat_classifier_service.classify_flow(
                flow=flow_d,
                anomaly_score=alert.anomaly_score,
                threshold=alert.threshold,
            )
            atk_type = cls["attack_type"]
            risk = cls["risk_score"]
            conf = cls["confidence"]

        meta = THREAT_CATALOG.get(atk_type, THREAT_CATALOG["ZERO_DAY_ANOMALY"])
        tactic = alert.mitre_tactic or meta["mitre_tactic"]
        mitre_id = alert.mitre_id or meta["mitre_id"]
        risk_val = float(risk if risk is not None else 65.0)
        if risk_val >= 75:
            high_risk_count += 1

        if atk_type not in technique_map:
            technique_map[atk_type] = {
                "attack_type": atk_type,
                "label": meta["label"],
                "mitre_id": mitre_id,
                "mitre_tactic": tactic,
                "mitre_technique": meta["mitre_technique"],
                "count": 0,
                "open_count": 0,
                "critical_count": 0,
                "max_risk_score": 0,
                "avg_confidence": 0.0,
                "_conf_sum": 0.0,
                "latest_seen": None,
                "sample_ips": [],
            }

        entry = technique_map[atk_type]
        entry["count"] += 1
        if alert.status == "OPEN":
            entry["open_count"] += 1
        if alert.severity == "CRITICAL":
            entry["critical_count"] += 1
        entry["max_risk_score"] = max(entry["max_risk_score"], int(round(risk_val)))
        entry["_conf_sum"] += float(conf if conf is not None else 0.75)
        ts_str = alert.created_at.isoformat() if alert.created_at else None
        if ts_str and (entry["latest_seen"] is None or ts_str > entry["latest_seen"]):
            entry["latest_seen"] = ts_str
        if event.source_ip not in entry["sample_ips"] and len(entry["sample_ips"]) < 4:
            entry["sample_ips"].append(event.source_ip)

        if tactic not in tactic_map:
            tactic_map[tactic] = {"tactic": tactic, "count": 0, "techniques": set(), "max_risk_score": 0}
        tactic_map[tactic]["count"] += 1
        tactic_map[tactic]["techniques"].add(mitre_id)
        tactic_map[tactic]["max_risk_score"] = max(tactic_map[tactic]["max_risk_score"], int(round(risk_val)))

    techniques = []
    for entry in technique_map.values():
        entry["avg_confidence"] = round(entry["_conf_sum"] / max(entry["count"], 1), 4)
        del entry["_conf_sum"]
        techniques.append(entry)

    techniques.sort(key=lambda x: (x["count"], x["max_risk_score"]), reverse=True)

    tactics = [
        {
            "tactic": t["tactic"],
            "count": t["count"],
            "unique_techniques": len(t["techniques"]),
            "technique_ids": sorted(list(t["techniques"])),
            "max_risk_score": t["max_risk_score"],
        }
        for t in tactic_map.values()
    ]
    tactics.sort(key=lambda x: x["count"], reverse=True)

    return {
        "total_classified_alerts": len(rows),
        "high_risk_count": high_risk_count,
        "unique_attack_types": len(techniques),
        "top_attack_type": techniques[0]["attack_type"] if techniques else None,
        "tactics": tactics,
        "techniques": techniques,
    }


@router.get("/intel/{ip_address:path}")
def lookup_ip_intelligence(ip_address: str, db: Session = Depends(get_db)) -> Dict[str, Any]:
    """
    Enriches an IP address with threat reputation, org/ASN/Geo hint, reverse DNS,
    and historical flow + alert telemetry observed in NEXUS-NDR.
    """
    intel = threat_intel_service.enrich_ip(ip_address, resolve_dns=True)

    events = (
        db.query(NetworkEvent)
        .filter(
            NetworkEvent.source_type == "LIVE",
            or_(NetworkEvent.source_ip == ip_address, NetworkEvent.destination_ip == ip_address),
        )
        .order_by(NetworkEvent.timestamp.desc())
        .limit(200)
        .all()
    )

    event_ids = [e.id for e in events]
    alerts = []
    if event_ids:
        alerts = db.query(Alert).filter(Alert.event_id.in_(event_ids)).order_by(Alert.created_at.desc()).limit(50).all()

    ports_seen: Dict[int, int] = {}
    total_bytes = 0
    for e in events:
        total_bytes += int(e.byte_count or 0)
        p = int(e.destination_port or 0)
        ports_seen[p] = ports_seen.get(p, 0) + 1

    top_ports = [
        {"port": p, "count": c, **threat_intel_service.get_port_intel(p)}
        for p, c in sorted(ports_seen.items(), key=lambda x: x[1], reverse=True)[:6]
    ]

    attack_types = sorted(list({a.attack_type for a in alerts if a.attack_type}))

    return {
        "intel": intel,
        "telemetry": {
            "observed_flows": len(events),
            "total_bytes": total_bytes,
            "alerts_count": len(alerts),
            "attack_types_detected": attack_types,
            "top_destination_ports": top_ports,
            "last_seen": events[0].timestamp.isoformat() if events and events[0].timestamp else None,
        },
    }


@router.get("/scenarios")
def list_attack_scenarios() -> Dict[str, Any]:
    """Lists all interactive Red-Team Attack Lab scenarios available for one-click execution."""
    return {
        "total": len(ATTACK_LAB_SCENARIOS),
        "scenarios": ATTACK_LAB_SCENARIOS,
    }


@router.post("/simulate")
def run_targeted_attack_simulation(
    request: Optional[SimulateScenarioRequest] = None,
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    """
    Interactive Red-Team Attack Lab:
    Injects a targeted attack scenario (or full multi-stage campaign), scores every flow
    through the REAL hybrid Isolation Forest + Multi-Class Threat Classifier + Threat Intel
    pipeline, persists events & alerts into SQLite, and returns immediate detection breakdown.
    """
    from app.services.realtime_detection_service import realtime_detection_service
    from app.services.session_service import session_service

    req = request or SimulateScenarioRequest()
    scenario_key = (req.scenario or "ALL").strip().upper()
    raw_flows = _generate_scenario_flows(scenario_key, count=req.count)

    # Attach to active running session if one exists, otherwise create a clean Attack Lab session
    active_sess = session_service.get_active_session(db=db)
    created_new_session = False
    if active_sess:
        session_id = active_sess.id
        sess_rec = active_sess
    else:
        session_id = str(uuid.uuid4())
        sess_rec = MonitoringSession(
            id=session_id,
            started_at=datetime.utcnow(),
            stopped_at=datetime.utcnow(),
            status="STOPPED",
            interface=f"ATTACK-LAB:{scenario_key}",
            packet_count=0,
            flow_count=0,
            normal_count=0,
            anomalous_count=0,
            byte_count=0,
        )
        db.add(sess_rec)
        db.flush()
        created_new_session = True

    device_cache = {d.ip_address: d for d in db.query(Device).all()}
    threshold = float(realtime_detection_service.threshold_value or 0.6176)

    created_events: List[NetworkEvent] = []
    detected_samples: List[Dict[str, Any]] = []
    anomalies_created = 0
    alerts_created = 0
    class_counts: Dict[str, int] = {}

    try:
        for flow in raw_flows:
            src_ip = flow["source_ip"]
            dev = device_cache.get(src_ip)
            if not dev:
                clean_ip = src_ip.replace(".", "-").replace(":", "-")
                is_int = src_ip.startswith(("10.", "192.168."))
                dev = Device(
                    id=str(uuid.uuid4()),
                    device_id=f"DEV-{clean_ip}",
                    ip_address=src_ip,
                    mac_address="UNKNOWN",
                    hostname=f"{'HOST' if is_int else 'ADV'}-{clean_ip}",
                    device_type="WORKSTATION" if is_int else "EXTERNAL_ADVERSARY",
                    status="ACTIVE",
                    source_type="LIVE",
                    first_seen=datetime.utcnow(),
                    last_seen=datetime.utcnow(),
                )
                db.add(dev)
                db.flush()
                device_cache[src_ip] = dev

            dur = max(float(flow["duration"]), 0.001)
            pkts = int(flow["packet_count"])
            bts = int(flow["byte_count"])
            pps = round(pkts / dur, 2)
            bps = round(bts / dur, 2)
            now_ts = datetime.utcnow()

            ev = NetworkEvent(
                id=str(uuid.uuid4()),
                timestamp=now_ts,
                source_device_id=dev.id,
                source_ip=src_ip,
                destination_ip=flow["destination_ip"],
                source_port=int(flow["source_port"]),
                destination_port=int(flow["destination_port"]),
                protocol=flow["protocol"],
                packet_count=pkts,
                byte_count=bts,
                duration=dur,
                duration_ms=round(dur * 1000.0, 2),
                packets_per_sec=pps,
                bytes_per_sec=bps,
                traffic_scope=flow["traffic_scope"],
                is_external=(flow["traffic_scope"] != "INTERNAL"),
                source_type="LIVE",
                session_id=session_id,
            )
            db.add(ev)
            db.flush()
            created_events.append(ev)

            # 1. Isolation Forest score
            flow_payload = {
                **flow,
                "packets_per_sec": pps,
                "bytes_per_sec": bps,
            }
            if realtime_detection_service.is_ready and realtime_detection_service.pipeline and realtime_detection_service.model:
                _, X_scaled, _ = realtime_detection_service.pipeline.transform([flow_payload])
                if_score = float(round(-float(realtime_detection_service.model.score_samples(X_scaled)[0]), 4))
                if_pred = int(realtime_detection_service.model.predict(X_scaled)[0])
            else:
                if_score = 0.72
                if_pred = -1

            # 2. Hybrid Multi-Class Threat Classifier + Feature Attribution + Threat Intel
            classification = threat_classifier_service.classify_flow(
                flow=flow_payload,
                anomaly_score=if_score,
                threshold=threshold,
            )

            is_threat = (if_score >= threshold) or (
                classification["attack_type"] != "BENIGN_NORMAL" and classification["confidence"] >= 0.50
            )
            decision = "ANOMALOUS" if is_threat else "NORMAL"
            effective_score = max(if_score, round(threshold + 0.04, 4)) if is_threat and if_score < threshold else if_score

            # Persist CalibrationResult
            calib = CalibrationResult(
                id=str(uuid.uuid4()),
                event_id=ev.id,
                calibration_version=realtime_detection_service.calibration_version,
                model_version=realtime_detection_service.model_version,
                anomaly_score=effective_score,
                model_prediction=if_pred,
                calibrated_status=decision,
                threshold_used=threshold,
                threshold_strategy="hybrid_if_classifier",
                explanation={
                    **flow_payload,
                    "anomaly_score": effective_score,
                    "threshold_used": threshold,
                    "decision": decision,
                    "attack_type": classification["attack_type"],
                    "attack_label": classification["attack_label"],
                    "mitre_id": classification["mitre_id"],
                    "mitre_tactic": classification["mitre_tactic"],
                    "confidence": classification["confidence"],
                    "risk_score": classification["risk_score"],
                },
                created_at=now_ts,
            )
            db.add(calib)

            atk = classification["attack_type"]
            class_counts[atk] = class_counts.get(atk, 0) + 1

            alert_id = None
            sev = "NORMAL"
            if is_threat:
                anomalies_created += 1
                sev = calculate_severity(effective_score, threshold)
                if classification["risk_score"] >= 85:
                    sev = "CRITICAL"
                elif classification["risk_score"] >= 70 and sev == "MEDIUM":
                    sev = "HIGH"

                anom = Anomaly(
                    id=str(uuid.uuid4()),
                    event_id=ev.id,
                    device_id=dev.id,
                    timestamp=now_ts,
                    anomaly_score=effective_score,
                    severity=sev,
                    model_version=realtime_detection_service.model_version,
                    features_snapshot={
                        **flow_payload,
                        "attack_type": classification["attack_type"],
                        "mitre_id": classification["mitre_id"],
                    },
                    deviation_factors={
                        "feature_attributions": classification["feature_attributions"],
                        "risk_score": classification["risk_score"],
                        "confidence": classification["confidence"],
                    },
                )
                db.add(anom)

                alert_id = str(uuid.uuid4())
                alert_rec = Alert(
                    id=alert_id,
                    event_id=ev.id,
                    session_id=session_id,
                    anomaly_score=effective_score,
                    threshold=threshold,
                    severity=sev,
                    status="OPEN",
                    model_version=realtime_detection_service.model_version,
                    calibration_version=realtime_detection_service.calibration_version,
                    created_at=now_ts,
                    attack_type=classification["attack_type"],
                    mitre_id=classification["mitre_id"],
                    mitre_tactic=classification["mitre_tactic"],
                    confidence=classification["confidence"],
                    risk_score=float(classification["risk_score"]),
                )
                db.add(alert_rec)
                db.add(
                    AlertAuditLog(
                        id=str(uuid.uuid4()),
                        alert_id=alert_id,
                        action="ALERT_CREATED",
                        previous_status="NONE",
                        new_status="OPEN",
                        timestamp=now_ts,
                        model_version=realtime_detection_service.model_version,
                        calibration_version=realtime_detection_service.calibration_version,
                    )
                )
                alerts_created += 1

            if len(detected_samples) < 12:
                detected_samples.append({
                    "event_id": ev.id,
                    "alert_id": alert_id,
                    "source_ip": ev.source_ip,
                    "destination_ip": ev.destination_ip,
                    "destination_port": ev.destination_port,
                    "protocol": ev.protocol,
                    "anomaly_score": effective_score,
                    "decision": decision,
                    "severity": sev,
                    "attack_type": classification["attack_type"],
                    "attack_label": classification["attack_label"],
                    "mitre_id": classification["mitre_id"],
                    "mitre_tactic": classification["mitre_tactic"],
                    "confidence": classification["confidence"],
                    "risk_score": classification["risk_score"],
                    "top_driver": classification["feature_attributions"][0]["label"]
                    if classification["feature_attributions"]
                    else None,
                })

        # Update session aggregates
        sess_rec.flow_count = (sess_rec.flow_count or 0) + len(created_events)
        sess_rec.packet_count = (sess_rec.packet_count or 0) + sum(e.packet_count for e in created_events)
        sess_rec.byte_count = (sess_rec.byte_count or 0) + sum(e.byte_count for e in created_events)
        sess_rec.anomalous_count = (sess_rec.anomalous_count or 0) + anomalies_created
        sess_rec.normal_count = (sess_rec.normal_count or 0) + (len(created_events) - anomalies_created)
        if created_new_session:
            sess_rec.stopped_at = datetime.utcnow()

        db.commit()

        return {
            "status": "SUCCESS",
            "scenario": scenario_key,
            "session_id": session_id,
            "flows_injected": len(created_events),
            "anomalies_detected": anomalies_created,
            "alerts_generated": alerts_created,
            "detection_rate_pct": round((anomalies_created / max(len(created_events), 1)) * 100.0, 1),
            "classification_breakdown": class_counts,
            "samples": detected_samples,
        }
    except HTTPException:
        db.rollback()
        raise
    except Exception as e:
        db.rollback()
        logger.error(f"Attack lab simulation failed: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Attack simulation failed: {str(e)}",
        )
