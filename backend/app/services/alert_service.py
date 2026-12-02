import uuid
import logging
from datetime import datetime
from typing import Optional, Dict, Any, List
from sqlalchemy import case
from sqlalchemy.orm import Session
from sqlalchemy.exc import IntegrityError
from fastapi import HTTPException, status

from app.core.database import SessionLocal
from app.models.alert import Alert, AlertAuditLog
from app.models.network_event import NetworkEvent

logger = logging.getLogger(__name__)

# Valid state transitions for SOC Alert Lifecycle (Phase 12: supports reopen)
VALID_STATUS_TRANSITIONS = {
    "OPEN": ["ACKNOWLEDGED", "RESOLVED"],
    "ACKNOWLEDGED": ["RESOLVED", "OPEN"],
    "RESOLVED": ["OPEN"],
}


def calculate_severity(anomaly_score: float, threshold: float = 0.6176) -> str:
    """
    Derives SOC severity level from raw continuous anomaly score:
    - MEDIUM:   0.6176 <= score < 0.65
    - HIGH:     0.65 <= score < 0.70
    - CRITICAL: score >= 0.70

    Note: These are SOC severity classifications indicating statistical deviation.
    They do not make speculative claims regarding specific malicious intent.
    """
    if anomaly_score >= 0.70:
        return "CRITICAL"
    elif anomaly_score >= 0.65:
        return "HIGH"
    elif anomaly_score >= threshold:
        return "MEDIUM"
    return "LOW"


class AlertService:
    """
    Service managing real-time persistent Alert generation, lifecycle transitions,
    and querying for NEXUS-NDR (Phase 11).
    """

    def create_alert_for_event(
        self,
        event: NetworkEvent,
        anomaly_score: float,
        threshold: float = 0.6176,
        model_version: str = "iso_forest_v1",
        calibration_version: str = "calibration_v1",
        db: Optional[Session] = None,
    ) -> Optional[Alert]:
        """
        Creates a persistent Alert for an authentic LIVE network flow scored as ANOMALOUS.
        
        Strict Guardrails:
        1. source_type must strictly be 'LIVE' (TEST records are rejected).
        2. anomaly_score must be >= calibrated threshold.
        3. Idempotent uniqueness: prevents duplicate alerts for the same event and model.
        """
        # Guard 1: LIVE records only
        if not event or event.source_type != "LIVE":
            logger.debug(f"[ALERT] Rejected event {getattr(event, 'id', None)}: source_type != 'LIVE'")
            return None

        # Guard 2: Must meet or exceed anomaly threshold
        if anomaly_score < threshold:
            logger.debug(f"[ALERT] Rejected event {event.id}: score {anomaly_score} < threshold {threshold}")
            return None

        owns_session = False
        if db is None:
            db = SessionLocal()
            owns_session = True

        try:
            # Guard 3: Duplicate protection check (Uniqueness mechanism)
            existing_alert = (
                db.query(Alert)
                .filter(Alert.event_id == str(event.id), Alert.model_version == model_version)
                .first()
            )
            if existing_alert:
                logger.debug(f"[ALERT] Duplicate alert prevented for event_id: {event.id}")
                return existing_alert

            # Calculate severity strictly per Phase 11 specifications
            severity = calculate_severity(anomaly_score, threshold)
            now = datetime.utcnow()

            alert = Alert(
                id=str(uuid.uuid4()),
                event_id=str(event.id),
                anomaly_score=float(round(anomaly_score, 4)),
                threshold=float(round(threshold, 4)),
                severity=severity,
                status="OPEN",
                model_version=model_version,
                calibration_version=calibration_version,
                created_at=now,
                acknowledged_at=None,
                resolved_at=None,
            )

            db.add(alert)

            # Record Phase 14 ALERT_CREATED audit entry
            creation_audit = AlertAuditLog(
                id=str(uuid.uuid4()),
                alert_id=alert.id,
                action="ALERT_CREATED",
                previous_status="NONE",
                new_status="OPEN",
                timestamp=now,
                model_version=model_version,
                calibration_version=calibration_version,
            )
            db.add(creation_audit)

            db.commit()
            db.refresh(alert)
            logger.info(
                f"[ALERT CREATED] ID: {alert.id} | Event: {alert.event_id} | Severity: {severity} | "
                f"Score: {alert.anomaly_score:.4f} (Threshold: {alert.threshold:.4f}) | Source: LIVE"
            )
            return alert

        except IntegrityError:
            db.rollback()
            logger.debug(f"[ALERT] Concurrent duplicate insert caught for event {event.id}")
            return (
                db.query(Alert)
                .filter(Alert.event_id == str(event.id), Alert.model_version == model_version)
                .first()
            )
        except Exception as e:
            db.rollback()
            logger.error(f"[ALERT] Error creating alert for event {event.id}: {e}")
            raise
        finally:
            if owns_session:
                db.close()

    def acknowledge_alert(self, alert_id: str, db: Optional[Session] = None) -> Alert:
        """
        Transitions an alert from OPEN to ACKNOWLEDGED.
        Records acknowledged_at timestamp and persistent audit log.
        """
        owns_session = False
        if db is None:
            db = SessionLocal()
            owns_session = True

        try:
            alert = db.query(Alert).filter(Alert.id == alert_id).first()
            if not alert:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail=f"Alert with id '{alert_id}' not found.",
                )

            if "ACKNOWLEDGED" not in VALID_STATUS_TRANSITIONS.get(alert.status, []):
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail=f"Invalid status transition: cannot acknowledge alert with status '{alert.status}'.",
                )

            previous_status = alert.status
            now = datetime.utcnow()
            alert.status = "ACKNOWLEDGED"
            alert.acknowledged_at = now

            audit_log = AlertAuditLog(
                id=str(uuid.uuid4()),
                alert_id=alert.id,
                action="ACKNOWLEDGED",
                previous_status=previous_status,
                new_status="ACKNOWLEDGED",
                timestamp=now,
                model_version=alert.model_version,
                calibration_version=alert.calibration_version,
            )
            db.add(audit_log)
            db.commit()
            db.refresh(alert)
            logger.info(f"[ALERT ACKNOWLEDGED] ID: {alert.id} at {alert.acknowledged_at}")
            return alert
        finally:
            if owns_session:
                db.close()

    def resolve_alert(self, alert_id: str, db: Optional[Session] = None) -> Alert:
        """
        Transitions an alert from OPEN or ACKNOWLEDGED to RESOLVED.
        Records resolved_at timestamp and persistent audit log.
        """
        owns_session = False
        if db is None:
            db = SessionLocal()
            owns_session = True

        try:
            alert = db.query(Alert).filter(Alert.id == alert_id).first()
            if not alert:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail=f"Alert with id '{alert_id}' not found.",
                )

            if "RESOLVED" not in VALID_STATUS_TRANSITIONS.get(alert.status, []):
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail=f"Invalid status transition: cannot resolve alert with status '{alert.status}'.",
                )

            previous_status = alert.status
            now = datetime.utcnow()
            alert.status = "RESOLVED"
            alert.resolved_at = now

            audit_log = AlertAuditLog(
                id=str(uuid.uuid4()),
                alert_id=alert.id,
                action="RESOLVED",
                previous_status=previous_status,
                new_status="RESOLVED",
                timestamp=now,
                model_version=alert.model_version,
                calibration_version=alert.calibration_version,
            )
            db.add(audit_log)
            db.commit()
            db.refresh(alert)
            logger.info(f"[ALERT RESOLVED] ID: {alert.id} at {alert.resolved_at}")
            return alert
        finally:
            if owns_session:
                db.close()

    def reopen_alert(self, alert_id: str, db: Optional[Session] = None) -> Alert:
        """
        Transitions an alert from ACKNOWLEDGED or RESOLVED back to OPEN.
        Clears acknowledged_at / resolved_at timestamps and records persistent audit log.
        """
        owns_session = False
        if db is None:
            db = SessionLocal()
            owns_session = True

        try:
            alert = db.query(Alert).filter(Alert.id == alert_id).first()
            if not alert:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail=f"Alert with id '{alert_id}' not found.",
                )

            if "OPEN" not in VALID_STATUS_TRANSITIONS.get(alert.status, []):
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail=f"Invalid status transition: cannot reopen alert with status '{alert.status}'.",
                )

            previous_status = alert.status
            now = datetime.utcnow()
            alert.status = "OPEN"
            alert.acknowledged_at = None
            alert.resolved_at = None

            audit_log = AlertAuditLog(
                id=str(uuid.uuid4()),
                alert_id=alert.id,
                action="REOPENED",
                previous_status=previous_status,
                new_status="OPEN",
                timestamp=now,
                model_version=alert.model_version,
                calibration_version=alert.calibration_version,
            )
            db.add(audit_log)
            db.commit()
            db.refresh(alert)
            logger.info(f"[ALERT REOPENED] ID: {alert.id} reset to OPEN")
            return alert
        finally:
            if owns_session:
                db.close()

    def get_alerts(
        self,
        limit: int = 50,
        offset: int = 0,
        status_filter: Optional[str] = None,
        severity_filter: Optional[str] = None,
        session_only: bool = False,
        session_id: Optional[str] = None,
        db: Optional[Session] = None,
    ) -> Dict[str, Any]:
        """
        Returns paginated persistent alerts joined with linked authentic LIVE network events.
        Supports session isolation (Phase 14).
        """
        owns_session = False
        if db is None:
            db = SessionLocal()
            owns_session = True

        try:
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

            if status_filter:
                query = query.filter(Alert.status == status_filter.upper())
            if severity_filter:
                query = query.filter(Alert.severity == severity_filter.upper())

            total_count = query.count()
            severity_order = case(
                (Alert.severity == "CRITICAL", 1),
                (Alert.severity == "HIGH", 2),
                (Alert.severity == "MEDIUM", 3),
                else_=4,
            )
            rows = (
                query.order_by(severity_order.asc(), Alert.created_at.desc())
                .offset(offset)
                .limit(limit)
                .all()
            )

            from app.services.threat_classifier_service import threat_classifier_service, THREAT_CATALOG

            items = []
            for alert, event in rows:
                atk_type = getattr(alert, "attack_type", None)
                mitre_id = getattr(alert, "mitre_id", None)
                mitre_tactic = getattr(alert, "mitre_tactic", None)
                confidence = getattr(alert, "confidence", None)
                risk_score = getattr(alert, "risk_score", None)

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
                    mitre_tactic = cls["mitre_tactic"]
                    confidence = cls["confidence"]
                    risk_score = cls["risk_score"]

                meta = THREAT_CATALOG.get(atk_type, THREAT_CATALOG["ZERO_DAY_ANOMALY"])
                items.append({
                    "id": alert.id,
                    "event_id": alert.event_id,
                    "timestamp": event.timestamp.isoformat() if event.timestamp else alert.created_at.isoformat(),
                    "source_ip": event.source_ip,
                    "source_port": event.source_port,
                    "destination_ip": event.destination_ip,
                    "destination_port": event.destination_port,
                    "protocol": event.protocol,
                    "traffic_scope": event.traffic_scope,
                    "packet_count": event.packet_count,
                    "byte_count": event.byte_count,
                    "duration": event.duration,
                    "packets_per_sec": event.packets_per_sec,
                    "bytes_per_sec": event.bytes_per_sec,
                    "anomaly_score": alert.anomaly_score,
                    "threshold": alert.threshold,
                    "decision": "ANOMALOUS",
                    "source_type": event.source_type,
                    "severity": alert.severity,
                    "status": alert.status,
                    "alert_status": alert.status,
                    "session_id": getattr(alert, "session_id", None) or getattr(event, "session_id", None),
                    "created_at": alert.created_at.isoformat(),
                    "acknowledged_at": alert.acknowledged_at.isoformat() if alert.acknowledged_at else None,
                    "resolved_at": alert.resolved_at.isoformat() if alert.resolved_at else None,
                    "model_version": alert.model_version,
                    "calibration_version": alert.calibration_version,
                    "attack_type": atk_type,
                    "attack_label": meta["label"],
                    "mitre_id": mitre_id or meta["mitre_id"],
                    "mitre_tactic": mitre_tactic or meta["mitre_tactic"],
                    "confidence": confidence,
                    "risk_score": risk_score,
                })

            return {
                "total": total_count,
                "limit": limit,
                "offset": offset,
                "status_filter": status_filter,
                "severity_filter": severity_filter,
                "session_id": session_id,
                "session_only": session_only,
                "alerts": items,
                "items": items,
            }
        finally:
            if owns_session:
                db.close()

    def get_alert_details(self, alert_id: str, db: Optional[Session] = None) -> Optional[Dict[str, Any]]:
        """
        Returns full alert details and linked real network flow telemetry.
        """
        owns_session = False
        if db is None:
            db = SessionLocal()
            owns_session = True

        try:
            row = (
                db.query(Alert, NetworkEvent)
                .join(NetworkEvent, Alert.event_id == NetworkEvent.id)
                .filter(Alert.id == alert_id)
                .first()
            )
            if not row:
                return None

            alert, event = row

            from app.models.calibration import CalibrationResult
            from app.models.anomaly import Anomaly

            calib = (
                db.query(CalibrationResult)
                .filter(
                    CalibrationResult.event_id == alert.event_id,
                    CalibrationResult.model_version == alert.model_version,
                )
                .first()
            )
            anomaly_rec = (
                db.query(Anomaly)
                .filter(
                    Anomaly.event_id == alert.event_id,
                    Anomaly.model_version == alert.model_version,
                )
                .first()
            )

            explanation_dict = {}
            if calib and calib.explanation:
                explanation_dict = calib.explanation
            elif anomaly_rec and anomaly_rec.deviation_factors:
                explanation_dict = anomaly_rec.deviation_factors

            delta = round(alert.anomaly_score - alert.threshold, 4)
            objective_explanation = (
                f"Statistical outlier identified by {alert.model_version}. "
                f"Continuous anomaly score of {alert.anomaly_score:.4f} exceeds calibrated baseline threshold {alert.threshold:.4f} "
                f"(delta: +{delta:.4f}). "
                f"Observed 5-tuple flow ({event.source_ip}:{event.source_port} -> {event.destination_ip}:{event.destination_port}, "
                f"{event.protocol} {event.traffic_scope}) demonstrated unusual distribution in feature space "
                f"({event.packet_count} packets, {event.byte_count} bytes, duration {event.duration}s)."
            )

            return {
                "id": alert.id,
                "event_id": alert.event_id,
                "timestamp": event.timestamp.isoformat() if event.timestamp else alert.created_at.isoformat(),
                "source_ip": event.source_ip,
                "source_port": event.source_port,
                "destination_ip": event.destination_ip,
                "destination_port": event.destination_port,
                "protocol": event.protocol,
                "traffic_scope": event.traffic_scope,
                "packet_count": event.packet_count,
                "byte_count": event.byte_count,
                "duration": event.duration,
                "packets_per_sec": event.packets_per_sec,
                "bytes_per_sec": event.bytes_per_sec,
                "anomaly_score": alert.anomaly_score,
                "threshold": alert.threshold,
                "decision": "ANOMALOUS",
                "source_type": event.source_type,
                "severity": alert.severity,
                "status": alert.status,
                "alert_status": alert.status,
                "created_at": alert.created_at.isoformat(),
                "acknowledged_at": alert.acknowledged_at.isoformat() if alert.acknowledged_at else None,
                "resolved_at": alert.resolved_at.isoformat() if alert.resolved_at else None,
                "model_version": alert.model_version,
                "calibration_version": alert.calibration_version,
                "explanation": explanation_dict,
                "objective_explanation": objective_explanation,
                "anomaly_explanation": objective_explanation,
            }
        finally:
            if owns_session:
                db.close()

    def get_alerts_summary(
        self,
        session_only: bool = False,
        session_id: Optional[str] = None,
        db: Optional[Session] = None,
    ) -> Dict[str, Any]:
        """
        Returns aggregated SOC alert metrics directly from the database.
        Supports session isolation (Phase 14).
        """
        owns_session = False
        if db is None:
            db = SessionLocal()
            owns_session = True

        try:
            base_q = db.query(Alert)
            if session_id:
                base_q = base_q.filter(Alert.session_id == session_id)
            elif session_only:
                from app.services.session_service import session_service
                active = session_service.get_active_session(db=db)
                if active:
                    base_q = base_q.filter(Alert.session_id == active.id)
                else:
                    base_q = base_q.filter(Alert.id == "__NONE__")

            open_count = base_q.filter(Alert.status == "OPEN").count()
            ack_count = base_q.filter(Alert.status == "ACKNOWLEDGED").count()
            res_count = base_q.filter(Alert.status == "RESOLVED").count()

            med_count = base_q.filter(Alert.severity == "MEDIUM").count()
            high_count = base_q.filter(Alert.severity == "HIGH").count()
            crit_count = base_q.filter(Alert.severity == "CRITICAL").count()

            return {
                "total_open": open_count,
                "total_acknowledged": ack_count,
                "total_resolved": res_count,
                "total_alerts": open_count + ack_count + res_count,
                "medium_count": med_count,
                "high_count": high_count,
                "critical_count": crit_count,
                "OPEN": open_count,
                "ACKNOWLEDGED": ack_count,
                "RESOLVED": res_count,
                "MEDIUM": med_count,
                "HIGH": high_count,
                "CRITICAL": crit_count,
                "session_only": session_only,
                "session_id": session_id,
            }
        finally:
            if owns_session:
                db.close()

    def sync_unalerted_live_anomalies(
        self,
        threshold: float = 0.6176,
        model_version: str = "iso_forest_v1",
        calibration_version: str = "calibration_v1",
        limit: int = 500,
        db: Optional[Session] = None,
    ) -> int:
        """
        Idempotent bootstrap: Creates Alert records for existing real LIVE flow detections
        that scored >= threshold and do not yet have an Alert record.
        """
        from app.models.calibration import CalibrationResult

        owns_session = False
        if db is None:
            db = SessionLocal()
            owns_session = True

        try:
            # Query existing LIVE calibration results marked ANOMALOUS that have no Alert
            unalerted_rows = (
                db.query(CalibrationResult, NetworkEvent)
                .join(NetworkEvent, CalibrationResult.event_id == NetworkEvent.id)
                .outerjoin(
                    Alert,
                    (CalibrationResult.event_id == Alert.event_id)
                    & (CalibrationResult.model_version == Alert.model_version),
                )
                .filter(
                    NetworkEvent.source_type == "LIVE",
                    CalibrationResult.calibrated_status == "ANOMALOUS",
                    CalibrationResult.anomaly_score >= threshold,
                    CalibrationResult.model_version == model_version,
                    Alert.id.is_(None),
                )
                .limit(limit)
                .all()
            )

            created_count = 0
            seen_keys = set()
            for calib, event in unalerted_rows:
                key = (str(event.id), calib.model_version)
                if key in seen_keys:
                    continue
                seen_keys.add(key)

                sev = calculate_severity(calib.anomaly_score, threshold)
                alert = Alert(
                    id=str(uuid.uuid4()),
                    event_id=str(event.id),
                    anomaly_score=float(round(calib.anomaly_score, 4)),
                    threshold=float(round(calib.threshold_used, 4)),
                    severity=sev,
                    status="OPEN",
                    model_version=calib.model_version,
                    calibration_version=calib.calibration_version,
                    created_at=calib.created_at,
                    acknowledged_at=None,
                    resolved_at=None,
                )
                db.add(alert)

                audit_log = AlertAuditLog(
                    id=str(uuid.uuid4()),
                    alert_id=alert.id,
                    action="ALERT_CREATED",
                    previous_status="NONE",
                    new_status="OPEN",
                    timestamp=alert.created_at,
                    model_version=calib.model_version,
                    calibration_version=calib.calibration_version,
                )
                db.add(audit_log)

                created_count += 1

            if created_count > 0:
                db.commit()
                logger.info(f"[ALERT SYNC] Synced {created_count} existing real LIVE anomalies into alerts.")

            return created_count
        except Exception as e:
            db.rollback()
            logger.error(f"[ALERT SYNC] Error syncing unalerted anomalies: {e}")
            return 0
        finally:
            if owns_session:
                db.close()

    def get_alert_evidence(self, alert_id: str, db: Optional[Session] = None) -> Optional[Dict[str, Any]]:
        """
        Returns the complete evidence package for a single persisted real alert (Phase 14).
        Includes:
        - ALERT INFORMATION (id, event_id, timestamp, severity, status)
        - NETWORK FLOW (source_ip, source_port, destination_ip, destination_port, protocol, traffic_scope)
        - FLOW METRICS (packet_count, byte_count, duration, packets_per_sec, bytes_per_sec)
        - ML EVIDENCE (anomaly_score, threshold, score_difference, difference, model_version, calibration_version)
        - EXPLANATION (objective backend-generated explanation)
        - SOURCE (source_type = 'LIVE')
        All values are sourced directly from authoritative database records.
        """
        owns_session = False
        if db is None:
            db = SessionLocal()
            owns_session = True

        try:
            row = (
                db.query(Alert, NetworkEvent)
                .join(NetworkEvent, Alert.event_id == NetworkEvent.id)
                .filter(Alert.id == alert_id)
                .first()
            )
            if not row:
                return None

            alert, event = row

            from app.services.threat_classifier_service import threat_classifier_service

            threat_cls = threat_classifier_service.classify_flow(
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

            score_diff = round(alert.anomaly_score - alert.threshold, 4)
            diff_str = f"+{score_diff:.4f}" if score_diff >= 0 else f"{score_diff:.4f}"
            objective_explanation = (
                f"Statistical outlier identified by {alert.model_version}. "
                f"Continuous anomaly score of {alert.anomaly_score:.4f} exceeds calibrated baseline threshold {alert.threshold:.4f} "
                f"(delta: {diff_str}). "
                f"Observed 5-tuple flow ({event.source_ip}:{event.source_port} -> {event.destination_ip}:{event.destination_port}, "
                f"{event.protocol} {event.traffic_scope}) demonstrated unusual distribution in feature space "
                f"({event.packet_count} packets, {event.byte_count} bytes, duration {event.duration}s)."
            )

            ts_iso = event.timestamp.isoformat() if event.timestamp else alert.created_at.isoformat()

            return {
                # Top-level flattened properties
                "alert_id": alert.id,
                "event_id": alert.event_id,
                "timestamp": ts_iso,
                "severity": alert.severity,
                "status": alert.status,
                "source_ip": event.source_ip,
                "source_port": event.source_port,
                "destination_ip": event.destination_ip,
                "destination_port": event.destination_port,
                "protocol": event.protocol,
                "traffic_scope": event.traffic_scope,
                "packet_count": event.packet_count,
                "byte_count": event.byte_count,
                "duration": event.duration,
                "packets_per_sec": event.packets_per_sec,
                "bytes_per_sec": event.bytes_per_sec,
                "anomaly_score": alert.anomaly_score,
                "threshold": alert.threshold,
                "score_difference": score_diff,
                "difference": diff_str,
                "model_version": alert.model_version,
                "calibration_version": alert.calibration_version,
                "explanation": objective_explanation,
                "objective_explanation": objective_explanation,
                "source_type": event.source_type,
                # Phase 15: Hybrid Threat Intelligence & Feature Attribution
                "attack_type": getattr(alert, "attack_type", None) or threat_cls["attack_type"],
                "attack_label": threat_cls["attack_label"],
                "mitre_id": getattr(alert, "mitre_id", None) or threat_cls["mitre_id"],
                "mitre_tactic": getattr(alert, "mitre_tactic", None) or threat_cls["mitre_tactic"],
                "mitre_technique": threat_cls["mitre_technique"],
                "confidence": getattr(alert, "confidence", None) if getattr(alert, "confidence", None) is not None else threat_cls["confidence"],
                "risk_score": getattr(alert, "risk_score", None) if getattr(alert, "risk_score", None) is not None else threat_cls["risk_score"],
                "detection_source": threat_cls["detection_source"],
                "threat_narrative": threat_cls["narrative"],
                "remediation_steps": threat_cls["remediation_steps"],
                "top_predictions": threat_cls["top_predictions"],
                "feature_attributions": threat_cls["feature_attributions"],
                "ip_intel": threat_cls["ip_intel"],

                # Structured sections per SOC specification
                "alert": {
                    "alert_id": alert.id,
                    "event_id": alert.event_id,
                    "timestamp": ts_iso,
                    "severity": alert.severity,
                    "status": alert.status,
                    "created_at": alert.created_at.isoformat() if alert.created_at else None,
                },
                "network_flow": {
                    "source_ip": event.source_ip,
                    "source_port": event.source_port,
                    "destination_ip": event.destination_ip,
                    "destination_port": event.destination_port,
                    "protocol": event.protocol,
                    "traffic_scope": event.traffic_scope,
                },
                "flow_metrics": {
                    "packet_count": event.packet_count,
                    "byte_count": event.byte_count,
                    "duration": event.duration,
                    "packets_per_sec": event.packets_per_sec,
                    "bytes_per_sec": event.bytes_per_sec,
                },
                "ml_evidence": {
                    "anomaly_score": alert.anomaly_score,
                    "threshold": alert.threshold,
                    "score_difference": score_diff,
                    "difference": diff_str,
                    "model_version": alert.model_version,
                    "calibration_version": alert.calibration_version,
                },
                "threat_intelligence": {
                    "attack_type": getattr(alert, "attack_type", None) or threat_cls["attack_type"],
                    "attack_label": threat_cls["attack_label"],
                    "mitre_id": getattr(alert, "mitre_id", None) or threat_cls["mitre_id"],
                    "mitre_tactic": getattr(alert, "mitre_tactic", None) or threat_cls["mitre_tactic"],
                    "mitre_technique": threat_cls["mitre_technique"],
                    "confidence": threat_cls["confidence"],
                    "risk_score": threat_cls["risk_score"],
                    "remediation_steps": threat_cls["remediation_steps"],
                    "feature_attributions": threat_cls["feature_attributions"],
                    "ip_intel": threat_cls["ip_intel"],
                },
            }
        finally:
            if owns_session:
                db.close()

    def get_alert_history(self, alert_id: str, db: Optional[Session] = None) -> Optional[Dict[str, Any]]:
        """
        Returns the persistent chronological audit history for an alert (Phase 14).
        Ordering: chronological ascending (oldest to newest: ALERT_CREATED -> ACKNOWLEDGED -> RESOLVED -> REOPENED).
        """
        owns_session = False
        if db is None:
            db = SessionLocal()
            owns_session = True

        try:
            alert = db.query(Alert).filter(Alert.id == alert_id).first()
            if not alert:
                return None

            logs = (
                db.query(AlertAuditLog)
                .filter(AlertAuditLog.alert_id == alert_id)
                .order_by(AlertAuditLog.timestamp.asc())
                .all()
            )

            # Auto-heal / initialize initial ALERT_CREATED entry for pre-Phase-14 records if missing
            if not logs:
                initial_entry = AlertAuditLog(
                    id=str(uuid.uuid4()),
                    alert_id=alert.id,
                    action="ALERT_CREATED",
                    previous_status="NONE",
                    new_status="OPEN",
                    timestamp=alert.created_at,
                    model_version=alert.model_version,
                    calibration_version=alert.calibration_version,
                )
                db.add(initial_entry)
                if alert.acknowledged_at:
                    ack_entry = AlertAuditLog(
                        id=str(uuid.uuid4()),
                        alert_id=alert.id,
                        action="ACKNOWLEDGED",
                        previous_status="OPEN",
                        new_status="ACKNOWLEDGED",
                        timestamp=alert.acknowledged_at,
                        model_version=alert.model_version,
                        calibration_version=alert.calibration_version,
                    )
                    db.add(ack_entry)
                if alert.resolved_at:
                    res_entry = AlertAuditLog(
                        id=str(uuid.uuid4()),
                        alert_id=alert.id,
                        action="RESOLVED",
                        previous_status="ACKNOWLEDGED" if alert.acknowledged_at else "OPEN",
                        new_status="RESOLVED",
                        timestamp=alert.resolved_at,
                        model_version=alert.model_version,
                        calibration_version=alert.calibration_version,
                    )
                    db.add(res_entry)
                db.commit()

                logs = (
                    db.query(AlertAuditLog)
                    .filter(AlertAuditLog.alert_id == alert_id)
                    .order_by(AlertAuditLog.timestamp.asc())
                    .all()
                )

            history_list = []
            for log in logs:
                history_list.append({
                    "id": log.id,
                    "alert_id": log.alert_id,
                    "action": log.action,
                    "previous_status": log.previous_status,
                    "new_status": log.new_status,
                    "timestamp": log.timestamp.isoformat() if log.timestamp else None,
                    "model_version": log.model_version,
                    "calibration_version": log.calibration_version,
                })

            return {
                "alert_id": alert.id,
                "ordering": "chronological_asc",
                "total_records": len(history_list),
                "history": history_list,
            }
        finally:
            if owns_session:
                db.close()


# Singleton instance
alert_service = AlertService()
