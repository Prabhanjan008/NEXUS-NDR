import uuid
import logging
from datetime import datetime
from typing import Optional, Dict, Any, List
from sqlalchemy.orm import Session
from sqlalchemy import func, desc

from app.core.database import SessionLocal
from app.models.monitoring_session import MonitoringSession
from app.models.network_event import NetworkEvent
from app.models.alert import Alert

logger = logging.getLogger("nexus.session_service")


class MonitoringSessionService:
    """
    Manages True Real-Time Monitoring Session Isolation (Phase 14).
    Guarantees that every [ START LIVE MONITOR ] starts fresh at 0 counters,
    and isolates current session telemetry from historical database records.
    """

    def create_session(
        self,
        interface: Optional[str] = None,
        db: Optional[Session] = None,
    ) -> MonitoringSession:
        """
        Creates and persists a brand new MonitoringSession.
        All counters explicitly start at 0.
        """
        owns = False
        if db is None:
            db = SessionLocal()
            owns = True
        try:
            # Mark any lingering RUNNING session as STOPPED before starting a new one
            running_sessions = db.query(MonitoringSession).filter(MonitoringSession.status == "RUNNING").all()
            now = datetime.utcnow()
            for s in running_sessions:
                s.status = "STOPPED"
                if not s.stopped_at:
                    s.stopped_at = now
            if running_sessions:
                db.commit()

            new_session = MonitoringSession(
                id=str(uuid.uuid4()),
                started_at=now,
                stopped_at=None,
                status="RUNNING",
                interface=interface,
                packet_count=0,
                flow_count=0,
                normal_count=0,
                anomalous_count=0,
                byte_count=0,
            )
            db.add(new_session)
            db.commit()
            db.refresh(new_session)
            logger.info(f"[SESSION SERVICE] Created NEW MonitoringSession: {new_session.id} on {interface} at {new_session.started_at}")
            return new_session
        finally:
            if owns:
                db.close()

    def stop_session(
        self,
        session_id: str,
        packet_count: Optional[int] = None,
        flow_count: Optional[int] = None,
        byte_count: Optional[int] = None,
        normal_count: Optional[int] = None,
        anomalous_count: Optional[int] = None,
        db: Optional[Session] = None,
    ) -> Optional[MonitoringSession]:
        """
        Finalizes and persists a MonitoringSession.
        Records stopped_at timestamp and final counters.
        """
        owns = False
        if db is None:
            db = SessionLocal()
            owns = True
        try:
            session = db.query(MonitoringSession).filter(MonitoringSession.id == session_id).first()
            if not session:
                return None

            now = datetime.utcnow()
            session.status = "STOPPED"
            session.stopped_at = now

            # Sync actual counts from associated events if present
            actual_events = db.query(NetworkEvent).filter(NetworkEvent.session_id == session_id).all()
            if actual_events:
                session.flow_count = len(actual_events)
                session.packet_count = sum(e.packet_count for e in actual_events)
                session.byte_count = sum(e.byte_count for e in actual_events)
            else:
                if flow_count is not None:
                    session.flow_count = flow_count
                if packet_count is not None:
                    session.packet_count = packet_count
                if byte_count is not None:
                    session.byte_count = byte_count

            # Recalculate normal / anomalous from alerts or arguments
            session_alerts = db.query(Alert).filter(Alert.session_id == session_id).count()
            if session_alerts > 0:
                session.anomalous_count = session_alerts
                session.normal_count = max(0, session.flow_count - session_alerts)
            else:
                if normal_count is not None:
                    session.normal_count = normal_count
                if anomalous_count is not None:
                    session.anomalous_count = anomalous_count

            db.commit()
            db.refresh(session)
            logger.info(
                f"[SESSION SERVICE] Stopped MonitoringSession {session.id} at {session.stopped_at} | "
                f"Flows: {session.flow_count}, Packets: {session.packet_count}, Bytes: {session.byte_count}"
            )
            return session
        finally:
            if owns:
                db.close()

    def get_active_session(self, db: Optional[Session] = None) -> Optional[MonitoringSession]:
        """Returns the currently RUNNING session, if any."""
        owns = False
        if db is None:
            db = SessionLocal()
            owns = True
        try:
            return (
                db.query(MonitoringSession)
                .filter(MonitoringSession.status == "RUNNING")
                .order_by(desc(MonitoringSession.started_at))
                .first()
            )
        finally:
            if owns:
                db.close()

    def get_latest_session(self, db: Optional[Session] = None) -> Optional[MonitoringSession]:
        """Returns the most recent session regardless of status."""
        owns = False
        if db is None:
            db = SessionLocal()
            owns = True
        try:
            return (
                db.query(MonitoringSession)
                .order_by(desc(MonitoringSession.started_at))
                .first()
            )
        finally:
            if owns:
                db.close()

    def get_session_by_id(self, session_id: str, db: Optional[Session] = None) -> Optional[MonitoringSession]:
        owns = False
        if db is None:
            db = SessionLocal()
            owns = True
        try:
            return db.query(MonitoringSession).filter(MonitoringSession.id == session_id).first()
        finally:
            if owns:
                db.close()

    def update_session_counts(
        self,
        session_id: str,
        added_flows: int = 0,
        added_packets: int = 0,
        added_bytes: int = 0,
        added_normal: int = 0,
        added_anomalous: int = 0,
        flow_delta: Optional[int] = None,
        packet_delta: Optional[int] = None,
        byte_delta: Optional[int] = None,
        is_anomalous: Optional[bool] = None,
        db: Optional[Session] = None,
    ):
        if flow_delta is not None:
            added_flows = flow_delta
        if packet_delta is not None:
            added_packets = packet_delta
        if byte_delta is not None:
            added_bytes = byte_delta
        if is_anomalous is not None:
            if is_anomalous:
                added_anomalous = added_flows
            else:
                added_normal = added_flows

        owns = False
        if db is None:
            db = SessionLocal()
            owns = True
        try:
            session = db.query(MonitoringSession).filter(MonitoringSession.id == session_id).first()
            if session:
                session.flow_count += added_flows
                session.packet_count += added_packets
                session.byte_count += added_bytes
                session.normal_count += added_normal
                session.anomalous_count += added_anomalous
                db.commit()
        finally:
            if owns:
                db.close()

    def get_session_telemetry(
        self,
        session_id: Optional[str] = None,
        db: Optional[Session] = None,
    ) -> Dict[str, Any]:
        """
        Returns full telemetry comparing Current Session with Historical Totals.
        """
        owns = False
        if db is None:
            db = SessionLocal()
            owns = True
        try:
            current_session = None
            if session_id:
                current_session = self.get_session_by_id(session_id, db=db)
            if not current_session:
                current_session = self.get_active_session(db=db)
            if not current_session:
                current_session = self.get_latest_session(db=db)

            # Historical database totals (single fast aggregate query)
            hist_row = (
                db.query(
                    func.count(NetworkEvent.id),
                    func.coalesce(func.sum(NetworkEvent.packet_count), 0),
                    func.coalesce(func.sum(NetworkEvent.byte_count), 0),
                )
                .filter(NetworkEvent.source_type == "LIVE")
                .first()
            )
            hist_flows = int(hist_row[0] or 0) if hist_row else 0
            hist_packets = int(hist_row[1] or 0) if hist_row else 0
            hist_bytes = int(hist_row[2] or 0) if hist_row else 0
            hist_alerts = db.query(func.count(Alert.id)).scalar() or 0

            if current_session:
                # Single fast SQL aggregate query instead of loading all ORM rows into Python
                sess_row = (
                    db.query(
                        func.count(NetworkEvent.id),
                        func.coalesce(func.sum(NetworkEvent.packet_count), 0),
                        func.coalesce(func.sum(NetworkEvent.byte_count), 0),
                    )
                    .filter(NetworkEvent.session_id == current_session.id)
                    .first()
                )
                db_flows = int(sess_row[0] or 0) if sess_row else 0
                db_pkts = int(sess_row[1] or 0) if sess_row else 0
                db_bytes = int(sess_row[2] or 0) if sess_row else 0

                flow_count = db_flows if db_flows > 0 else (current_session.flow_count or 0)
                packet_count = db_pkts if db_flows > 0 else (current_session.packet_count or 0)
                byte_count = db_bytes if db_flows > 0 else (current_session.byte_count or 0)

                # Anomalies & normal count
                session_alerts = db.query(func.count(Alert.id)).filter(Alert.session_id == current_session.id).scalar() or 0
                anomalous_count = max(int(session_alerts), current_session.anomalous_count or 0)
                normal_count = max(0, flow_count - anomalous_count)

                now = datetime.utcnow()
                end_time = current_session.stopped_at or now
                duration_sec = max(0.0, round((end_time - current_session.started_at).total_seconds(), 2))

                return {
                    "session_id": current_session.id,
                    "status": current_session.status,
                    "started_at": current_session.started_at.isoformat() if current_session.started_at else None,
                    "stopped_at": current_session.stopped_at.isoformat() if current_session.stopped_at else None,
                    "duration_seconds": duration_sec,
                    "flow_count": flow_count,
                    "normal_count": normal_count,
                    "anomalous_count": anomalous_count,
                    "packet_count": packet_count,
                    "byte_count": byte_count,
                    "interface": current_session.interface or "AUTO",
                    "historical": {
                        "total_flows": hist_flows,
                        "total_packets": int(hist_packets),
                        "total_bytes": int(hist_bytes),
                        "total_anomalies": hist_alerts,
                    },
                }
            else:
                return {
                    "session_id": None,
                    "status": "STOPPED",
                    "started_at": None,
                    "stopped_at": None,
                    "duration_seconds": 0,
                    "flow_count": 0,
                    "normal_count": 0,
                    "anomalous_count": 0,
                    "packet_count": 0,
                    "byte_count": 0,
                    "interface": None,
                    "historical": {
                        "total_flows": hist_flows,
                        "total_packets": int(hist_packets),
                        "total_bytes": int(hist_bytes),
                        "total_anomalies": hist_alerts,
                    },
                }
        finally:
            if owns:
                db.close()


session_service = MonitoringSessionService()
