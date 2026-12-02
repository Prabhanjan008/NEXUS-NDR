import time
from fastapi import FastAPI, Depends, status
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy.orm import Session
from sqlalchemy import text

from app.core.config import settings
from app.core.database import get_db, engine, Base
import app.models  # Ensure all SQLAlchemy models are registered

from app.api.router import api_router

# Initialize database schemas
Base.metadata.create_all(bind=engine)

def _ensure_schema_migrations():
    """Safely adds missing columns to existing SQLite tables without data loss."""
    try:
        with engine.connect() as conn:
            # Check network_events
            res = conn.execute(text("PRAGMA table_info(network_events)")).fetchall()
            if res:
                col_names = [r[1] for r in res]
                if "duration" not in col_names:
                    conn.execute(text("ALTER TABLE network_events ADD COLUMN duration FLOAT DEFAULT 0.0"))
                if "source_type" not in col_names:
                    conn.execute(text("ALTER TABLE network_events ADD COLUMN source_type VARCHAR(16) DEFAULT 'LIVE'"))
                if "session_id" not in col_names:
                    conn.execute(text("ALTER TABLE network_events ADD COLUMN session_id VARCHAR(36)"))
                    conn.execute(text("CREATE INDEX IF NOT EXISTS ix_network_events_session_id ON network_events (session_id)"))
                conn.commit()

            # Check devices
            res_devices = conn.execute(text("PRAGMA table_info(devices)")).fetchall()
            if res_devices:
                device_cols = [r[1] for r in res_devices]
                if "source_type" not in device_cols:
                    conn.execute(text("ALTER TABLE devices ADD COLUMN source_type VARCHAR(16) DEFAULT 'LIVE'"))
                conn.commit()

            # Check alerts
            res_alerts = conn.execute(text("PRAGMA table_info(alerts)")).fetchall()
            if res_alerts:
                alert_cols = [r[1] for r in res_alerts]
                if "session_id" not in alert_cols:
                    conn.execute(text("ALTER TABLE alerts ADD COLUMN session_id VARCHAR(36)"))
                    conn.execute(text("CREATE INDEX IF NOT EXISTS ix_alerts_session_id ON alerts (session_id)"))
                if "attack_type" not in alert_cols:
                    conn.execute(text("ALTER TABLE alerts ADD COLUMN attack_type VARCHAR(64)"))
                if "mitre_id" not in alert_cols:
                    conn.execute(text("ALTER TABLE alerts ADD COLUMN mitre_id VARCHAR(32)"))
                if "mitre_tactic" not in alert_cols:
                    conn.execute(text("ALTER TABLE alerts ADD COLUMN mitre_tactic VARCHAR(64)"))
                if "confidence" not in alert_cols:
                    conn.execute(text("ALTER TABLE alerts ADD COLUMN confidence FLOAT"))
                if "risk_score" not in alert_cols:
                    conn.execute(text("ALTER TABLE alerts ADD COLUMN risk_score FLOAT"))
                conn.commit()
    except Exception as exc:
        print(f"[SCHEMA MIGRATION WARNING] {exc}")

_ensure_schema_migrations()


app = FastAPI(
    title=settings.APP_NAME,
    description="AI-Based Network Anomaly Detection & Response (NDR) SOC Platform",
    version=settings.MODEL_VERSION,
    openapi_url=f"{settings.API_V1_PREFIX}/openapi.json",
    docs_url=f"{settings.API_V1_PREFIX}/docs",
    redoc_url=f"{settings.API_V1_PREFIX}/redoc",
)

# CORS Middleware configuration
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/health", status_code=status.HTTP_200_OK, tags=["System"])
def health_check(db: Session = Depends(get_db)):
    """
    Health check endpoint returning system status and validating database connectivity.
    """
    db_status = "connected"
    try:
        db.execute(text("SELECT 1"))
    except Exception as e:
        db_status = f"disconnected: {str(e)}"

    return {
        "status": "online",
        "app": settings.APP_NAME,
        "version": settings.MODEL_VERSION,
        "environment": settings.APP_ENV,
        "database": db_status,
        "timestamp": time.time(),
    }


@app.get(f"{settings.API_V1_PREFIX}/health", status_code=status.HTTP_200_OK, tags=["System"])
def api_v1_health_check(db: Session = Depends(get_db)):
    """
    Versioned API health check.
    """
    return health_check(db)


# Mount routers: supports both /api/v1/... and /api/... routes
app.include_router(api_router, prefix=settings.API_V1_PREFIX)
app.include_router(api_router, prefix="/api")


@app.on_event("startup")
def startup_session_recovery():
    """
    On backend restart, check for any unfinalized RUNNING monitoring sessions.
    Safely mark previous sessions STOPPED with appropriate timestamps/state and counts (Section 16).
    """
    from app.core.database import SessionLocal
    from app.models.monitoring_session import MonitoringSession
    from app.services.session_service import session_service

    db = SessionLocal()
    try:
        running = db.query(MonitoringSession).filter(MonitoringSession.status == "RUNNING").all()
        for s in running:
            session_service.stop_session(session_id=s.id, db=db)
    except Exception as e:
        print(f"[STARTUP] Error recovering sessions: {e}")
    finally:
        db.close()

