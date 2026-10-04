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

