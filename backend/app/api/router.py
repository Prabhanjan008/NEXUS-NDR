from fastapi import APIRouter
from app.api.endpoints import traffic, devices, dashboard, ml, alerts, threat_intel, response, live_apps

api_router = APIRouter()

api_router.include_router(dashboard.router)
api_router.include_router(traffic.router)
api_router.include_router(devices.router)
api_router.include_router(ml.router)
api_router.include_router(alerts.router)
api_router.include_router(threat_intel.router)
api_router.include_router(response.router)
api_router.include_router(live_apps.router)

