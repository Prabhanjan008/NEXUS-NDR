from fastapi import APIRouter
from app.api.endpoints import traffic, devices, dashboard, ml

api_router = APIRouter()

api_router.include_router(dashboard.router)
api_router.include_router(traffic.router)
api_router.include_router(devices.router)
api_router.include_router(ml.router)
