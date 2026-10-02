from fastapi import APIRouter
from app.api.endpoints import traffic, devices, dashboard

api_router = APIRouter()

api_router.include_router(dashboard.router)
api_router.include_router(traffic.router)
api_router.include_router(devices.router)
