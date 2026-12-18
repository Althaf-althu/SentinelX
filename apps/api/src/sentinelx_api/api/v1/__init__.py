"""Version 1 API router aggregation."""

from fastapi import APIRouter

from sentinelx_api.api.v1.auth import router as auth_router
from sentinelx_api.api.v1.health import router as health_router

api_v1_router = APIRouter()
api_v1_router.include_router(health_router, tags=["health"])
api_v1_router.include_router(auth_router)
