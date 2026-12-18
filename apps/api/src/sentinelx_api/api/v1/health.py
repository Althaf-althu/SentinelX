"""Liveness and readiness endpoints."""

from fastapi import APIRouter, Request, Response, status
from pydantic import BaseModel
from sqlalchemy import Engine

from sentinelx_api.db import check_database_health

router = APIRouter()


class HealthResponse(BaseModel):
    """Health check response payload."""

    status: str
    database: str | None = None


@router.get("/health", response_model=HealthResponse, status_code=status.HTTP_200_OK)
def readiness_health(request: Request, response: Response) -> HealthResponse:
    """Check API and database readiness without leaking connection details."""
    engine: Engine = request.app.state.db_engine
    db_ok = check_database_health(engine)
    if not db_ok:
        response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
        return HealthResponse(status="degraded", database="unavailable")
    return HealthResponse(status="ok", database="ok")
