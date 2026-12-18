"""FastAPI application factory for SentinelX."""

import logging
import uuid
from collections.abc import Awaitable, Callable

from fastapi import FastAPI, Request, Response
from fastapi.middleware.cors import CORSMiddleware

from sentinelx_api import __version__
from sentinelx_api.api.v1 import api_v1_router
from sentinelx_api.api.v1.health import HealthResponse
from sentinelx_api.config import Settings, get_settings
from sentinelx_api.db import build_engine, build_session_factory
from sentinelx_api.logging import configure_logging
from sentinelx_api.security.passwords import configure_password_concurrency

logger = logging.getLogger(__name__)


def create_app(settings: Settings | None = None) -> FastAPI:
    """Construct and configure the FastAPI application."""
    resolved_settings = settings or get_settings()
    configure_logging(resolved_settings.log_level)
    configure_password_concurrency(
        max_concurrency=resolved_settings.argon2_max_concurrency,
        acquire_timeout_seconds=resolved_settings.argon2_acquire_timeout_seconds,
    )

    app = FastAPI(
        title=resolved_settings.app_name,
        version=__version__,
        docs_url="/docs" if resolved_settings.app_env != "production" else None,
        redoc_url=None,
    )

    engine = build_engine(resolved_settings)
    app.state.settings = resolved_settings
    app.state.db_engine = engine
    app.state.session_factory = build_session_factory(engine)

    app.add_middleware(
        CORSMiddleware,
        allow_origins=resolved_settings.cors_origins,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "X-Tenant-ID", "X-Request-ID"],
    )

    @app.middleware("http")
    async def attach_request_id(
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        request_id = request.headers.get("X-Request-ID") or str(uuid.uuid4())
        request.state.request_id = request_id
        response = await call_next(request)
        response.headers["X-Request-ID"] = request_id
        logger.info(
            "%s %s -> %s",
            request.method,
            request.url.path,
            response.status_code,
            extra={"request_id": request_id},
        )
        return response

    @app.get("/healthz", response_model=HealthResponse, tags=["health"])
    def liveness() -> HealthResponse:
        """Process liveness probe."""
        return HealthResponse(status="ok")

    app.include_router(api_v1_router, prefix=resolved_settings.api_v1_prefix)
    return app


app = create_app()
