"""FastAPI application factory for SentinelX."""

import json
import logging
import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI, status
from fastapi.middleware.cors import CORSMiddleware
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from sentinelx_api import __version__
from sentinelx_api.api.v1 import api_v1_router
from sentinelx_api.api.v1.health import HealthResponse
from sentinelx_api.config import Settings, get_settings
from sentinelx_api.db import build_engine, build_session_factory
from sentinelx_api.logging import configure_logging
from sentinelx_api.security.passwords import configure_password_concurrency
from sentinelx_api.security.rate_limit import LoginRateLimiter

logger = logging.getLogger(__name__)


class _PayloadTooLargeError(Exception):
    """Internal signal raised when streamed request body exceeds max_bytes."""


class MaxRequestBodySizeMiddleware:
    """Pure ASGI middleware bounding Content-Length and chunked request bodies."""

    def __init__(self, app: ASGIApp, *, max_bytes: int) -> None:
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        content_length_raw: bytes | None = None
        for name, value in scope.get("headers", []):
            if name.lower() == b"content-length":
                content_length_raw = value
                break

        if content_length_raw is not None:
            try:
                declared_length = int(content_length_raw.decode("ascii"))
            except (UnicodeDecodeError, ValueError):
                await _send_json_error(
                    send,
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="Invalid Content-Length header",
                )
                return
            if declared_length < 0:
                await _send_json_error(
                    send,
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="Invalid Content-Length header",
                )
                return
            if declared_length > self.max_bytes:
                await _send_json_error(
                    send,
                    status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                    detail="Request payload too large",
                )
                return

        total_bytes = 0
        response_started = False

        async def guarded_send(message: Message) -> None:
            nonlocal response_started
            if message["type"] == "http.response.start":
                response_started = True
            await send(message)

        async def bounded_receive() -> Message:
            nonlocal total_bytes
            message = await receive()
            if message["type"] == "http.request":
                body = message.get("body", b"")
                total_bytes += len(body)
                if total_bytes > self.max_bytes:
                    raise _PayloadTooLargeError()
            return message

        try:
            await self.app(scope, bounded_receive, guarded_send)
        except _PayloadTooLargeError:
            if not response_started:
                await _send_json_error(
                    send,
                    status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                    detail="Request payload too large",
                )


class RequestIDMiddleware:
    """Pure ASGI middleware attaching X-Request-ID and structured access logs."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        request_id: str | None = None
        for name, value in scope.get("headers", []):
            if name.lower() == b"x-request-id":
                decoded = value.decode("latin-1").strip()
                if decoded:
                    request_id = decoded
                break
        if request_id is None:
            request_id = str(uuid.uuid4())

        state = scope.setdefault("state", {})
        if isinstance(state, dict):
            state["request_id"] = request_id

        status_code = 500

        async def send_with_request_id(message: Message) -> None:
            nonlocal status_code
            if message["type"] == "http.response.start":
                status_code = int(message["status"])
                headers = list(message.get("headers", []))
                headers.append((b"x-request-id", request_id.encode("latin-1")))
                message["headers"] = headers
            await send(message)

        try:
            await self.app(scope, receive, send_with_request_id)
        finally:
            logger.info(
                "%s %s -> %s",
                scope.get("method", ""),
                scope.get("path", ""),
                status_code,
                extra={"request_id": request_id},
            )


async def _send_json_error(send: Send, *, status_code: int, detail: str) -> None:
    body = json.dumps({"detail": detail}).encode("utf-8")
    await send(
        {
            "type": "http.response.start",
            "status": status_code,
            "headers": [
                (b"content-type", b"application/json"),
                (b"content-length", str(len(body)).encode("ascii")),
            ],
        }
    )
    await send({"type": "http.response.body", "body": body, "more_body": False})


def create_app(settings: Settings | None = None) -> FastAPI:
    """Construct and configure the FastAPI application."""
    resolved_settings = settings or get_settings()
    configure_logging(resolved_settings.log_level)
    configure_password_concurrency(
        max_concurrency=resolved_settings.argon2_max_concurrency,
        acquire_timeout_seconds=resolved_settings.argon2_acquire_timeout_seconds,
    )

    engine = build_engine(resolved_settings)
    rate_limiter = LoginRateLimiter.from_settings(resolved_settings)

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        try:
            yield
        finally:
            rate_limiter.close()

    app = FastAPI(
        title=resolved_settings.app_name,
        version=__version__,
        docs_url="/docs" if resolved_settings.app_env != "production" else None,
        redoc_url=None,
        lifespan=lifespan,
    )

    app.state.settings = resolved_settings
    app.state.db_engine = engine
    app.state.session_factory = build_session_factory(engine)
    app.state.login_rate_limiter = rate_limiter

    app.add_middleware(
        MaxRequestBodySizeMiddleware,
        max_bytes=resolved_settings.max_request_body_bytes,
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=resolved_settings.cors_origins,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=[
            "Authorization",
            "Content-Type",
            "X-CSRF-Token",
            "X-Tenant-ID",
            "X-Request-ID",
        ],
    )
    app.add_middleware(RequestIDMiddleware)

    @app.get("/healthz", response_model=HealthResponse, tags=["health"])
    def liveness() -> HealthResponse:
        """Process liveness probe."""
        return HealthResponse(status="ok")

    app.include_router(api_v1_router, prefix=resolved_settings.api_v1_prefix)
    return app


app = create_app()
