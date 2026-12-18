"""HTTP authentication endpoints (login and current-user profile)."""

import logging
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Response, status
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from sentinelx_api.api.deps import (
    AuthenticatedContext,
    get_authenticated_session,
    get_db_session,
    get_settings_dep,
    require_trusted_origin,
)
from sentinelx_api.config import Settings
from sentinelx_api.schemas.auth import (
    AuthenticatedUserResponse,
    AuthMeResponse,
    LoginRequest,
    LoginResponse,
)
from sentinelx_api.services.auth import (
    AuthenticationBusyError,
    AuthService,
    InvalidCredentialsError,
)

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/auth", tags=["auth"])


def _set_auth_cookies(
    response: Response,
    *,
    settings: Settings,
    session_token: str,
    csrf_token: str,
    expires_at: object,
) -> None:
    """Set HttpOnly session cookie and companion readable CSRF cookie."""
    secure = bool(settings.cookie_secure)
    max_age = settings.session_ttl_minutes * 60

    response.set_cookie(
        key=settings.session_cookie_name,
        value=session_token,
        max_age=max_age,
        expires=expires_at,  # type: ignore[arg-type]
        path="/",
        secure=secure,
        httponly=True,
        samesite=settings.cookie_samesite,
    )
    response.set_cookie(
        key=settings.csrf_cookie_name,
        value=csrf_token,
        max_age=max_age,
        expires=expires_at,  # type: ignore[arg-type]
        path="/",
        secure=secure,
        httponly=False,
        samesite=settings.cookie_samesite,
    )


@router.post("/login", response_model=LoginResponse, status_code=status.HTTP_200_OK)
def login(
    payload: LoginRequest,
    response: Response,
    _: Annotated[None, Depends(require_trusted_origin)],
    db: Annotated[Session, Depends(get_db_session)],
    settings: Annotated[Settings, Depends(get_settings_dep)],
) -> LoginResponse:
    """Authenticate credentials using a dedicated login DB session and issue cookies.

    Because this endpoint uses a dedicated request-scoped DB session with no
    unrelated domain mutations, committing the failure audit record on
    InvalidCredentialsError durably records the failed login without committing
    other work. If audit persistence itself fails, returns 503 rather than
    silently succeeding without an audit trail.
    """
    try:
        auth_result = AuthService.authenticate_with_password(
            db,
            email=payload.email,
            password=payload.password,
            settings=settings,
        )
        db.commit()
    except InvalidCredentialsError:
        try:
            db.commit()
        except SQLAlchemyError as exc:
            db.rollback()
            logger.warning("Failed to persist failed-login audit record (%s)", type(exc).__name__)
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Authentication service unavailable",
            ) from None
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password",
        ) from None
    except AuthenticationBusyError:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Authentication is temporarily unavailable; please retry",
            headers={"Retry-After": "1"},
        ) from None
    except SQLAlchemyError as exc:
        db.rollback()
        logger.warning("Database error during login (%s)", type(exc).__name__)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Authentication service unavailable",
        ) from None

    _set_auth_cookies(
        response,
        settings=settings,
        session_token=auth_result.session_token,
        csrf_token=auth_result.claims.csrf_token,
        expires_at=auth_result.claims.expires_at,
    )
    user = auth_result.user
    return LoginResponse(
        user=AuthenticatedUserResponse(
            id=user.id,
            email=user.email,
            display_name=user.display_name,
            is_active=user.is_active,
            is_platform_admin=user.is_platform_admin,
        ),
        session_expires_at=auth_result.claims.expires_at,
    )


@router.get("/me", response_model=AuthMeResponse, status_code=status.HTTP_200_OK)
def read_current_user(
    auth_ctx: Annotated[AuthenticatedContext, Depends(get_authenticated_session)],
) -> AuthMeResponse:
    """Return the authenticated user and active database session metadata."""
    user = auth_ctx.user
    return AuthMeResponse(
        id=user.id,
        email=user.email,
        display_name=user.display_name,
        is_active=user.is_active,
        is_platform_admin=user.is_platform_admin,
        session_id=auth_ctx.session.id,
        session_expires_at=auth_ctx.claims.expires_at,
    )
