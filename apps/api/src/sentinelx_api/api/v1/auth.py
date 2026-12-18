"""HTTP authentication endpoints (login, logout, session revocation, and profile)."""

import logging
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from sentinelx_api.api.deps import (
    AuthenticatedContext,
    get_authenticated_session,
    get_db_session,
    get_settings_dep,
    require_csrf,
    require_trusted_origin,
)
from sentinelx_api.config import Settings
from sentinelx_api.models.identity import AuditOutcome
from sentinelx_api.repositories.audit_logs import AuditLogRepository
from sentinelx_api.schemas.auth import (
    AuthenticatedUserResponse,
    AuthMeResponse,
    LoginRequest,
    LoginResponse,
    LogoutResponse,
    RevokeAllSessionsResponse,
)
from sentinelx_api.security.rate_limit import (
    LoginRateLimiter,
    RateLimitBackendUnavailableError,
    RateLimitExceededError,
    extract_client_ip,
    normalize_rate_limit_account,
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


def _clear_auth_cookies(response: Response, *, settings: Settings) -> None:
    """Clear both session and CSRF cookies using matching attributes."""
    secure = bool(settings.cookie_secure)

    response.delete_cookie(
        key=settings.session_cookie_name,
        path="/",
        secure=secure,
        httponly=True,
        samesite=settings.cookie_samesite,
    )
    response.delete_cookie(
        key=settings.csrf_cookie_name,
        path="/",
        secure=secure,
        httponly=False,
        samesite=settings.cookie_samesite,
    )


@router.post("/login", response_model=LoginResponse, status_code=status.HTTP_200_OK)
def login(
    payload: LoginRequest,
    request: Request,
    response: Response,
    _: Annotated[None, Depends(require_trusted_origin)],
    db: Annotated[Session, Depends(get_db_session)],
    settings: Annotated[Settings, Depends(get_settings_dep)],
) -> LoginResponse:
    """Authenticate credentials using a dedicated login DB session and issue cookies.

    Because this endpoint uses a dedicated request-scoped DB session with no
    unrelated domain mutations, committing the failure/rate-limit audit record
    durably persists it without committing other work. If audit persistence
    itself fails, returns 503 rather than silently succeeding without an audit trail.
    """
    rate_limiter: LoginRateLimiter = request.app.state.login_rate_limiter
    client_ip = extract_client_ip(
        request,
        trusted_proxies=settings.parsed_trusted_proxy_networks(),
    )
    account_id = normalize_rate_limit_account(payload.email)

    try:
        rate_check = rate_limiter.check_login_attempt(
            client_ip=client_ip,
            account_identifier=account_id,
        )
    except RateLimitExceededError as exc:
        try:
            AuditLogRepository.append(
                db,
                tenant_id=None,
                actor_user_id=None,
                action="auth.rate_limited",
                resource_type="user_session",
                resource_id=None,
                outcome=AuditOutcome.DENIED,
                metadata={"scope": exc.scope},
            )
            db.commit()
        except SQLAlchemyError as db_exc:
            db.rollback()
            logger.warning("Failed to persist rate-limit audit record (%s)", type(db_exc).__name__)
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Authentication service unavailable",
            ) from None
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many login attempts; please try again later",
            headers={"Retry-After": str(exc.retry_after)},
        ) from None
    except RateLimitBackendUnavailableError:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Authentication service unavailable",
        ) from None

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

        try:
            rate_limiter.record_failed_attempt(client_ip=client_ip, account_identifier=account_id)
        except RateLimitBackendUnavailableError:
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

    rate_limiter.record_success(
        client_ip=client_ip,
        account_identifier=account_id,
        cooldown_claim_token=rate_check.cooldown_claim_token,
    )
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


@router.post("/logout", response_model=LogoutResponse, status_code=status.HTTP_200_OK)
def logout(
    response: Response,
    auth_ctx: Annotated[AuthenticatedContext, Depends(require_csrf)],
    db: Annotated[Session, Depends(get_db_session)],
    settings: Annotated[Settings, Depends(get_settings_dep)],
) -> LogoutResponse:
    """Revoke the active database session and clear auth/CSRF cookies."""
    try:
        AuthService.revoke_session(
            db,
            user_id=auth_ctx.user.id,
            session_id=auth_ctx.session.id,
        )
        db.commit()
    except SQLAlchemyError as exc:
        db.rollback()
        logger.warning("Database error during logout (%s)", type(exc).__name__)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Authentication service unavailable",
        ) from None

    _clear_auth_cookies(response, settings=settings)
    return LogoutResponse(detail="Logged out")


@router.post(
    "/sessions/revoke-all",
    response_model=RevokeAllSessionsResponse,
    status_code=status.HTTP_200_OK,
)
def revoke_all_sessions(
    response: Response,
    auth_ctx: Annotated[AuthenticatedContext, Depends(require_csrf)],
    db: Annotated[Session, Depends(get_db_session)],
    settings: Annotated[Settings, Depends(get_settings_dep)],
) -> RevokeAllSessionsResponse:
    """Revoke all active sessions belonging to the authenticated user."""
    try:
        revoked_count = AuthService.revoke_all_sessions(
            db,
            user_id=auth_ctx.user.id,
        )
        db.commit()
    except SQLAlchemyError as exc:
        db.rollback()
        logger.warning("Database error during revoke-all (%s)", type(exc).__name__)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Authentication service unavailable",
        ) from None

    _clear_auth_cookies(response, settings=settings)
    return RevokeAllSessionsResponse(revoked_count=revoked_count)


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
