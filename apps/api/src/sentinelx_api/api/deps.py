"""FastAPI dependencies for database sessions, authentication, and CSRF enforcement."""

import logging
from collections.abc import Generator
from dataclasses import dataclass
from typing import Annotated

from fastapi import Depends, HTTPException, Request, status
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session, sessionmaker

from sentinelx_api.config import Settings
from sentinelx_api.db import session_scope
from sentinelx_api.models.identity import User, UserSession
from sentinelx_api.repositories.user_sessions import UserSessionRepository
from sentinelx_api.security.csrf import validate_csrf_token, validate_origin_or_referer
from sentinelx_api.security.tokens import SessionTokenClaims, TokenValidationError

logger = logging.getLogger(__name__)


@dataclass(frozen=True, slots=True)
class AuthenticatedContext:
    """Verified user, DB session, and signed JWT claims for the active request."""

    user: User
    session: UserSession
    claims: SessionTokenClaims


def get_settings_dep(request: Request) -> Settings:
    """Return application Settings bound to app state."""
    settings: Settings = request.app.state.settings
    return settings


def get_db_session(request: Request) -> Generator[Session, None, None]:
    """Yield a request-scoped SQLAlchemy session owned by the endpoint/caller."""
    session_factory: sessionmaker[Session] = request.app.state.session_factory
    yield from session_scope(session_factory)


def require_trusted_origin(
    request: Request,
    settings: Annotated[Settings, Depends(get_settings_dep)],
) -> None:
    """Enforce Origin/Referer validation against configured trusted origins."""
    valid = validate_origin_or_referer(
        origin=request.headers.get("origin"),
        referer=request.headers.get("referer"),
        allowed_origins=settings.cors_origins,
        require_header=True,
    )
    if not valid:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Untrusted request origin",
        )


def get_authenticated_session(
    request: Request,
    db: Annotated[Session, Depends(get_db_session)],
    settings: Annotated[Settings, Depends(get_settings_dep)],
) -> AuthenticatedContext:
    """Authenticate strictly from the HttpOnly session cookie and active DB session."""
    raw_token = request.cookies.get(settings.session_cookie_name)
    if not raw_token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Not authenticated",
        )

    try:
        verified = UserSessionRepository.verify_active_session_token(
            db,
            raw_token,
            secret_key=settings.resolved_auth_secret(),
        )
    except TokenValidationError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Not authenticated",
        ) from None
    except SQLAlchemyError:
        db.rollback()
        logger.warning("Database error during session verification")
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Authentication service unavailable",
        ) from None

    if verified is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Not authenticated",
        )

    db_session, claims = verified
    user = db_session.user
    try:
        updated = UserSessionRepository.update_last_used_at(db, db_session.id)
        if not updated:
            still_active = UserSessionRepository.find_active_by_digest(
                db,
                db_session.token_digest,
                expected_session_id=claims.session_id,
                expected_user_id=claims.user_id,
            )
            if still_active is None:
                db.rollback()
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Not authenticated",
                )
            user = still_active.user
        db.commit()
    except HTTPException:
        raise
    except SQLAlchemyError:
        db.rollback()
        logger.warning("Database error during session activity update")
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Authentication service unavailable",
        ) from None

    return AuthenticatedContext(user=user, session=db_session, claims=claims)


def get_current_user(
    auth_ctx: Annotated[AuthenticatedContext, Depends(get_authenticated_session)],
) -> User:
    """Return the verified active user for the current session."""
    return auth_ctx.user


def require_csrf(
    request: Request,
    _: Annotated[None, Depends(require_trusted_origin)],
    auth_ctx: Annotated[AuthenticatedContext, Depends(get_authenticated_session)],
) -> AuthenticatedContext:
    """Enforce Origin/Referer and session-bound X-CSRF-Token on state-changing requests."""
    header_token = request.headers.get("X-CSRF-Token")
    if not validate_csrf_token(header_token, auth_ctx.claims.csrf_token):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="CSRF validation failed",
        )
    return auth_ctx
