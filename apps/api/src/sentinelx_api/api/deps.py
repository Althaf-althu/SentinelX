"""FastAPI dependencies for database sessions, authentication, and CSRF enforcement."""

import logging
import uuid
from collections.abc import Callable, Generator
from dataclasses import dataclass
from typing import Annotated

from fastapi import Depends, HTTPException, Path, Request, status
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session, sessionmaker

from sentinelx_api.config import Settings
from sentinelx_api.db import session_scope
from sentinelx_api.models.identity import User, UserSession
from sentinelx_api.repositories.user_sessions import UserSessionRepository
from sentinelx_api.security.csrf import validate_csrf_token, validate_origin_or_referer
from sentinelx_api.security.permissions import Permission
from sentinelx_api.security.tokens import SessionTokenClaims, TokenValidationError
from sentinelx_api.services.authorization import (
    GENERIC_PERMISSION_DENIED_MESSAGE,
    GENERIC_PLATFORM_ADMIN_REQUIRED_MESSAGE,
    AuthorizationService,
    PermissionDeniedError,
    PlatformAdminRequiredError,
)
from sentinelx_api.services.tenancy import (
    GENERIC_TENANT_DENIED_MESSAGE,
    TenancyService,
    TenantAccessDeniedError,
    TenantContext,
)

logger = logging.getLogger(__name__)

_SAFE_HTTP_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})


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
    request.state._csrf_validated = True
    return auth_ctx


def _enforce_csrf_if_mutating(
    request: Request,
    settings: Settings,
    auth_ctx: AuthenticatedContext,
) -> None:
    """Enforce Origin/Referer and X-CSRF-Token on every non-safe HTTP method."""
    if request.method.upper() in _SAFE_HTTP_METHODS:
        return
    if getattr(request.state, "_csrf_validated", False):
        return
    require_trusted_origin(request, settings)
    header_token = request.headers.get("X-CSRF-Token")
    if not validate_csrf_token(header_token, auth_ctx.claims.csrf_token):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="CSRF validation failed",
        )
    request.state._csrf_validated = True


def _persist_isolated_denial_audit(
    *,
    request: Request,
    db: Session,
    audit_label: str,
    audit_writer: Callable[[Session], None],
) -> None:
    """Roll back and close request db, then commit an isolated denial audit record."""
    db.rollback()
    db.close()
    session_factory: sessionmaker[Session] = request.app.state.session_factory
    try:
        with session_factory() as audit_db:
            try:
                audit_writer(audit_db)
                audit_db.commit()
            except Exception:
                audit_db.rollback()
                raise
    except SQLAlchemyError as audit_exc:
        logger.warning(
            "Failed to persist %s audit record (%s)",
            audit_label,
            type(audit_exc).__name__,
        )
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Authorization service unavailable",
        ) from None


def _resolve_verified_tenant_context(
    *,
    request: Request,
    tenant_id: uuid.UUID,
    auth_ctx: AuthenticatedContext,
    db: Session,
) -> TenantContext:
    """Resolve active tenant context without committing inside the dependency."""
    try:
        return TenancyService.resolve_tenant_context(
            db,
            user=auth_ctx.user,
            user_session=auth_ctx.session,
            claims=auth_ctx.claims,
            tenant_id=tenant_id,
        )
    except TenantAccessDeniedError:
        actor_user_id = auth_ctx.user.id
        _persist_isolated_denial_audit(
            request=request,
            db=db,
            audit_label="tenant denial",
            audit_writer=lambda audit_db: TenancyService.record_tenant_denial_audit(
                audit_db,
                actor_user_id=actor_user_id,
                requested_tenant_id=tenant_id,
            ),
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=GENERIC_TENANT_DENIED_MESSAGE,
        ) from None
    except SQLAlchemyError as db_exc:
        db.rollback()
        logger.warning("Database error during tenant resolution (%s)", type(db_exc).__name__)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Authorization service unavailable",
        ) from None


def get_tenant_context(
    tenant_id: Annotated[uuid.UUID, Path()],
    request: Request,
    auth_ctx: Annotated[AuthenticatedContext, Depends(get_authenticated_session)],
    db: Annotated[Session, Depends(get_db_session)],
) -> TenantContext:
    """Authenticate session, validate path-selected tenant membership, and bind DB context."""
    return _resolve_verified_tenant_context(
        request=request,
        tenant_id=tenant_id,
        auth_ctx=auth_ctx,
        db=db,
    )


def get_tenant_context_with_csrf(
    tenant_id: Annotated[uuid.UUID, Path()],
    request: Request,
    auth_ctx: Annotated[AuthenticatedContext, Depends(require_csrf)],
    db: Annotated[Session, Depends(get_db_session)],
) -> TenantContext:
    """Enforce CSRF/origin checks, then validate path-selected tenant membership."""
    return _resolve_verified_tenant_context(
        request=request,
        tenant_id=tenant_id,
        auth_ctx=auth_ctx,
        db=db,
    )


def require_tenant_permission(permission: Permission) -> Callable[..., TenantContext]:
    """Build a reusable FastAPI dependency enforcing auth, CSRF, tenant, and RBAC."""

    def _dependency(
        tenant_id: Annotated[uuid.UUID, Path()],
        request: Request,
        auth_ctx: Annotated[AuthenticatedContext, Depends(get_authenticated_session)],
        db: Annotated[Session, Depends(get_db_session)],
        settings: Annotated[Settings, Depends(get_settings_dep)],
    ) -> TenantContext:
        _enforce_csrf_if_mutating(request, settings, auth_ctx)
        tenant_ctx = _resolve_verified_tenant_context(
            request=request,
            tenant_id=tenant_id,
            auth_ctx=auth_ctx,
            db=db,
        )
        try:
            AuthorizationService.ensure_tenant_permission(tenant_ctx, permission)
        except PermissionDeniedError:
            verified_tenant_id = tenant_ctx.tenant.id
            actor_user_id = tenant_ctx.user.id
            role = tenant_ctx.role
            _persist_isolated_denial_audit(
                request=request,
                db=db,
                audit_label="permission denial",
                audit_writer=lambda audit_db: AuthorizationService.record_permission_denial_audit(
                    audit_db,
                    tenant_id=verified_tenant_id,
                    actor_user_id=actor_user_id,
                    role=role,
                    permission=permission,
                ),
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=GENERIC_PERMISSION_DENIED_MESSAGE,
            ) from None
        return tenant_ctx

    return _dependency


def require_platform_admin(
    request: Request,
    auth_ctx: Annotated[AuthenticatedContext, Depends(get_authenticated_session)],
    db: Annotated[Session, Depends(get_db_session)],
    settings: Annotated[Settings, Depends(get_settings_dep)],
) -> AuthenticatedContext:
    """Enforce auth, mandatory CSRF on unsafe methods, and platform-admin privilege."""
    _enforce_csrf_if_mutating(request, settings, auth_ctx)
    try:
        AuthorizationService.ensure_platform_admin(auth_ctx.user)
    except PlatformAdminRequiredError:
        actor_user_id = auth_ctx.user.id
        _persist_isolated_denial_audit(
            request=request,
            db=db,
            audit_label="platform-admin denial",
            audit_writer=lambda audit_db: AuthorizationService.record_platform_admin_denial_audit(
                audit_db,
                actor_user_id=actor_user_id,
            ),
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=GENERIC_PLATFORM_ADMIN_REQUIRED_MESSAGE,
        ) from None
    return auth_ctx
