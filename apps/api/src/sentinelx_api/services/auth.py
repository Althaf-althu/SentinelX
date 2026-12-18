"""Application-layer password authentication service.

Transaction Ownership & Failed-Login Audit Limitation:
    ``AuthService`` never calls ``session.commit()`` or ``session.rollback()``.
    The caller (API endpoint or workflow coordinator) owns transaction
    boundaries. When authentication fails with ``InvalidCredentialsError``, any
    ``AuditLog(outcome=FAILURE)`` entry appended to ``session`` remains
    uncommitted in the caller's transaction; failed-login audit events are NOT
    durably persisted unless the caller explicitly commits them (or logs them
    in an isolated transaction) rather than rolling back the entire session.
"""

import logging
import uuid
from dataclasses import dataclass
from datetime import datetime

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from sentinelx_api.config import Settings
from sentinelx_api.db import utcnow
from sentinelx_api.models.identity import AuditOutcome, User, UserSession, normalize_email
from sentinelx_api.repositories.audit_logs import AuditLogRepository
from sentinelx_api.repositories.user_sessions import UserSessionRepository
from sentinelx_api.security.passwords import (
    PasswordHashingBusyError,
    verify_dummy_password,
    verify_password,
)
from sentinelx_api.security.tokens import (
    SessionTokenClaims,
    create_session_token,
    hash_token,
)

logger = logging.getLogger(__name__)

MAX_EMAIL_INPUT_LENGTH = 320
GENERIC_AUTH_FAILURE_MESSAGE = "Invalid email or password"
GENERIC_AUTH_BUSY_MESSAGE = "Authentication is temporarily unavailable; please retry"


class AuthenticationError(Exception):
    """Base error for application-layer authentication failures."""


class InvalidCredentialsError(AuthenticationError):
    """Generic failure raised for unknown, inactive, or invalid credentials."""


class AuthenticationBusyError(AuthenticationError):
    """Raised when Argon2id concurrency capacity is saturated."""


@dataclass(frozen=True, slots=True)
class AuthenticatedSession:
    """Result of successful password authentication and DB session creation."""

    user: User
    session_record: UserSession
    session_token: str
    claims: SessionTokenClaims


def _parse_bounded_email(raw_email: str) -> str | None:
    """Bound and normalize email input safely without exposing validation specifics."""
    if not isinstance(raw_email, str) or len(raw_email) > MAX_EMAIL_INPUT_LENGTH:
        return None
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw_email):
        return None
    try:
        return normalize_email(raw_email)
    except ValueError:
        return None


def _record_failed_login(session: Session, *, actor_user_id: uuid.UUID | None) -> None:
    """Append a generic failed-login audit entry without sensitive data."""
    AuditLogRepository.append(
        session,
        tenant_id=None,
        actor_user_id=actor_user_id,
        action="auth.login",
        resource_type="user_session",
        resource_id=None,
        outcome=AuditOutcome.FAILURE,
        metadata={"reason": "invalid_credentials"},
    )


class AuthService:
    """Coordinates password verification, session issuance, and audit logging."""

    @staticmethod
    def authenticate_with_password(
        session: Session,
        *,
        email: str,
        password: str,
        settings: Settings,
        now: datetime | None = None,
    ) -> AuthenticatedSession:
        """Authenticate an active user and create a bound DB-backed session.

        Does not commit or roll back ``session``.
        """
        current_time = now if now is not None else utcnow()
        if current_time.tzinfo is None or current_time.utcoffset() is None:
            raise ValueError("now must be timezone-aware")

        normalized_email = _parse_bounded_email(email)
        user: User | None = None
        if normalized_email is not None:
            user = session.scalar(select(User).where(func.lower(User.email) == normalized_email))

        try:
            if user is None or user.password_hash is None:
                verify_dummy_password(password)
                password_ok = False
            else:
                password_ok = verify_password(password, user.password_hash)
        except PasswordHashingBusyError:
            logger.warning("auth.login outcome=busy")
            raise AuthenticationBusyError(GENERIC_AUTH_BUSY_MESSAGE) from None

        if user is None or not password_ok or not user.is_active:
            _record_failed_login(session, actor_user_id=user.id if user is not None else None)
            logger.info("auth.login outcome=failure")
            raise InvalidCredentialsError(GENERIC_AUTH_FAILURE_MESSAGE)

        session_id = uuid.uuid4()
        session_token, claims = create_session_token(
            user_id=user.id,
            session_id=session_id,
            secret_key=settings.resolved_auth_secret(),
            ttl_minutes=settings.session_ttl_minutes,
            now=current_time,
        )
        token_digest = hash_token(session_token)

        session_record = UserSessionRepository.create_session(
            session,
            session_id=claims.session_id,
            user_id=user.id,
            token_digest=token_digest,
            expires_at=claims.expires_at,
            created_at=claims.issued_at,
        )
        AuditLogRepository.append(
            session,
            tenant_id=None,
            actor_user_id=user.id,
            action="auth.login",
            resource_type="user_session",
            resource_id=str(claims.session_id),
            outcome=AuditOutcome.SUCCESS,
            metadata={"auth_method": "password"},
        )
        logger.info("auth.login outcome=success")
        return AuthenticatedSession(
            user=user,
            session_record=session_record,
            session_token=session_token,
            claims=claims,
        )

    @staticmethod
    def revoke_session(
        session: Session,
        *,
        user_id: uuid.UUID,
        session_id: uuid.UUID,
        revoked_at: datetime | None = None,
    ) -> bool:
        """Atomically revoke one session owned by user_id and append an audit log.

        Does not commit or roll back ``session``.
        """
        revoked = UserSessionRepository.revoke_session(
            session,
            session_id,
            user_id=user_id,
            revoked_at=revoked_at,
        )
        AuditLogRepository.append(
            session,
            tenant_id=None,
            actor_user_id=user_id,
            action="auth.logout",
            resource_type="user_session",
            resource_id=str(session_id),
            outcome=AuditOutcome.SUCCESS,
            metadata={"revoked": revoked},
        )
        logger.info("auth.logout outcome=success")
        return revoked

    @staticmethod
    def revoke_all_sessions(
        session: Session,
        *,
        user_id: uuid.UUID,
        revoked_at: datetime | None = None,
    ) -> int:
        """Atomically revoke all active sessions for user_id and append an audit log.

        Does not commit or roll back ``session``.
        """
        revoked_count = UserSessionRepository.revoke_all_for_user(
            session,
            user_id,
            revoked_at=revoked_at,
        )
        AuditLogRepository.append(
            session,
            tenant_id=None,
            actor_user_id=user_id,
            action="auth.sessions_revoked_all",
            resource_type="user_session",
            resource_id=str(user_id),
            outcome=AuditOutcome.SUCCESS,
            metadata={"revoked_count": revoked_count},
        )
        logger.info("auth.sessions_revoked_all outcome=success count=%d", revoked_count)
        return revoked_count
