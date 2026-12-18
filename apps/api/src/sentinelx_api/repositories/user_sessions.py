"""Repository for database-backed user sessions and server-verifiable revocation.

Transaction Management:
    Repository methods never call ``session.commit()`` or ``session.rollback()``.
    Callers (service layer / request transaction scopes) own transaction
    boundaries, commits, and rollbacks. Methods use ``flush()`` and atomic SQL
    ``UPDATE`` statements so concurrent operations remain race-safe inside the
    caller's transaction.

Session Retention & Cleanup Strategy:
    Expired and revoked ``user_sessions`` records are retained for a bounded
    post-expiration audit correlation window (e.g., 30-90 days) rather than
    deleted immediately on logout. When background maintenance is introduced in a
    later sprint, expired rows beyond retention should be purged in bounded
    batches using ``ix_user_sessions_expires_at``.
"""

import hmac
import uuid
from datetime import UTC, datetime

from sqlalchemy import or_, select, update
from sqlalchemy.engine import CursorResult
from sqlalchemy.orm import Session

from sentinelx_api.db import utcnow
from sentinelx_api.models.identity import User, UserSession, validate_token_digest
from sentinelx_api.security.tokens import (
    SessionTokenClaims,
    decode_session_token,
    hash_token,
)


def _require_utc(value: datetime, field_name: str) -> datetime:
    """Validate that a caller-supplied datetime is timezone-aware and normalize to UTC."""
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError(f"{field_name} must be timezone-aware")
    return value.astimezone(UTC)


def _read_db_utc(value: datetime) -> datetime:
    """Normalize DB-returned datetimes (e.g. SQLite naive storage) to UTC."""
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


class UserSessionRepository:
    """Persistence and atomic revocation operations for UserSession records."""

    @staticmethod
    def create_session(
        session: Session,
        *,
        session_id: uuid.UUID,
        user_id: uuid.UUID,
        token_digest: str,
        expires_at: datetime,
        created_at: datetime | None = None,
    ) -> UserSession:
        """Persist a new active session using its SHA-256 token digest."""
        validated_digest = validate_token_digest(token_digest)
        resolved_created = (
            _require_utc(created_at, "created_at") if created_at is not None else utcnow()
        )
        resolved_expires = _require_utc(expires_at, "expires_at")
        if resolved_expires <= resolved_created:
            raise ValueError("expires_at must be strictly after created_at")

        record = UserSession(
            id=session_id,
            user_id=user_id,
            token_digest=validated_digest,
            created_at=resolved_created,
            expires_at=resolved_expires,
        )
        session.add(record)
        session.flush()
        return record

    @staticmethod
    def find_active_by_digest(
        session: Session,
        token_digest: str,
        *,
        now: datetime | None = None,
        expected_session_id: uuid.UUID | None = None,
        expected_user_id: uuid.UUID | None = None,
    ) -> UserSession | None:
        """Return an unrevoked, unexpired session belonging to an active user."""
        current_time = _require_utc(now, "now") if now is not None else utcnow()
        try:
            validated_digest = validate_token_digest(token_digest)
        except ValueError:
            return None

        conditions = [
            UserSession.token_digest == validated_digest,
            UserSession.revoked_at.is_(None),
            UserSession.expires_at > current_time,
            User.is_active.is_(True),
        ]
        if expected_session_id is not None:
            conditions.append(UserSession.id == expected_session_id)
        if expected_user_id is not None:
            conditions.append(UserSession.user_id == expected_user_id)

        stmt = select(UserSession).join(User, UserSession.user_id == User.id).where(*conditions)
        record = session.scalar(stmt)
        if record is None:
            return None
        if record.revoked_at is not None or _read_db_utc(record.expires_at) <= current_time:
            return None
        if not hmac.compare_digest(record.token_digest, validated_digest):
            return None
        return record

    @staticmethod
    def verify_active_session_token(
        session: Session,
        raw_token: str,
        *,
        secret_key: str,
        now: datetime | None = None,
    ) -> tuple[UserSession, SessionTokenClaims] | None:
        """Verify JWT signature/claims and confirm an active session for an active user.

        Raises TokenValidationError for malformed, expired, or forged JWTs.
        Returns None if the DB session is missing, revoked, expired, mismatched,
        or belongs to an inactive user.
        """
        current_time = _require_utc(now, "now") if now is not None else utcnow()
        claims = decode_session_token(raw_token, secret_key=secret_key)
        if claims.expires_at <= current_time:
            return None

        presented_digest = hash_token(raw_token)
        record = UserSessionRepository.find_active_by_digest(
            session,
            presented_digest,
            now=current_time,
            expected_session_id=claims.session_id,
            expected_user_id=claims.user_id,
        )
        if record is None:
            return None
        if record.id != claims.session_id or record.user_id != claims.user_id:
            return None
        if not hmac.compare_digest(record.token_digest, presented_digest):
            return None
        return record, claims

    @staticmethod
    def update_last_used_at(
        session: Session,
        session_id: uuid.UUID,
        *,
        used_at: datetime | None = None,
    ) -> bool:
        """Atomically advance last_used_at if the session and user are active."""
        current_time = _require_utc(used_at, "used_at") if used_at is not None else utcnow()
        active_user_exists = (
            select(User.id).where(User.id == UserSession.user_id, User.is_active.is_(True)).exists()
        )
        stmt = (
            update(UserSession)
            .where(
                UserSession.id == session_id,
                UserSession.revoked_at.is_(None),
                UserSession.expires_at > current_time,
                or_(
                    UserSession.last_used_at.is_(None),
                    UserSession.last_used_at < current_time,
                ),
                active_user_exists,
            )
            .values(last_used_at=current_time)
            .execution_options(synchronize_session="fetch")
        )
        result: CursorResult[object] = session.execute(stmt)  # type: ignore[assignment]
        session.flush()
        return int(result.rowcount or 0) > 0

    @staticmethod
    def revoke_session(
        session: Session,
        session_id: uuid.UUID,
        *,
        user_id: uuid.UUID | None = None,
        revoked_at: datetime | None = None,
    ) -> bool:
        """Atomically revoke an active session without overwriting an existing revoked_at."""
        current_time = (
            _require_utc(revoked_at, "revoked_at") if revoked_at is not None else utcnow()
        )
        conditions = [
            UserSession.id == session_id,
            UserSession.revoked_at.is_(None),
        ]
        if user_id is not None:
            conditions.append(UserSession.user_id == user_id)

        stmt = (
            update(UserSession)
            .where(*conditions)
            .values(revoked_at=current_time)
            .execution_options(synchronize_session="fetch")
        )
        result: CursorResult[object] = session.execute(stmt)  # type: ignore[assignment]
        session.flush()
        return int(result.rowcount or 0) > 0

    @staticmethod
    def revoke_all_for_user(
        session: Session,
        user_id: uuid.UUID,
        *,
        revoked_at: datetime | None = None,
    ) -> int:
        """Atomically revoke all unrevoked sessions belonging to a user."""
        current_time = (
            _require_utc(revoked_at, "revoked_at") if revoked_at is not None else utcnow()
        )
        stmt = (
            update(UserSession)
            .where(
                UserSession.user_id == user_id,
                UserSession.revoked_at.is_(None),
            )
            .values(revoked_at=current_time)
            .execution_options(synchronize_session="fetch")
        )
        result: CursorResult[object] = session.execute(stmt)  # type: ignore[assignment]
        session.flush()
        return int(result.rowcount or 0)
