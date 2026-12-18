"""Append-only repository interface for audit logs."""

import uuid
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from sentinelx_api.models.identity import AuditLog, AuditOutcome

DEFAULT_AUDIT_LOG_LIMIT = 100
MAX_AUDIT_LOG_LIMIT = 500


def _validate_pagination(limit: int, offset: int) -> None:
    if limit < 1 or limit > MAX_AUDIT_LOG_LIMIT:
        raise ValueError(f"limit must be between 1 and {MAX_AUDIT_LOG_LIMIT}")
    if offset < 0:
        raise ValueError("offset must be greater than or equal to 0")


class AuditLogRepository:
    """Append-only audit log persistence and scoped read access.

    Updates and deletes are intentionally omitted from this interface so
    application services do not mutate audit history. Repository restrictions
    alone do not guarantee database-level immutability: direct SQL sessions,
    privileged DB users, or migrations can still alter rows until runtime DB
    role permissions (SELECT/INSERT only) and optional DB triggers are applied.
    """

    @staticmethod
    def append(
        session: Session,
        *,
        action: str,
        resource_type: str,
        outcome: AuditOutcome,
        tenant_id: uuid.UUID | None = None,
        actor_user_id: uuid.UUID | None = None,
        resource_id: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> AuditLog:
        """Insert a new audit log entry without exposing update or delete operations."""
        entry = AuditLog(
            tenant_id=tenant_id,
            actor_user_id=actor_user_id,
            action=action,
            resource_type=resource_type,
            resource_id=resource_id,
            outcome=outcome,
            details=dict(metadata) if metadata is not None else {},
        )
        session.add(entry)
        session.flush()
        return entry

    @staticmethod
    def list_for_tenant(
        session: Session,
        tenant_id: uuid.UUID,
        *,
        limit: int = DEFAULT_AUDIT_LOG_LIMIT,
        offset: int = 0,
    ) -> list[AuditLog]:
        """Return newest audit entries strictly scoped to a single tenant."""
        _validate_pagination(limit, offset)
        stmt = (
            select(AuditLog)
            .where(AuditLog.tenant_id == tenant_id)
            .order_by(AuditLog.created_at.desc(), AuditLog.id.desc())
            .limit(limit)
            .offset(offset)
        )
        return list(session.scalars(stmt))

    @staticmethod
    def list_platform_events(
        session: Session,
        *,
        limit: int = DEFAULT_AUDIT_LOG_LIMIT,
        offset: int = 0,
    ) -> list[AuditLog]:
        """Return platform-level audit entries where tenant_id is null."""
        _validate_pagination(limit, offset)
        stmt = (
            select(AuditLog)
            .where(AuditLog.tenant_id.is_(None))
            .order_by(AuditLog.created_at.desc(), AuditLog.id.desc())
            .limit(limit)
            .offset(offset)
        )
        return list(session.scalars(stmt))
