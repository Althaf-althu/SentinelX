"""Append-only repository interface for audit logs."""

import uuid
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from sentinelx_api.models.identity import AuditLog, AuditOutcome


class AuditLogRepository:
    """Append-only audit log persistence and scoped read access.

    Updates and deletes are intentionally omitted from this interface so
    application code cannot mutate audit history.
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
        limit: int = 100,
        offset: int = 0,
    ) -> list[AuditLog]:
        """Return newest audit entries strictly scoped to a single tenant."""
        stmt = (
            select(AuditLog)
            .where(AuditLog.tenant_id == tenant_id)
            .order_by(AuditLog.created_at.desc())
            .limit(limit)
            .offset(offset)
        )
        return list(session.scalars(stmt))

    @staticmethod
    def list_platform_events(
        session: Session,
        *,
        limit: int = 100,
        offset: int = 0,
    ) -> list[AuditLog]:
        """Return platform-level audit entries where tenant_id is null."""
        stmt = (
            select(AuditLog)
            .where(AuditLog.tenant_id.is_(None))
            .order_by(AuditLog.created_at.desc())
            .limit(limit)
            .offset(offset)
        )
        return list(session.scalars(stmt))
