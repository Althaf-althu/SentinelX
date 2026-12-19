"""Repository for tenant lookup and authenticated user tenant discovery."""

import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session

from sentinelx_api.models.identity import (
    Membership,
    MembershipStatus,
    Tenant,
    TenantStatus,
    User,
)


class TenantRepository:
    """Read and discovery operations for Tenant records without internal commits."""

    @staticmethod
    def get_active_by_id(session: Session, tenant_id: uuid.UUID) -> Tenant | None:
        """Return an active Tenant by primary key, or None if missing/inactive."""
        stmt = select(Tenant).where(
            Tenant.id == tenant_id,
            Tenant.status == TenantStatus.ACTIVE,
        )
        return session.scalar(stmt)

    @staticmethod
    def list_accessible_for_user(
        session: Session,
        user_id: uuid.UUID,
    ) -> list[tuple[Tenant, Membership]]:
        """Return (Tenant, Membership) pairs where user, membership, and tenant are active."""
        stmt = (
            select(Tenant, Membership)
            .join(Membership, Membership.tenant_id == Tenant.id)
            .join(User, Membership.user_id == User.id)
            .where(
                Membership.user_id == user_id,
                Membership.status == MembershipStatus.ACTIVE,
                Tenant.status == TenantStatus.ACTIVE,
                User.is_active.is_(True),
            )
            .order_by(Tenant.name.asc(), Tenant.id.asc())
        )
        return [(row[0], row[1]) for row in session.execute(stmt).all()]
