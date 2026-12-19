"""Repository for server-verifiable tenant membership validation."""

import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session, joinedload

from sentinelx_api.models.identity import (
    Membership,
    MembershipStatus,
    Tenant,
    TenantStatus,
    User,
)


class MembershipRepository:
    """Membership lookup operations without internal transaction commits."""

    @staticmethod
    def get_active_membership_for_tenant(
        session: Session,
        *,
        user_id: uuid.UUID,
        tenant_id: uuid.UUID,
    ) -> Membership | None:
        """Return active Membership when user, membership, and tenant are all active."""
        stmt = (
            select(Membership)
            .join(Tenant, Membership.tenant_id == Tenant.id)
            .join(User, Membership.user_id == User.id)
            .options(joinedload(Membership.tenant), joinedload(Membership.user))
            .where(
                Membership.user_id == user_id,
                Membership.tenant_id == tenant_id,
                Membership.status == MembershipStatus.ACTIVE,
                Tenant.status == TenantStatus.ACTIVE,
                User.is_active.is_(True),
            )
        )
        return session.scalar(stmt)
