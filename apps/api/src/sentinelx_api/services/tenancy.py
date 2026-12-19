"""Application-layer tenant resolution, context binding, and denial audit logging."""

import logging
import uuid
from dataclasses import dataclass

from sqlalchemy.orm import Session

from sentinelx_api.db import bind_tenant_db_context
from sentinelx_api.models.identity import (
    AuditOutcome,
    Membership,
    Tenant,
    TenantRole,
    User,
    UserSession,
)
from sentinelx_api.repositories.audit_logs import AuditLogRepository
from sentinelx_api.repositories.memberships import MembershipRepository
from sentinelx_api.security.tokens import SessionTokenClaims

logger = logging.getLogger(__name__)

GENERIC_TENANT_DENIED_MESSAGE = "Access to the requested tenant is denied"


class TenantAccessDeniedError(Exception):
    """Raised when the user lacks active membership in an active target tenant."""


@dataclass(frozen=True, slots=True)
class TenantContext:
    """Verified user, session, active tenant, and active membership role."""

    user: User
    session: UserSession
    claims: SessionTokenClaims
    tenant: Tenant
    membership: Membership
    role: TenantRole


class TenancyService:
    """Resolves active tenant membership and establishes transaction-scoped DB context."""

    @staticmethod
    def resolve_tenant_context(
        session: Session,
        *,
        user: User,
        user_session: UserSession,
        claims: SessionTokenClaims,
        tenant_id: uuid.UUID,
    ) -> TenantContext:
        """Validate active membership + tenant status, then bind transaction DB context.

        Platform administrator privilege (``user.is_platform_admin``) never grants
        automatic customer-tenant access. Does not commit or roll back ``session``.
        """
        if not user.is_active:
            logger.info("authz.tenant_access outcome=denied reason=inactive_user")
            raise TenantAccessDeniedError(GENERIC_TENANT_DENIED_MESSAGE)

        membership = MembershipRepository.get_active_membership_for_tenant(
            session,
            user_id=user.id,
            tenant_id=tenant_id,
        )
        if membership is None:
            logger.info("authz.tenant_access outcome=denied")
            raise TenantAccessDeniedError(GENERIC_TENANT_DENIED_MESSAGE)

        bind_tenant_db_context(
            session,
            tenant_id=membership.tenant.id,
            user_id=user.id,
        )
        return TenantContext(
            user=user,
            session=user_session,
            claims=claims,
            tenant=membership.tenant,
            membership=membership,
            role=membership.role,
        )

    @staticmethod
    def record_tenant_denial_audit(
        audit_session: Session,
        *,
        actor_user_id: uuid.UUID,
        requested_tenant_id: uuid.UUID,
    ) -> None:
        """Append a platform-scoped denial audit record using an isolated audit session.

        Uses ``tenant_id=None`` so the audit entry never violates FK constraints on
        nonexistent tenants and never establishes unauthorized tenant context.
        Does not commit or roll back ``audit_session``.
        """
        AuditLogRepository.append(
            audit_session,
            tenant_id=None,
            actor_user_id=actor_user_id,
            action="authz.tenant_access_denied",
            resource_type="tenant",
            resource_id=str(requested_tenant_id),
            outcome=AuditOutcome.DENIED,
            metadata={"reason": "tenant_access_denied"},
        )
