"""Application-layer authorization, response-action preconditions, and denial audits.

Transaction Ownership & Future RLS Notes:
    ``AuthorizationService`` never calls ``session.commit()`` or
    ``session.rollback()``. Callers own transaction boundaries and isolated
    denial-audit commits.

    PostgreSQL Row-Level Security (RLS) and transaction-local audit-scope GUCs
    are intentionally NOT implemented in Stage 3C.2 (reserved for Stage 3C.3):
    - ``record_permission_denial_audit`` records ``tenant_id`` for verified active
      tenant memberships (compatible with future tenant-scoped ``audit_logs``
      RLS ``INSERT`` policies once the isolated audit session binds tenant context).
    - ``record_platform_admin_denial_audit`` records ``tenant_id=None`` so
      platform-admin denials remain auditable without granting platform admins
      tenant-data access (compatible with future ``audit_logs`` pre-tenant/platform
      ``INSERT`` policies).
"""

import logging
import uuid
from dataclasses import dataclass
from enum import StrEnum

from sqlalchemy.orm import Session

from sentinelx_api.models.identity import (
    AuditOutcome,
    MembershipStatus,
    TenantRole,
    TenantStatus,
    User,
)
from sentinelx_api.repositories.audit_logs import AuditLogRepository
from sentinelx_api.security.permissions import Permission, role_has_permission
from sentinelx_api.services.tenancy import TenantContext

logger = logging.getLogger(__name__)

GENERIC_PERMISSION_DENIED_MESSAGE = "Permission denied for the requested tenant operation"
GENERIC_PLATFORM_ADMIN_REQUIRED_MESSAGE = "Platform administrator privilege required"


class AuthorizationError(Exception):
    """Base error for application-layer authorization failures."""


class PermissionDeniedError(AuthorizationError):
    """Raised when an active tenant member lacks a required tenant permission."""

    def __init__(self, *, permission: Permission, role: TenantRole) -> None:
        super().__init__(GENERIC_PERMISSION_DENIED_MESSAGE)
        self.permission = permission
        self.role = role


class PlatformAdminRequiredError(AuthorizationError):
    """Raised when a non-admin or inactive principal requests platform-admin access."""


class ResponseAuthorizationError(AuthorizationError):
    """Raised when response-action workflow, identity, or anti-self-approval rules fail."""


class ResponseActionState(StrEnum):
    """Lifecycle states evaluated by pure response-action authorization rules."""

    PENDING_APPROVAL = "pending_approval"
    APPROVED = "approved"
    EXECUTED = "executed"
    REVOKED = "revoked"
    CANCELLED = "cancelled"
    FAILED = "failed"


@dataclass(frozen=True, slots=True)
class ResponseActionAuthorizationRecord:
    """Immutable domain representation of a response action for authorization checks."""

    action_id: uuid.UUID
    tenant_id: uuid.UUID
    requested_by_user_id: uuid.UUID
    state: ResponseActionState
    approved_by_user_id: uuid.UUID | None = None
    approved_for_action_id: uuid.UUID | None = None
    approved_for_tenant_id: uuid.UUID | None = None


class AuthorizationService:
    """Enforces centralized tenant RBAC, platform-admin isolation, and response guardrails."""

    @staticmethod
    def ensure_tenant_permission(tenant_ctx: TenantContext, permission: Permission) -> None:
        """Verify active principal/tenant/membership and centralized role permission.

        ``tenant_ctx.user.is_platform_admin`` is intentionally never consulted;
        platform administrators receive zero implicit tenant permissions.
        """
        if (
            not tenant_ctx.user.is_active
            or tenant_ctx.tenant.status != TenantStatus.ACTIVE
            or tenant_ctx.membership.status != MembershipStatus.ACTIVE
            or tenant_ctx.membership.user_id != tenant_ctx.user.id
            or tenant_ctx.membership.tenant_id != tenant_ctx.tenant.id
            or tenant_ctx.role != tenant_ctx.membership.role
            or not role_has_permission(tenant_ctx.role, permission)
        ):
            logger.info(
                "authz.permission outcome=denied role=%s permission=%s",
                tenant_ctx.role.value,
                permission.value,
            )
            raise PermissionDeniedError(permission=permission, role=tenant_ctx.role)

    @staticmethod
    def ensure_platform_admin(user: User) -> None:
        """Require an active user with explicit platform administrator privilege."""
        if not user.is_active or not user.is_platform_admin:
            logger.info("authz.platform_admin outcome=denied")
            raise PlatformAdminRequiredError(GENERIC_PLATFORM_ADMIN_REQUIRED_MESSAGE)

    @staticmethod
    def authorize_response_request(
        tenant_ctx: TenantContext,
        *,
        target_tenant_id: uuid.UUID,
    ) -> None:
        """Authorize creating a response-action request within the exact active tenant."""
        if tenant_ctx.tenant.id != target_tenant_id:
            raise ResponseAuthorizationError("Response request tenant mismatch")
        AuthorizationService.ensure_tenant_permission(tenant_ctx, Permission.RESPONSE_REQUEST)

    @staticmethod
    def authorize_response_approval(
        tenant_ctx: TenantContext,
        *,
        action: ResponseActionAuthorizationRecord,
        expected_action_id: uuid.UUID,
        expected_tenant_id: uuid.UUID,
    ) -> None:
        """Authorize approving a pending response action with mandatory anti-self-approval."""
        if tenant_ctx.tenant.id != expected_tenant_id or action.tenant_id != expected_tenant_id:
            raise ResponseAuthorizationError("Response approval tenant mismatch")
        if action.action_id != expected_action_id:
            raise ResponseAuthorizationError("Response approval action mismatch")

        AuthorizationService.ensure_tenant_permission(tenant_ctx, Permission.RESPONSE_APPROVE)

        if action.state != ResponseActionState.PENDING_APPROVAL:
            raise ResponseAuthorizationError("Response action is not pending approval")
        if action.approved_by_user_id is not None:
            raise ResponseAuthorizationError("Response action already carries an approval")
        if tenant_ctx.user.id == action.requested_by_user_id:
            raise ResponseAuthorizationError("Requester cannot approve their own response action")

    @staticmethod
    def authorize_response_execution(
        tenant_ctx: TenantContext,
        *,
        action: ResponseActionAuthorizationRecord,
        expected_action_id: uuid.UUID,
        expected_tenant_id: uuid.UUID,
    ) -> None:
        """Authorize executing an approved, bound, non-self-approved response action."""
        if tenant_ctx.tenant.id != expected_tenant_id or action.tenant_id != expected_tenant_id:
            raise ResponseAuthorizationError("Response execution tenant mismatch")
        if action.action_id != expected_action_id:
            raise ResponseAuthorizationError("Response execution action mismatch")

        AuthorizationService.ensure_tenant_permission(tenant_ctx, Permission.RESPONSE_EXECUTE)

        if action.state != ResponseActionState.APPROVED:
            raise ResponseAuthorizationError("Response action is not in approved state")
        if action.approved_by_user_id is None:
            raise ResponseAuthorizationError("Response action lacks an approval")
        if action.approved_by_user_id == action.requested_by_user_id:
            raise ResponseAuthorizationError("Self-approved response actions cannot be executed")
        if (
            action.approved_for_action_id != action.action_id
            or action.approved_for_tenant_id != action.tenant_id
        ):
            raise ResponseAuthorizationError(
                "Response approval is not bound to the target action and tenant"
            )

    @staticmethod
    def record_permission_denial_audit(
        audit_session: Session,
        *,
        tenant_id: uuid.UUID,
        actor_user_id: uuid.UUID,
        role: TenantRole,
        permission: Permission,
    ) -> None:
        """Append a tenant-scoped permission-denial audit entry without committing."""
        AuditLogRepository.append(
            audit_session,
            tenant_id=tenant_id,
            actor_user_id=actor_user_id,
            action="authz.permission_denied",
            resource_type="tenant_permission",
            resource_id=permission.value,
            outcome=AuditOutcome.DENIED,
            metadata={"role": role.value, "permission": permission.value},
        )

    @staticmethod
    def record_platform_admin_denial_audit(
        audit_session: Session,
        *,
        actor_user_id: uuid.UUID,
    ) -> None:
        """Append a platform-scoped denial audit entry (tenant_id=None) without committing."""
        AuditLogRepository.append(
            audit_session,
            tenant_id=None,
            actor_user_id=actor_user_id,
            action="authz.platform_admin_denied",
            resource_type="platform_admin",
            resource_id=None,
            outcome=AuditOutcome.DENIED,
            metadata={"reason": "platform_admin_required"},
        )
