"""Centralized immutable Role-Based Access Control (RBAC) permission registry."""

from collections.abc import Mapping
from enum import StrEnum
from types import MappingProxyType

from sentinelx_api.models.identity import TenantRole


class Permission(StrEnum):
    """Fine-grained tenant-scoped permissions enforced server-side."""

    TENANT_READ = "tenant:read"
    MEMBERSHIP_READ = "membership:read"
    MEMBERSHIP_MANAGE = "membership:manage"
    AUDIT_READ = "audit:read"

    ASSET_READ = "asset:read"
    ASSET_MANAGE = "asset:manage"
    INTEGRATION_READ = "integration:read"
    INTEGRATION_MANAGE = "integration:manage"

    EVENT_READ = "event:read"
    ALERT_READ = "alert:read"
    ALERT_TRIAGE = "alert:triage"

    INCIDENT_READ = "incident:read"
    INCIDENT_MANAGE = "incident:manage"

    AI_INVESTIGATION_READ = "ai_investigation:read"
    AI_INVESTIGATION_RUN = "ai_investigation:run"

    PLAYBOOK_READ = "playbook:read"
    PLAYBOOK_MANAGE = "playbook:manage"

    RESPONSE_REQUEST = "response:request"
    RESPONSE_APPROVE = "response:approve"
    RESPONSE_EXECUTE = "response:execute"


_VIEWER_PERMISSIONS: frozenset[Permission] = frozenset(
    {
        Permission.TENANT_READ,
        Permission.ASSET_READ,
        Permission.EVENT_READ,
        Permission.ALERT_READ,
        Permission.INCIDENT_READ,
    }
)

_ANALYST_PERMISSIONS: frozenset[Permission] = _VIEWER_PERMISSIONS | frozenset(
    {
        Permission.INTEGRATION_READ,
        Permission.ALERT_TRIAGE,
        Permission.INCIDENT_MANAGE,
        Permission.AI_INVESTIGATION_READ,
        Permission.AI_INVESTIGATION_RUN,
        Permission.PLAYBOOK_READ,
        Permission.RESPONSE_REQUEST,
    }
)

_RESPONDER_PERMISSIONS: frozenset[Permission] = _ANALYST_PERMISSIONS | frozenset(
    {
        Permission.RESPONSE_APPROVE,
        Permission.RESPONSE_EXECUTE,
    }
)

_TENANT_ADMIN_PERMISSIONS: frozenset[Permission] = _RESPONDER_PERMISSIONS | frozenset(
    {
        Permission.MEMBERSHIP_READ,
        Permission.MEMBERSHIP_MANAGE,
        Permission.AUDIT_READ,
        Permission.ASSET_MANAGE,
        Permission.INTEGRATION_MANAGE,
        Permission.PLAYBOOK_MANAGE,
    }
)


def _validate_role_permissions_registry(
    registry: Mapping[TenantRole, frozenset[Permission]],
) -> None:
    expected_roles = set(TenantRole)
    configured_roles = set(registry.keys())
    if configured_roles != expected_roles:
        missing = sorted(role.value for role in expected_roles - configured_roles)
        extra = sorted(str(role) for role in configured_roles - expected_roles)
        raise RuntimeError(f"ROLE_PERMISSIONS incomplete: missing={missing!r}, extra={extra!r}")
    for role, perms in registry.items():
        if not isinstance(role, TenantRole):
            raise RuntimeError(f"Invalid role key in ROLE_PERMISSIONS: {role!r}")
        if not isinstance(perms, frozenset) or not all(isinstance(p, Permission) for p in perms):
            raise RuntimeError(f"Permissions for {role.value} must be a frozenset[Permission]")


_RAW_ROLE_PERMISSIONS: dict[TenantRole, frozenset[Permission]] = {
    TenantRole.TENANT_ADMIN: _TENANT_ADMIN_PERMISSIONS,
    TenantRole.ANALYST: _ANALYST_PERMISSIONS,
    TenantRole.RESPONDER: _RESPONDER_PERMISSIONS,
    TenantRole.VIEWER: _VIEWER_PERMISSIONS,
}
_validate_role_permissions_registry(_RAW_ROLE_PERMISSIONS)

ROLE_PERMISSIONS: Mapping[TenantRole, frozenset[Permission]] = MappingProxyType(
    _RAW_ROLE_PERMISSIONS
)


def permissions_for_role(role: TenantRole) -> frozenset[Permission]:
    """Return the immutable permission set granted to a valid TenantRole."""
    if not isinstance(role, TenantRole):
        raise ValueError(f"Unknown tenant role: {role!r}")
    return ROLE_PERMISSIONS[role]


def role_has_permission(role: TenantRole, permission: Permission) -> bool:
    """Return True iff a valid TenantRole grants a valid Permission."""
    if not isinstance(role, TenantRole) or not isinstance(permission, Permission):
        return False
    return permission in ROLE_PERMISSIONS[role]
