"""Tests for Stage 3C.2A centralized immutable RBAC permission registry."""

import logging
import uuid
from collections.abc import Generator
from datetime import UTC, datetime, timedelta
from types import MappingProxyType
from typing import Annotated, Any, cast

import pytest
from fastapi import APIRouter, Depends, FastAPI
from fastapi.testclient import TestClient
from pydantic import SecretStr
from sqlalchemy import create_engine, event, select, text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from sentinelx_api.api.deps import (
    AuthenticatedContext,
    get_db_session,
    require_csrf,
    require_platform_admin,
    require_tenant_permission,
)
from sentinelx_api.config import Settings
from sentinelx_api.db import Base, build_session_factory
from sentinelx_api.main import create_app
from sentinelx_api.models import (
    AuditLog,
    AuditOutcome,
    Membership,
    MembershipStatus,
    Tenant,
    TenantRole,
    TenantStatus,
    User,
    UserSession,
)
from sentinelx_api.security import (
    ROLE_PERMISSIONS,
    Permission,
    SessionTokenClaims,
    hash_password,
    permissions_for_role,
    role_has_permission,
)
from sentinelx_api.services import (
    AuthorizationService,
    PermissionDeniedError,
    PlatformAdminRequiredError,
    ResponseActionAuthorizationRecord,
    ResponseActionState,
    ResponseAuthorizationError,
    TenantContext,
)

EXPECTED_MATRIX: dict[TenantRole, set[Permission]] = {
    TenantRole.VIEWER: {
        Permission.TENANT_READ,
        Permission.ASSET_READ,
        Permission.EVENT_READ,
        Permission.ALERT_READ,
        Permission.INCIDENT_READ,
    },
    TenantRole.ANALYST: {
        Permission.TENANT_READ,
        Permission.ASSET_READ,
        Permission.INTEGRATION_READ,
        Permission.EVENT_READ,
        Permission.ALERT_READ,
        Permission.ALERT_TRIAGE,
        Permission.INCIDENT_READ,
        Permission.INCIDENT_MANAGE,
        Permission.AI_INVESTIGATION_READ,
        Permission.AI_INVESTIGATION_RUN,
        Permission.PLAYBOOK_READ,
        Permission.RESPONSE_REQUEST,
    },
    TenantRole.RESPONDER: {
        Permission.TENANT_READ,
        Permission.ASSET_READ,
        Permission.INTEGRATION_READ,
        Permission.EVENT_READ,
        Permission.ALERT_READ,
        Permission.ALERT_TRIAGE,
        Permission.INCIDENT_READ,
        Permission.INCIDENT_MANAGE,
        Permission.AI_INVESTIGATION_READ,
        Permission.AI_INVESTIGATION_RUN,
        Permission.PLAYBOOK_READ,
        Permission.RESPONSE_REQUEST,
        Permission.RESPONSE_APPROVE,
        Permission.RESPONSE_EXECUTE,
    },
    TenantRole.TENANT_ADMIN: set(Permission),
}


def test_permission_registry_exact_scope_and_completeness() -> None:
    all_permissions = list(Permission)
    permission_values = {perm.value for perm in all_permissions}
    assert len(all_permissions) == 20
    assert len(permission_values) == 20
    assert "event:ingest" not in permission_values
    assert {"ai_investigation:read", "ai_investigation:run"}.issubset(permission_values)
    assert {"response:request", "response:approve", "response:execute"}.issubset(permission_values)
    assert set(ROLE_PERMISSIONS.keys()) == set(TenantRole)


@pytest.mark.parametrize("role", list(TenantRole))
@pytest.mark.parametrize("permission", list(Permission))
def test_exhaustive_role_permission_matrix(role: TenantRole, permission: Permission) -> None:
    expected = permission in EXPECTED_MATRIX[role]
    assert role_has_permission(role, permission) is expected
    assert (permission in permissions_for_role(role)) is expected


def test_role_permissions_registry_is_immutable() -> None:
    assert isinstance(ROLE_PERMISSIONS, MappingProxyType)
    mutable_view = cast(Any, ROLE_PERMISSIONS)
    with pytest.raises(TypeError):
        mutable_view[TenantRole.VIEWER] = frozenset(Permission)
    with pytest.raises(TypeError):
        del mutable_view[TenantRole.VIEWER]

    viewer_perms = permissions_for_role(TenantRole.VIEWER)
    assert isinstance(viewer_perms, frozenset)
    with pytest.raises(AttributeError):
        cast(Any, viewer_perms).add(Permission.MEMBERSHIP_MANAGE)


def test_least_privilege_boundaries_and_invalid_inputs_fail_closed() -> None:
    # VIEWER can read incidents but cannot read or initiate AI investigations.
    assert role_has_permission(TenantRole.VIEWER, Permission.INCIDENT_READ) is True
    assert role_has_permission(TenantRole.VIEWER, Permission.AI_INVESTIGATION_READ) is False
    assert role_has_permission(TenantRole.VIEWER, Permission.AI_INVESTIGATION_RUN) is False

    # ANALYST can request response actions, never approve or execute.
    assert role_has_permission(TenantRole.ANALYST, Permission.RESPONSE_REQUEST) is True
    assert role_has_permission(TenantRole.ANALYST, Permission.RESPONSE_APPROVE) is False
    assert role_has_permission(TenantRole.ANALYST, Permission.RESPONSE_EXECUTE) is False

    # RESPONDER can view integrations and approve/execute responses, never manage tenant governance.
    assert role_has_permission(TenantRole.RESPONDER, Permission.INTEGRATION_READ) is True
    assert role_has_permission(TenantRole.RESPONDER, Permission.INTEGRATION_MANAGE) is False
    assert role_has_permission(TenantRole.RESPONDER, Permission.MEMBERSHIP_MANAGE) is False
    assert role_has_permission(TenantRole.RESPONDER, Permission.AUDIT_READ) is False
    assert role_has_permission(TenantRole.RESPONDER, Permission.PLAYBOOK_MANAGE) is False

    # Non-enum values must fail closed rather than matching raw strings.
    with pytest.raises(ValueError):
        permissions_for_role(cast(TenantRole, "tenant_admin"))
    assert role_has_permission(cast(TenantRole, "tenant_admin"), Permission.TENANT_READ) is False
    assert role_has_permission(TenantRole.TENANT_ADMIN, cast(Permission, "tenant:read")) is False


def _make_tenant_context(
    *,
    role: TenantRole,
    user_id: uuid.UUID | None = None,
    tenant_id: uuid.UUID | None = None,
    user_active: bool = True,
    is_platform_admin: bool = False,
    tenant_status: TenantStatus = TenantStatus.ACTIVE,
    membership_status: MembershipStatus = MembershipStatus.ACTIVE,
    membership_user_id: uuid.UUID | None = None,
    membership_tenant_id: uuid.UUID | None = None,
    membership_role: TenantRole | None = None,
) -> TenantContext:
    uid = user_id or uuid.uuid4()
    tid = tenant_id or uuid.uuid4()
    sid = uuid.uuid4()
    now = datetime.now(UTC)
    user = User(
        id=uid,
        email=f"{uid}@example.com",
        display_name="Test Principal",
        is_active=user_active,
        is_platform_admin=is_platform_admin,
    )
    tenant = Tenant(
        id=tid,
        name="Test Tenant",
        slug=f"tenant-{tid}",
        status=tenant_status,
    )
    membership = Membership(
        id=uuid.uuid4(),
        tenant_id=membership_tenant_id or tid,
        user_id=membership_user_id or uid,
        role=membership_role or role,
        status=membership_status,
    )
    user_session = UserSession(
        id=sid,
        user_id=uid,
        token_digest="0" * 64,
        created_at=now,
        expires_at=now + timedelta(minutes=30),
    )
    claims = SessionTokenClaims(
        user_id=uid,
        session_id=sid,
        csrf_token="csrf-token-value",
        issued_at=now,
        expires_at=now + timedelta(minutes=30),
    )
    return TenantContext(
        user=user,
        session=user_session,
        claims=claims,
        tenant=tenant,
        membership=membership,
        role=role,
    )


def test_authorization_service_tenant_permission_and_platform_admin_isolation() -> None:
    # Active role grants/denies per centralized matrix.
    analyst_ctx = _make_tenant_context(role=TenantRole.ANALYST)
    AuthorizationService.ensure_tenant_permission(analyst_ctx, Permission.AI_INVESTIGATION_RUN)
    with pytest.raises(PermissionDeniedError) as exc_info:
        AuthorizationService.ensure_tenant_permission(analyst_ctx, Permission.RESPONSE_APPROVE)
    assert exc_info.value.permission == Permission.RESPONSE_APPROVE
    assert exc_info.value.role == TenantRole.ANALYST

    # Platform admin with only VIEWER membership receives zero elevated tenant permissions.
    admin_viewer_ctx = _make_tenant_context(role=TenantRole.VIEWER, is_platform_admin=True)
    AuthorizationService.ensure_tenant_permission(admin_viewer_ctx, Permission.INCIDENT_READ)
    for forbidden in (
        Permission.AI_INVESTIGATION_READ,
        Permission.ALERT_TRIAGE,
        Permission.MEMBERSHIP_MANAGE,
    ):
        with pytest.raises(PermissionDeniedError):
            AuthorizationService.ensure_tenant_permission(admin_viewer_ctx, forbidden)

    # Inactive user, non-active tenant, non-active membership, or binding mismatch all fail closed.
    invalid_contexts = [
        _make_tenant_context(role=TenantRole.TENANT_ADMIN, user_active=False),
        _make_tenant_context(role=TenantRole.TENANT_ADMIN, tenant_status=TenantStatus.SUSPENDED),
        _make_tenant_context(role=TenantRole.TENANT_ADMIN, tenant_status=TenantStatus.ARCHIVED),
        _make_tenant_context(
            role=TenantRole.TENANT_ADMIN, membership_status=MembershipStatus.INVITED
        ),
        _make_tenant_context(
            role=TenantRole.TENANT_ADMIN, membership_status=MembershipStatus.SUSPENDED
        ),
        _make_tenant_context(
            role=TenantRole.TENANT_ADMIN, membership_status=MembershipStatus.REVOKED
        ),
        _make_tenant_context(role=TenantRole.TENANT_ADMIN, membership_user_id=uuid.uuid4()),
        _make_tenant_context(role=TenantRole.TENANT_ADMIN, membership_tenant_id=uuid.uuid4()),
        _make_tenant_context(role=TenantRole.TENANT_ADMIN, membership_role=TenantRole.VIEWER),
    ]
    for bad_ctx in invalid_contexts:
        with pytest.raises(PermissionDeniedError):
            AuthorizationService.ensure_tenant_permission(bad_ctx, Permission.TENANT_READ)

    # Separate platform-admin authorization.
    AuthorizationService.ensure_platform_admin(admin_viewer_ctx.user)
    with pytest.raises(PlatformAdminRequiredError):
        AuthorizationService.ensure_platform_admin(analyst_ctx.user)
    inactive_admin = _make_tenant_context(
        role=TenantRole.VIEWER, user_active=False, is_platform_admin=True
    ).user
    with pytest.raises(PlatformAdminRequiredError):
        AuthorizationService.ensure_platform_admin(inactive_admin)


def test_response_action_authorization_rules_and_anti_self_approval() -> None:
    tenant_id = uuid.uuid4()
    other_tenant_id = uuid.uuid4()
    action_id = uuid.uuid4()
    other_action_id = uuid.uuid4()
    analyst_id = uuid.uuid4()
    responder_id = uuid.uuid4()
    admin_id = uuid.uuid4()

    analyst_ctx = _make_tenant_context(
        role=TenantRole.ANALYST, user_id=analyst_id, tenant_id=tenant_id
    )
    responder_ctx = _make_tenant_context(
        role=TenantRole.RESPONDER, user_id=responder_id, tenant_id=tenant_id
    )
    admin_ctx = _make_tenant_context(
        role=TenantRole.TENANT_ADMIN, user_id=admin_id, tenant_id=tenant_id
    )
    viewer_ctx = _make_tenant_context(role=TenantRole.VIEWER, tenant_id=tenant_id)

    # 1. Request authorization.
    AuthorizationService.authorize_response_request(analyst_ctx, target_tenant_id=tenant_id)
    with pytest.raises(PermissionDeniedError):
        AuthorizationService.authorize_response_request(viewer_ctx, target_tenant_id=tenant_id)
    with pytest.raises(ResponseAuthorizationError):
        AuthorizationService.authorize_response_request(
            analyst_ctx, target_tenant_id=other_tenant_id
        )

    pending_action = ResponseActionAuthorizationRecord(
        action_id=action_id,
        tenant_id=tenant_id,
        requested_by_user_id=analyst_id,
        state=ResponseActionState.PENDING_APPROVAL,
    )

    # 2. Approval authorization: responder/admin allowed for another user; analyst denied.
    AuthorizationService.authorize_response_approval(
        responder_ctx,
        action=pending_action,
        expected_action_id=action_id,
        expected_tenant_id=tenant_id,
    )
    with pytest.raises(PermissionDeniedError):
        AuthorizationService.authorize_response_approval(
            analyst_ctx,
            action=pending_action,
            expected_action_id=action_id,
            expected_tenant_id=tenant_id,
        )

    # Mandatory anti-self-approval even for RESPONDER or TENANT_ADMIN.
    self_pending_responder = ResponseActionAuthorizationRecord(
        action_id=action_id,
        tenant_id=tenant_id,
        requested_by_user_id=responder_id,
        state=ResponseActionState.PENDING_APPROVAL,
    )
    with pytest.raises(ResponseAuthorizationError):
        AuthorizationService.authorize_response_approval(
            responder_ctx,
            action=self_pending_responder,
            expected_action_id=action_id,
            expected_tenant_id=tenant_id,
        )
    self_pending_admin = ResponseActionAuthorizationRecord(
        action_id=action_id,
        tenant_id=tenant_id,
        requested_by_user_id=admin_id,
        state=ResponseActionState.PENDING_APPROVAL,
    )
    with pytest.raises(ResponseAuthorizationError):
        AuthorizationService.authorize_response_approval(
            admin_ctx,
            action=self_pending_admin,
            expected_action_id=action_id,
            expected_tenant_id=tenant_id,
        )

    # Wrong tenant, wrong action ID, or non-pending state rejected.
    with pytest.raises(ResponseAuthorizationError):
        AuthorizationService.authorize_response_approval(
            responder_ctx,
            action=pending_action,
            expected_action_id=action_id,
            expected_tenant_id=other_tenant_id,
        )
    with pytest.raises(ResponseAuthorizationError):
        AuthorizationService.authorize_response_approval(
            responder_ctx,
            action=pending_action,
            expected_action_id=other_action_id,
            expected_tenant_id=tenant_id,
        )
    for bad_state in (
        ResponseActionState.APPROVED,
        ResponseActionState.EXECUTED,
        ResponseActionState.REVOKED,
        ResponseActionState.CANCELLED,
        ResponseActionState.FAILED,
    ):
        with pytest.raises(ResponseAuthorizationError):
            AuthorizationService.authorize_response_approval(
                responder_ctx,
                action=ResponseActionAuthorizationRecord(
                    action_id=action_id,
                    tenant_id=tenant_id,
                    requested_by_user_id=analyst_id,
                    state=bad_state,
                ),
                expected_action_id=action_id,
                expected_tenant_id=tenant_id,
            )

    # 3. Execution authorization: requires valid distinct approval bound to exact action + tenant.
    approved_action = ResponseActionAuthorizationRecord(
        action_id=action_id,
        tenant_id=tenant_id,
        requested_by_user_id=analyst_id,
        state=ResponseActionState.APPROVED,
        approved_by_user_id=responder_id,
        approved_for_action_id=action_id,
        approved_for_tenant_id=tenant_id,
    )
    AuthorizationService.authorize_response_execution(
        responder_ctx,
        action=approved_action,
        expected_action_id=action_id,
        expected_tenant_id=tenant_id,
    )
    AuthorizationService.authorize_response_execution(
        admin_ctx,
        action=approved_action,
        expected_action_id=action_id,
        expected_tenant_id=tenant_id,
    )
    with pytest.raises(PermissionDeniedError):
        AuthorizationService.authorize_response_execution(
            analyst_ctx,
            action=approved_action,
            expected_action_id=action_id,
            expected_tenant_id=tenant_id,
        )

    # Reject unapproved, already executed, revoked, cancelled, failed, self-approved, and rebound.
    bad_execution_records = [
        pending_action,
        ResponseActionAuthorizationRecord(
            action_id=action_id,
            tenant_id=tenant_id,
            requested_by_user_id=analyst_id,
            state=ResponseActionState.APPROVED,
            approved_by_user_id=None,
            approved_for_action_id=action_id,
            approved_for_tenant_id=tenant_id,
        ),
        ResponseActionAuthorizationRecord(
            action_id=action_id,
            tenant_id=tenant_id,
            requested_by_user_id=responder_id,
            state=ResponseActionState.APPROVED,
            approved_by_user_id=responder_id,
            approved_for_action_id=action_id,
            approved_for_tenant_id=tenant_id,
        ),
        ResponseActionAuthorizationRecord(
            action_id=action_id,
            tenant_id=tenant_id,
            requested_by_user_id=analyst_id,
            state=ResponseActionState.APPROVED,
            approved_by_user_id=responder_id,
            approved_for_action_id=other_action_id,
            approved_for_tenant_id=tenant_id,
        ),
        ResponseActionAuthorizationRecord(
            action_id=action_id,
            tenant_id=tenant_id,
            requested_by_user_id=analyst_id,
            state=ResponseActionState.APPROVED,
            approved_by_user_id=responder_id,
            approved_for_action_id=action_id,
            approved_for_tenant_id=other_tenant_id,
        ),
        *(
            ResponseActionAuthorizationRecord(
                action_id=action_id,
                tenant_id=tenant_id,
                requested_by_user_id=analyst_id,
                state=terminal_state,
                approved_by_user_id=responder_id,
                approved_for_action_id=action_id,
                approved_for_tenant_id=tenant_id,
            )
            for terminal_state in (
                ResponseActionState.EXECUTED,
                ResponseActionState.REVOKED,
                ResponseActionState.CANCELLED,
                ResponseActionState.FAILED,
            )
        ),
    ]
    for bad_record in bad_execution_records:
        with pytest.raises(ResponseAuthorizationError):
            AuthorizationService.authorize_response_execution(
                responder_ctx,
                action=bad_record,
                expected_action_id=action_id,
                expected_tenant_id=tenant_id,
            )


def test_authorization_denial_audit_methods_respect_caller_transactions() -> None:
    engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )

    @event.listens_for(engine, "connect")
    def _set_sqlite_pragma(dbapi_connection: object, _connection_record: object) -> None:
        cursor = dbapi_connection.cursor()  # type: ignore[attr-defined]
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()

    Base.metadata.create_all(engine)
    session_factory = build_session_factory(engine)
    try:
        with session_factory() as db:
            user = User(email="auditee@example.com", display_name="Auditee")
            tenant = Tenant(name="Audit Tenant", slug="audit-tenant")
            db.add_all([user, tenant])
            db.commit()
            uid = user.id
            tid = tenant.id

        # Must not commit internally: rollback discards uncommitted entries.
        with session_factory() as db:
            AuthorizationService.record_permission_denial_audit(
                db,
                tenant_id=tid,
                actor_user_id=uid,
                role=TenantRole.VIEWER,
                permission=Permission.INCIDENT_MANAGE,
            )
            db.rollback()

        with session_factory() as db:
            assert list(db.scalars(select(AuditLog))) == []

        # Caller commit persists both tenant permission denial and platform-admin denial.
        with session_factory() as db:
            AuthorizationService.record_permission_denial_audit(
                db,
                tenant_id=tid,
                actor_user_id=uid,
                role=TenantRole.VIEWER,
                permission=Permission.INCIDENT_MANAGE,
            )
            AuthorizationService.record_platform_admin_denial_audit(db, actor_user_id=uid)
            db.commit()

        with session_factory() as db:
            perm_audit = db.scalar(
                select(AuditLog).where(AuditLog.action == "authz.permission_denied")
            )
            assert perm_audit is not None
            assert perm_audit.tenant_id == tid
            assert perm_audit.actor_user_id == uid
            assert perm_audit.outcome == AuditOutcome.DENIED
            assert perm_audit.resource_type == "tenant_permission"
            assert perm_audit.resource_id == "incident:manage"
            assert perm_audit.details == {"role": "viewer", "permission": "incident:manage"}

            plat_audit = db.scalar(
                select(AuditLog).where(AuditLog.action == "authz.platform_admin_denied")
            )
            assert plat_audit is not None
            assert plat_audit.tenant_id is None
            assert plat_audit.actor_user_id == uid
            assert plat_audit.outcome == AuditOutcome.DENIED
            assert plat_audit.resource_type == "platform_admin"
            assert plat_audit.details == {"reason": "platform_admin_required"}
    finally:
        engine.dispose()


TEST_SECRET = "K9mP2xQ7vL4nR8wZ1cT6yB3fH5jD0sA9"
TRUSTED_ORIGIN = "http://localhost:3000"
VALID_PASSWORD = "CorrectHorseBatteryStaple!99"


def _mount_rbac_test_routes(app: FastAPI) -> None:
    """Mount ephemeral test-only RBAC and platform-admin routes."""
    tenant_router = APIRouter(prefix="/api/v1/tenants/{tenant_id}/_rbac_test")

    @tenant_router.api_route("/incidents", methods=["GET", "HEAD"])
    def read_incidents(
        ctx: Annotated[TenantContext, Depends(require_tenant_permission(Permission.INCIDENT_READ))],
        db: Annotated[Session, Depends(get_db_session)],
    ) -> dict[str, object]:
        bind = db.get_bind()
        guc: str | None = None
        if bind is not None and bind.dialect.name == "postgresql":
            guc = db.execute(text("SELECT current_setting('app.current_tenant_id', true)")).scalar()
        return {"tenant_id": str(ctx.tenant.id), "role": ctx.role.value, "db_tenant_guc": guc}

    @tenant_router.get("/ai-investigation")
    def read_ai_investigation(
        ctx: Annotated[
            TenantContext, Depends(require_tenant_permission(Permission.AI_INVESTIGATION_READ))
        ],
    ) -> dict[str, str]:
        return {"tenant_id": str(ctx.tenant.id), "role": ctx.role.value}

    @tenant_router.get("/integrations")
    def read_integrations(
        ctx: Annotated[
            TenantContext, Depends(require_tenant_permission(Permission.INTEGRATION_READ))
        ],
    ) -> dict[str, str]:
        return {"tenant_id": str(ctx.tenant.id), "role": ctx.role.value}

    @tenant_router.post("/alerts/triage")
    def triage_alert(
        ctx: Annotated[TenantContext, Depends(require_tenant_permission(Permission.ALERT_TRIAGE))],
        db: Annotated[Session, Depends(get_db_session)],
    ) -> dict[str, object]:
        bind = db.get_bind()
        guc: str | None = None
        if bind is not None and bind.dialect.name == "postgresql":
            guc = db.execute(text("SELECT current_setting('app.current_tenant_id', true)")).scalar()
        return {"tenant_id": str(ctx.tenant.id), "role": ctx.role.value, "db_tenant_guc": guc}

    @tenant_router.put("/incidents/manage")
    def manage_incident(
        ctx: Annotated[
            TenantContext, Depends(require_tenant_permission(Permission.INCIDENT_MANAGE))
        ],
    ) -> dict[str, str]:
        return {"tenant_id": str(ctx.tenant.id), "role": ctx.role.value}

    @tenant_router.patch("/response/approve")
    def approve_response(
        ctx: Annotated[
            TenantContext, Depends(require_tenant_permission(Permission.RESPONSE_APPROVE))
        ],
    ) -> dict[str, str]:
        return {"tenant_id": str(ctx.tenant.id), "role": ctx.role.value}

    @tenant_router.delete("/memberships/item")
    def delete_membership_probe(
        ctx: Annotated[
            TenantContext, Depends(require_tenant_permission(Permission.MEMBERSHIP_MANAGE))
        ],
    ) -> dict[str, str]:
        return {"tenant_id": str(ctx.tenant.id), "role": ctx.role.value}

    @tenant_router.post("/dedup-csrf")
    def dedup_csrf_probe(
        _csrf: Annotated[AuthenticatedContext, Depends(require_csrf)],
        ctx: Annotated[TenantContext, Depends(require_tenant_permission(Permission.ALERT_TRIAGE))],
    ) -> dict[str, str]:
        return {"tenant_id": str(ctx.tenant.id)}

    platform_router = APIRouter(prefix="/api/v1/platform/_rbac_test")

    @platform_router.get("/status")
    def read_platform_status(
        auth_ctx: Annotated[AuthenticatedContext, Depends(require_platform_admin)],
    ) -> dict[str, str]:
        return {"admin_user_id": str(auth_ctx.user.id)}

    @platform_router.post("/settings")
    def update_platform_settings(
        auth_ctx: Annotated[AuthenticatedContext, Depends(require_platform_admin)],
    ) -> dict[str, str]:
        return {"admin_user_id": str(auth_ctx.user.id)}

    app.include_router(tenant_router)
    app.include_router(platform_router)


def _build_sqlite_rbac_app() -> tuple[FastAPI, sessionmaker[Session]]:
    settings_kwargs: dict[str, Any] = {
        "app_env": "test",
        "auth_secret_key": SecretStr(TEST_SECRET),
        "cors_origins": [TRUSTED_ORIGIN],
        "rate_limit_enabled": False,
        "_env_file": None,
    }
    settings = Settings(**settings_kwargs)
    app = create_app(settings)
    engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )

    @event.listens_for(engine, "connect")
    def _set_sqlite_pragma(dbapi_connection: object, _connection_record: object) -> None:
        cursor = dbapi_connection.cursor()  # type: ignore[attr-defined]
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()

    Base.metadata.create_all(engine)
    session_factory = build_session_factory(engine)
    app.state.db_engine.dispose()
    app.state.db_engine = engine
    app.state.session_factory = session_factory
    _mount_rbac_test_routes(app)
    return app, session_factory


@pytest.fixture
def rbac_app() -> Generator[tuple[FastAPI, sessionmaker[Session]], None, None]:
    app, session_factory = _build_sqlite_rbac_app()
    try:
        yield app, session_factory
    finally:
        app.state.login_rate_limiter.close()
        app.state.db_engine.dispose()


def _seed_rbac_user(
    session_factory: sessionmaker[Session],
    *,
    email: str,
    is_platform_admin: bool = False,
) -> User:
    with session_factory() as db:
        user = User(
            email=email,
            display_name=email.split("@", 1)[0],
            password_hash=hash_password(VALID_PASSWORD),
            is_active=True,
            is_platform_admin=is_platform_admin,
        )
        db.add(user)
        db.commit()
        db.refresh(user)
        return user


def _seed_rbac_tenant(session_factory: sessionmaker[Session], *, slug: str) -> Tenant:
    with session_factory() as db:
        tenant = Tenant(name=f"Tenant {slug}", slug=slug, status=TenantStatus.ACTIVE)
        db.add(tenant)
        db.commit()
        db.refresh(tenant)
        return tenant


def _seed_rbac_membership(
    session_factory: sessionmaker[Session],
    *,
    tenant_id: uuid.UUID,
    user_id: uuid.UUID,
    role: TenantRole,
) -> None:
    with session_factory() as db:
        db.add(
            Membership(
                tenant_id=tenant_id,
                user_id=user_id,
                role=role,
                status=MembershipStatus.ACTIVE,
            )
        )
        db.commit()


def _login_http(client: TestClient, email: str) -> str:
    resp = client.post(
        "/api/v1/auth/login",
        json={"email": email, "password": VALID_PASSWORD},
        headers={"Origin": TRUSTED_ORIGIN},
    )
    assert resp.status_code == 200
    csrf = resp.cookies.get("sentinelx_csrf")
    assert isinstance(csrf, str)
    return csrf


def test_http_rbac_all_roles_cross_tenant_escalation_and_platform_admin_isolation(
    rbac_app: tuple[FastAPI, sessionmaker[Session]],
) -> None:
    app, session_factory = rbac_app
    multi_user = _seed_rbac_user(session_factory, email="multi-role@example.com")
    plat_admin = _seed_rbac_user(
        session_factory, email="plat-admin@example.com", is_platform_admin=True
    )

    t_viewer = _seed_rbac_tenant(session_factory, slug="t-viewer")
    t_analyst = _seed_rbac_tenant(session_factory, slug="t-analyst")
    t_responder = _seed_rbac_tenant(session_factory, slug="t-responder")
    t_admin = _seed_rbac_tenant(session_factory, slug="t-admin")

    _seed_rbac_membership(
        session_factory, tenant_id=t_viewer.id, user_id=multi_user.id, role=TenantRole.VIEWER
    )
    _seed_rbac_membership(
        session_factory, tenant_id=t_analyst.id, user_id=multi_user.id, role=TenantRole.ANALYST
    )
    _seed_rbac_membership(
        session_factory,
        tenant_id=t_responder.id,
        user_id=multi_user.id,
        role=TenantRole.RESPONDER,
    )
    _seed_rbac_membership(
        session_factory, tenant_id=t_admin.id, user_id=multi_user.id, role=TenantRole.TENANT_ADMIN
    )
    # Platform admin only has VIEWER in t_viewer and no membership anywhere else.
    _seed_rbac_membership(
        session_factory, tenant_id=t_viewer.id, user_id=plat_admin.id, role=TenantRole.VIEWER
    )

    client = TestClient(app)
    csrf = _login_http(client, "multi-role@example.com")
    headers = {"Origin": TRUSTED_ORIGIN, "X-CSRF-Token": csrf}

    # VIEWER tenant: safe read allowed without CSRF; AI/integrations/mutations denied.
    assert client.get(f"/api/v1/tenants/{t_viewer.id}/_rbac_test/incidents").status_code == 200
    assert client.head(f"/api/v1/tenants/{t_viewer.id}/_rbac_test/incidents").status_code == 200
    assert (
        client.get(f"/api/v1/tenants/{t_viewer.id}/_rbac_test/ai-investigation").status_code == 403
    )
    assert client.get(f"/api/v1/tenants/{t_viewer.id}/_rbac_test/integrations").status_code == 403
    assert (
        client.post(
            f"/api/v1/tenants/{t_viewer.id}/_rbac_test/alerts/triage", headers=headers
        ).status_code
        == 403
    )

    # ANALYST tenant: triage & AI read allowed; approve & governance delete denied.
    assert (
        client.get(f"/api/v1/tenants/{t_analyst.id}/_rbac_test/ai-investigation").status_code == 200
    )
    assert (
        client.post(
            f"/api/v1/tenants/{t_analyst.id}/_rbac_test/alerts/triage", headers=headers
        ).status_code
        == 200
    )
    assert (
        client.patch(
            f"/api/v1/tenants/{t_analyst.id}/_rbac_test/response/approve", headers=headers
        ).status_code
        == 403
    )
    assert (
        client.delete(
            f"/api/v1/tenants/{t_analyst.id}/_rbac_test/memberships/item", headers=headers
        ).status_code
        == 403
    )

    # RESPONDER tenant: integration read and response approve allowed; governance delete denied.
    assert (
        client.get(f"/api/v1/tenants/{t_responder.id}/_rbac_test/integrations").status_code == 200
    )
    assert (
        client.patch(
            f"/api/v1/tenants/{t_responder.id}/_rbac_test/response/approve", headers=headers
        ).status_code
        == 200
    )
    assert (
        client.delete(
            f"/api/v1/tenants/{t_responder.id}/_rbac_test/memberships/item", headers=headers
        ).status_code
        == 403
    )

    # TENANT_ADMIN tenant: governance delete allowed; platform-admin endpoint still denied!
    assert (
        client.delete(
            f"/api/v1/tenants/{t_admin.id}/_rbac_test/memberships/item", headers=headers
        ).status_code
        == 200
    )
    assert client.get("/api/v1/platform/_rbac_test/status").status_code == 403
    assert client.post("/api/v1/platform/_rbac_test/settings", headers=headers).status_code == 403

    # Platform admin: platform routes allowed; non-member tenants denied; VIEWER role only.
    plat_client = TestClient(app)
    plat_csrf = _login_http(plat_client, "plat-admin@example.com")
    plat_headers = {"Origin": TRUSTED_ORIGIN, "X-CSRF-Token": plat_csrf}

    assert plat_client.get("/api/v1/platform/_rbac_test/status").status_code == 200
    assert (
        plat_client.post("/api/v1/platform/_rbac_test/settings", headers=plat_headers).status_code
        == 200
    )
    assert plat_client.get(f"/api/v1/tenants/{t_admin.id}/_rbac_test/incidents").status_code == 403
    assert plat_client.get(f"/api/v1/tenants/{t_viewer.id}/_rbac_test/incidents").status_code == 200
    assert (
        plat_client.get(f"/api/v1/tenants/{t_viewer.id}/_rbac_test/ai-investigation").status_code
        == 403
    )
    assert (
        plat_client.delete(
            f"/api/v1/tenants/{t_viewer.id}/_rbac_test/memberships/item", headers=plat_headers
        ).status_code
        == 403
    )


def test_http_mandatory_csrf_before_rbac_dedup_and_denial_audit_503(
    caplog: pytest.LogCaptureFixture,
    rbac_app: tuple[FastAPI, sessionmaker[Session]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    app, session_factory = rbac_app
    viewer = _seed_rbac_user(session_factory, email="csrf-rbac@example.com")
    t1 = _seed_rbac_tenant(session_factory, slug="csrf-rbac-t1")
    _seed_rbac_membership(
        session_factory, tenant_id=t1.id, user_id=viewer.id, role=TenantRole.VIEWER
    )

    client = TestClient(app)
    csrf = _login_http(client, "csrf-rbac@example.com")

    # Unsafe methods (POST, PUT, PATCH, DELETE) must fail CSRF before tenant lookup/RBAC audit.
    unsafe_calls = [
        client.post(f"/api/v1/tenants/{t1.id}/_rbac_test/alerts/triage"),
        client.put(
            f"/api/v1/tenants/{t1.id}/_rbac_test/incidents/manage",
            headers={"Origin": TRUSTED_ORIGIN},
        ),
        client.patch(
            f"/api/v1/tenants/{t1.id}/_rbac_test/response/approve",
            headers={"Origin": "https://evil.example", "X-CSRF-Token": csrf},
        ),
        client.delete(
            f"/api/v1/tenants/{t1.id}/_rbac_test/memberships/item",
            headers={"Origin": TRUSTED_ORIGIN, "X-CSRF-Token": "wrong-csrf"},
        ),
        client.post("/api/v1/platform/_rbac_test/settings", headers={"Origin": TRUSTED_ORIGIN}),
    ]
    for resp in unsafe_calls:
        assert resp.status_code == 403

    # Zero permission-denial or platform-denial audits created for CSRF rejections.
    with session_factory() as db:
        assert (
            list(
                db.scalars(
                    select(AuditLog).where(
                        AuditLog.action.in_(
                            ["authz.permission_denied", "authz.platform_admin_denied"]
                        )
                    )
                )
            )
            == []
        )

    # Deduplicated CSRF: combining require_csrf + require_tenant_permission runs CSRF once.
    from sentinelx_api.security.csrf import validate_csrf_token as orig_validate

    t_analyst = _seed_rbac_tenant(session_factory, slug="csrf-dedup-t2")
    _seed_rbac_membership(
        session_factory, tenant_id=t_analyst.id, user_id=viewer.id, role=TenantRole.ANALYST
    )
    validate_calls = 0

    def _counting_validate(header_token: str | None, expected_token: str) -> bool:
        nonlocal validate_calls
        validate_calls += 1
        return orig_validate(header_token, expected_token)

    monkeypatch.setattr("sentinelx_api.api.deps.validate_csrf_token", _counting_validate)
    dedup_resp = client.post(
        f"/api/v1/tenants/{t_analyst.id}/_rbac_test/dedup-csrf",
        headers={"Origin": TRUSTED_ORIGIN, "X-CSRF-Token": csrf},
    )
    assert dedup_resp.status_code == 200
    assert validate_calls == 1
    monkeypatch.undo()

    # Valid CSRF + unauthorized role records authz.permission_denied and returns 403.
    denied_resp = client.post(
        f"/api/v1/tenants/{t1.id}/_rbac_test/alerts/triage",
        headers={"Origin": TRUSTED_ORIGIN, "X-CSRF-Token": csrf},
    )
    assert denied_resp.status_code == 403
    assert denied_resp.json() == {"detail": "Permission denied for the requested tenant operation"}
    with session_factory() as db:
        audits = list(
            db.scalars(select(AuditLog).where(AuditLog.action == "authz.permission_denied"))
        )
        assert len(audits) == 1
        assert audits[0].tenant_id == t1.id
        assert audits[0].actor_user_id == viewer.id
        assert audits[0].details == {"role": "viewer", "permission": "alert:triage"}

    # Audit persistence failure on permission denial or platform-admin denial returns sanitized 503.
    def _perm_boom(*_args: object, **_kwargs: object) -> None:
        raise SQLAlchemyError("psycopg password=topsecret host=pg.internal")

    monkeypatch.setattr(AuthorizationService, "record_permission_denial_audit", _perm_boom)
    caplog.clear()
    with caplog.at_level(logging.WARNING):
        err_perm = client.post(
            f"/api/v1/tenants/{t1.id}/_rbac_test/alerts/triage",
            headers={"Origin": TRUSTED_ORIGIN, "X-CSRF-Token": csrf},
        )
    assert err_perm.status_code == 503
    assert err_perm.json() == {"detail": "Authorization service unavailable"}
    assert "topsecret" not in err_perm.text
    assert "Failed to persist permission denial audit record (SQLAlchemyError)" in caplog.text
    assert "topsecret" not in caplog.text

    monkeypatch.setattr(AuthorizationService, "record_platform_admin_denial_audit", _perm_boom)
    caplog.clear()
    with caplog.at_level(logging.WARNING):
        err_plat = client.get("/api/v1/platform/_rbac_test/status")
    assert err_plat.status_code == 503
    assert err_plat.json() == {"detail": "Authorization service unavailable"}
    assert "topsecret" not in err_plat.text
    assert "Failed to persist platform-admin denial audit record (SQLAlchemyError)" in caplog.text
    assert "topsecret" not in caplog.text


def test_postgres_rbac_denial_audit_pool_size_1_reuse_and_no_context_leak() -> None:
    """Verify PostgreSQL pool_size=1, max_overflow=0 reuse across allowed/denied RBAC calls."""
    settings = Settings(
        app_env="development",
        cors_origins=[TRUSTED_ORIGIN],
        rate_limit_enabled=False,
    )
    pg_engine = create_engine(
        settings.resolved_database_url(),
        pool_size=1,
        max_overflow=0,
        pool_pre_ping=True,
    )
    try:
        with pg_engine.connect() as probe:
            probe.execute(text("SELECT 1"))
    except SQLAlchemyError:
        pg_engine.dispose()
        pytest.skip("PostgreSQL dev database is not reachable in this environment")

    app = create_app(settings)
    app.state.db_engine.dispose()
    app.state.db_engine = pg_engine
    app.state.session_factory = build_session_factory(pg_engine)
    _mount_rbac_test_routes(app)

    email = f"pg-rbac-{uuid.uuid4()}@example.com"
    user_id: uuid.UUID | None = None
    tenant_ids: list[uuid.UUID] = []
    try:
        user = _seed_rbac_user(app.state.session_factory, email=email)
        user_id = user.id
        t1 = _seed_rbac_tenant(app.state.session_factory, slug=f"pg-rbac-t1-{uuid.uuid4()}")
        t2 = _seed_rbac_tenant(app.state.session_factory, slug=f"pg-rbac-t2-{uuid.uuid4()}")
        tenant_ids.extend([t1.id, t2.id])

        _seed_rbac_membership(
            app.state.session_factory,
            tenant_id=t1.id,
            user_id=user.id,
            role=TenantRole.ANALYST,
        )
        _seed_rbac_membership(
            app.state.session_factory,
            tenant_id=t2.id,
            user_id=user.id,
            role=TenantRole.TENANT_ADMIN,
        )

        client = TestClient(app)
        csrf = _login_http(client, email)
        headers = {"Origin": TRUSTED_ORIGIN, "X-CSRF-Token": csrf}

        # 1. Authorized ANALYST action binds T1, then clears GUC on pool return.
        ok1 = client.post(f"/api/v1/tenants/{t1.id}/_rbac_test/alerts/triage", headers=headers)
        assert ok1.status_code == 200
        assert ok1.json()["db_tenant_guc"] == str(t1.id)
        with pg_engine.connect() as conn:
            assert conn.execute(
                text("SELECT current_setting('app.current_tenant_id', true)")
            ).scalar() in (
                None,
                "",
            )

        # 2. Denied ANALYST approval closes db, commits audit_db on pool_size=1, leaves pool clean.
        denied_perm = client.patch(
            f"/api/v1/tenants/{t1.id}/_rbac_test/response/approve", headers=headers
        )
        assert denied_perm.status_code == 403
        with pg_engine.connect() as conn:
            row = conn.execute(
                text(
                    "SELECT current_setting('app.current_tenant_id', true), "
                    "current_setting('app.current_user_id', true)"
                )
            ).one()
            assert row[0] in (None, "")
            assert row[1] in (None, "")

        # 3. Denied platform-admin check commits platform denial audit cleanly on pool_size=1.
        denied_plat = client.get("/api/v1/platform/_rbac_test/status")
        assert denied_plat.status_code == 403

        # 4. Subsequent TENANT_ADMIN request on T2 binds T2 cleanly without stale context.
        ok2 = client.get(f"/api/v1/tenants/{t2.id}/_rbac_test/incidents")
        assert ok2.status_code == 200
        assert ok2.json()["db_tenant_guc"] == str(t2.id)

        with app.state.session_factory() as db:
            actions = {
                row.action
                for row in db.scalars(select(AuditLog).where(AuditLog.actor_user_id == user.id))
            }
            assert {"authz.permission_denied", "authz.platform_admin_denied"}.issubset(actions)
    finally:
        with app.state.session_factory() as cleanup:
            if tenant_ids:
                cleanup.execute(
                    text("DELETE FROM tenants WHERE id = ANY(:tids)"), {"tids": tenant_ids}
                )
            if user_id is not None:
                cleanup.execute(
                    text("DELETE FROM audit_logs WHERE actor_user_id = :uid"), {"uid": user_id}
                )
                cleanup.execute(text("DELETE FROM users WHERE id = :uid"), {"uid": user_id})
            cleanup.commit()
        app.state.login_rate_limiter.close()
        pg_engine.dispose()
