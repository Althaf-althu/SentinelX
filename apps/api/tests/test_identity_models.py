"""Tests for identity ORM models, constraints, roles, and append-only audit logs."""

import uuid
from collections.abc import Generator
from datetime import UTC, datetime

import pytest
from sqlalchemy import create_engine, event, inspect, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, sessionmaker

from sentinelx_api.db import Base
from sentinelx_api.models import (
    AuditLog,
    AuditOutcome,
    Membership,
    MembershipStatus,
    Tenant,
    TenantRole,
    TenantStatus,
    User,
    normalize_email,
)
from sentinelx_api.repositories import AuditLogRepository
from sentinelx_api.repositories.audit_logs import MAX_AUDIT_LOG_LIMIT


@pytest.fixture
def db_session() -> Generator[Session, None, None]:
    """Provide an isolated in-memory SQLite session with foreign keys enabled."""
    engine = create_engine("sqlite:///:memory:")

    @event.listens_for(engine, "connect")
    def _set_sqlite_pragma(dbapi_connection: object, _connection_record: object) -> None:
        cursor = dbapi_connection.cursor()  # type: ignore[attr-defined]
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()

    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)
    session = factory()
    try:
        yield session
    finally:
        session.close()
        engine.dispose()


def test_tenant_roles_are_strictly_bounded() -> None:
    assert {role.value for role in TenantRole} == {
        "tenant_admin",
        "analyst",
        "responder",
        "viewer",
    }


def test_identity_schema_tables_and_indexes_exist() -> None:
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    inspector = inspect(engine)

    tables = set(inspector.get_table_names())
    assert {"tenants", "users", "memberships", "audit_logs"}.issubset(tables)

    membership_indexes = {idx["name"] for idx in inspector.get_indexes("memberships")}
    assert {"ix_memberships_user_tenant", "ix_memberships_tenant_role"}.issubset(membership_indexes)

    audit_indexes = {idx["name"] for idx in inspector.get_indexes("audit_logs")}
    assert {"ix_audit_logs_tenant_created_at", "ix_audit_logs_actor_created_at"}.issubset(
        audit_indexes
    )
    engine.dispose()


def test_membership_uniqueness_and_explicit_mssp_access(db_session: Session) -> None:
    tenant_a = Tenant(name="Acme Corp", slug="acme-corp", status=TenantStatus.ACTIVE)
    tenant_b = Tenant(name="Beta LLC", slug="beta-llc", status=TenantStatus.ACTIVE)
    mssp_user = User(
        email="mssp.analyst@example.com",
        display_name="MSSP Analyst",
        is_platform_admin=False,
    )
    db_session.add_all([tenant_a, tenant_b, mssp_user])
    db_session.flush()

    membership_a = Membership(
        tenant_id=tenant_a.id,
        user_id=mssp_user.id,
        role=TenantRole.ANALYST,
        status=MembershipStatus.ACTIVE,
    )
    db_session.add(membership_a)
    db_session.commit()

    # Explicit membership is per-tenant: user has access to tenant_a only, not tenant_b.
    assert [m.tenant_id for m in mssp_user.memberships] == [tenant_a.id]

    # Duplicate (tenant_id, user_id) membership must fail at DB constraint level.
    duplicate = Membership(
        tenant_id=tenant_a.id,
        user_id=mssp_user.id,
        role=TenantRole.TENANT_ADMIN,
    )
    db_session.add(duplicate)
    with pytest.raises(IntegrityError):
        db_session.commit()
    db_session.rollback()


def test_platform_admin_is_separate_from_tenant_memberships(db_session: Session) -> None:
    tenant = Tenant(name="Customer One", slug="customer-one")
    platform_admin = User(
        email="platform.admin@example.com",
        display_name="Platform Admin",
        is_platform_admin=True,
    )
    db_session.add_all([tenant, platform_admin])
    db_session.commit()

    assert platform_admin.is_platform_admin is True
    assert platform_admin.memberships == []


def test_audit_log_repository_is_append_only_and_tenant_scoped(db_session: Session) -> None:
    assert not hasattr(AuditLogRepository, "update")
    assert not hasattr(AuditLogRepository, "delete")

    tenant_a = Tenant(name="Tenant A", slug="tenant-a")
    tenant_b = Tenant(name="Tenant B", slug="tenant-b")
    actor = User(email="actor@example.com", display_name="Actor")
    db_session.add_all([tenant_a, tenant_b, actor])
    db_session.flush()

    entry_a = AuditLogRepository.append(
        db_session,
        tenant_id=tenant_a.id,
        actor_user_id=actor.id,
        action="membership.created",
        resource_type="membership",
        resource_id=str(uuid.uuid4()),
        outcome=AuditOutcome.SUCCESS,
        metadata={"role": "analyst"},
    )
    AuditLogRepository.append(
        db_session,
        tenant_id=tenant_b.id,
        actor_user_id=actor.id,
        action="membership.created",
        resource_type="membership",
        outcome=AuditOutcome.DENIED,
    )
    AuditLogRepository.append(
        db_session,
        tenant_id=None,
        actor_user_id=actor.id,
        action="platform.config_viewed",
        resource_type="platform",
        outcome=AuditOutcome.SUCCESS,
    )
    db_session.commit()

    assert isinstance(entry_a, AuditLog)
    assert entry_a.created_at.tzinfo is not None

    tenant_a_logs = AuditLogRepository.list_for_tenant(db_session, tenant_a.id)
    assert len(tenant_a_logs) == 1
    assert tenant_a_logs[0].id == entry_a.id
    assert tenant_a_logs[0].details == {"role": "analyst"}

    platform_logs = AuditLogRepository.list_platform_events(db_session)
    assert len(platform_logs) == 1
    assert platform_logs[0].tenant_id is None


def test_email_normalization_and_case_insensitive_db_uniqueness(db_session: Session) -> None:
    assert normalize_email("  Alice.Admin@Example.COM ") == "alice.admin@example.com"
    with pytest.raises(ValueError):
        normalize_email("   ")

    user = User(email="  Alice.Admin@Example.COM ", display_name="Alice")
    db_session.add(user)
    db_session.commit()
    assert user.email == "alice.admin@example.com"

    # ORM-level duplicate differing only in case is normalized and rejected by DB constraint.
    duplicate_orm = User(email="ALICE.ADMIN@example.com", display_name="Alice Duplicate")
    db_session.add(duplicate_orm)
    with pytest.raises(IntegrityError):
        db_session.commit()
    db_session.rollback()

    # Raw SQL bypassing ORM validation must still be rejected by uq_users_email_lower.
    with pytest.raises(IntegrityError):
        db_session.execute(
            text(
                "INSERT INTO users "
                "(id, email, display_name, is_active, is_platform_admin, created_at, updated_at) "
                "VALUES (:id, :email, :name, 1, 0, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)"
            ),
            {
                "id": uuid.uuid4().hex,
                "email": "Alice.Admin@EXAMPLE.com",
                "name": "Raw SQL Duplicate",
            },
        )
    db_session.rollback()


def test_audit_log_pagination_validation(db_session: Session) -> None:
    tenant_id = uuid.uuid4()

    for bad_limit in (0, -1, MAX_AUDIT_LOG_LIMIT + 1):
        with pytest.raises(ValueError, match="limit"):
            AuditLogRepository.list_for_tenant(db_session, tenant_id, limit=bad_limit)
        with pytest.raises(ValueError, match="limit"):
            AuditLogRepository.list_platform_events(db_session, limit=bad_limit)

    with pytest.raises(ValueError, match="offset"):
        AuditLogRepository.list_for_tenant(db_session, tenant_id, offset=-1)
    with pytest.raises(ValueError, match="offset"):
        AuditLogRepository.list_platform_events(db_session, offset=-1)


def test_audit_log_deterministic_secondary_ordering(db_session: Session) -> None:
    tenant = Tenant(name="Ordered Tenant", slug="ordered-tenant")
    db_session.add(tenant)
    db_session.flush()

    same_ts = datetime(2026, 12, 18, 12, 0, 0, tzinfo=UTC)
    ids = [
        uuid.UUID("00000000-0000-0000-0000-000000000001"),
        uuid.UUID("00000000-0000-0000-0000-000000000003"),
        uuid.UUID("00000000-0000-0000-0000-000000000002"),
    ]
    for idx, entry_id in enumerate(ids):
        db_session.add(
            AuditLog(
                id=entry_id,
                tenant_id=tenant.id,
                action=f"event.{idx}",
                resource_type="tenant",
                outcome=AuditOutcome.SUCCESS,
                details={},
                created_at=same_ts,
            )
        )
    # Also verify deterministic ordering for platform logs sharing created_at.
    for idx, entry_id in enumerate(ids):
        db_session.add(
            AuditLog(
                id=uuid.UUID(str(entry_id).replace("00000000-", "10000000-", 1)),
                tenant_id=None,
                action=f"platform.{idx}",
                resource_type="platform",
                outcome=AuditOutcome.SUCCESS,
                details={},
                created_at=same_ts,
            )
        )
    db_session.commit()

    page_1 = AuditLogRepository.list_for_tenant(db_session, tenant.id, limit=2, offset=0)
    page_2 = AuditLogRepository.list_for_tenant(db_session, tenant.id, limit=2, offset=2)
    assert [row.id for row in page_1 + page_2] == [
        uuid.UUID("00000000-0000-0000-0000-000000000003"),
        uuid.UUID("00000000-0000-0000-0000-000000000002"),
        uuid.UUID("00000000-0000-0000-0000-000000000001"),
    ]

    platform_rows = AuditLogRepository.list_platform_events(db_session, limit=3, offset=0)
    assert [row.id for row in platform_rows] == [
        uuid.UUID("10000000-0000-0000-0000-000000000003"),
        uuid.UUID("10000000-0000-0000-0000-000000000002"),
        uuid.UUID("10000000-0000-0000-0000-000000000001"),
    ]
