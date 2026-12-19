"""Unit, HTTP, and PostgreSQL integration tests for Stage 3C.1 tenant context."""

import logging
import uuid
from collections.abc import Generator
from typing import Annotated

import pytest
from fastapi import APIRouter, Depends, FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event, select, text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from sentinelx_api.api.deps import (
    get_db_session,
    get_tenant_context,
    get_tenant_context_with_csrf,
)
from sentinelx_api.config import Settings
from sentinelx_api.db import Base, bind_user_db_context, build_session_factory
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
)
from sentinelx_api.repositories import MembershipRepository, TenantRepository
from sentinelx_api.security import hash_password
from sentinelx_api.services import TenancyService, TenantContext

TEST_SECRET = "K9mP2xQ7vL4nR8wZ1cT6yB3fH5jD0sA9"
TRUSTED_ORIGIN = "http://localhost:3000"
VALID_PASSWORD = "CorrectHorseBatteryStaple!99"


def _mount_test_tenant_routes(app: FastAPI) -> None:
    """Mount ephemeral test-only path routes exercising Stage 3C.1 dependencies."""
    test_router = APIRouter(prefix="/api/v1/tenants/{tenant_id}/_test")

    @test_router.get("/context")
    def read_context(
        ctx: Annotated[TenantContext, Depends(get_tenant_context)],
        db: Annotated[Session, Depends(get_db_session)],
    ) -> dict[str, object]:
        bind = db.get_bind()
        db_tenant_guc: str | None = None
        db_user_guc: str | None = None
        if bind is not None and bind.dialect.name == "postgresql":
            row = db.execute(
                text(
                    "SELECT current_setting('app.current_tenant_id', true), "
                    "current_setting('app.current_user_id', true)"
                )
            ).one()
            db_tenant_guc = row[0]
            db_user_guc = row[1]

        return {
            "user_id": str(ctx.user.id),
            "tenant_id": str(ctx.tenant.id),
            "membership_id": str(ctx.membership.id),
            "role": ctx.role.value,
            "in_transaction": db.in_transaction(),
            "db_tenant_guc": db_tenant_guc,
            "db_user_guc": db_user_guc,
        }

    @test_router.post("/action")
    def perform_action(
        ctx: Annotated[TenantContext, Depends(get_tenant_context_with_csrf)],
        db: Annotated[Session, Depends(get_db_session)],
    ) -> dict[str, object]:
        return {
            "tenant_id": str(ctx.tenant.id),
            "role": ctx.role.value,
            "in_transaction": db.in_transaction(),
        }

    @test_router.get("/boom")
    def fail_mid_handler(
        ctx: Annotated[TenantContext, Depends(get_tenant_context)],
        db: Annotated[Session, Depends(get_db_session)],
    ) -> dict[str, str]:
        assert ctx.tenant.id is not None
        assert db.in_transaction()
        raise RuntimeError("simulated handler error after tenant binding")

    app.include_router(test_router)


def _build_sqlite_tenant_app() -> tuple[FastAPI, sessionmaker[Session]]:
    settings = Settings(
        app_env="test",
        auth_secret_key=TEST_SECRET,
        cors_origins=[TRUSTED_ORIGIN],
        rate_limit_enabled=False,
        _env_file=None,
    )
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
    _mount_test_tenant_routes(app)
    return app, session_factory


@pytest.fixture
def tenant_app() -> Generator[tuple[FastAPI, sessionmaker[Session]], None, None]:
    app, session_factory = _build_sqlite_tenant_app()
    try:
        yield app, session_factory
    finally:
        app.state.login_rate_limiter.close()
        app.state.db_engine.dispose()


def _seed_user(
    session_factory: sessionmaker[Session],
    *,
    email: str,
    is_active: bool = True,
    is_platform_admin: bool = False,
) -> User:
    with session_factory() as db:
        user = User(
            email=email,
            display_name=email.split("@", 1)[0],
            password_hash=hash_password(VALID_PASSWORD),
            is_active=is_active,
            is_platform_admin=is_platform_admin,
        )
        db.add(user)
        db.commit()
        db.refresh(user)
        return user


def _seed_tenant(
    session_factory: sessionmaker[Session],
    *,
    name: str,
    slug: str,
    status: TenantStatus = TenantStatus.ACTIVE,
) -> Tenant:
    with session_factory() as db:
        tenant = Tenant(name=name, slug=slug, status=status)
        db.add(tenant)
        db.commit()
        db.refresh(tenant)
        return tenant


def _seed_membership(
    session_factory: sessionmaker[Session],
    *,
    tenant_id: uuid.UUID,
    user_id: uuid.UUID,
    role: TenantRole = TenantRole.ANALYST,
    status: MembershipStatus = MembershipStatus.ACTIVE,
) -> Membership:
    with session_factory() as db:
        membership = Membership(
            tenant_id=tenant_id,
            user_id=user_id,
            role=role,
            status=status,
        )
        db.add(membership)
        db.commit()
        db.refresh(membership)
        return membership


def _login(client: TestClient, email: str) -> str:
    resp = client.post(
        "/api/v1/auth/login",
        json={"email": email, "password": VALID_PASSWORD},
        headers={"Origin": TRUSTED_ORIGIN},
    )
    assert resp.status_code == 200
    csrf = resp.cookies.get("sentinelx_csrf")
    assert csrf is not None
    return csrf


def test_tenant_and_membership_repositories(
    tenant_app: tuple[FastAPI, sessionmaker[Session]],
) -> None:
    _, session_factory = tenant_app
    user = _seed_user(session_factory, email="multi@example.com")
    other = _seed_user(session_factory, email="other@example.com")

    t_zeta = _seed_tenant(session_factory, name="Zeta Corp", slug="zeta")
    t_alpha = _seed_tenant(session_factory, name="Alpha Corp", slug="alpha")
    t_susp = _seed_tenant(
        session_factory,
        name="Suspended Corp",
        slug="suspended",
        status=TenantStatus.SUSPENDED,
    )
    t_inv = _seed_tenant(session_factory, name="Invited Corp", slug="invited")

    _seed_membership(session_factory, tenant_id=t_zeta.id, user_id=user.id, role=TenantRole.VIEWER)
    _seed_membership(
        session_factory, tenant_id=t_alpha.id, user_id=user.id, role=TenantRole.ANALYST
    )
    _seed_membership(
        session_factory,
        tenant_id=t_susp.id,
        user_id=user.id,
        role=TenantRole.TENANT_ADMIN,
    )
    _seed_membership(
        session_factory,
        tenant_id=t_inv.id,
        user_id=user.id,
        role=TenantRole.RESPONDER,
        status=MembershipStatus.INVITED,
    )
    _seed_membership(
        session_factory,
        tenant_id=t_alpha.id,
        user_id=other.id,
        role=TenantRole.TENANT_ADMIN,
    )

    with session_factory() as db:
        assert TenantRepository.get_active_by_id(db, t_alpha.id) is not None
        assert TenantRepository.get_active_by_id(db, t_susp.id) is None

        accessible = TenantRepository.list_accessible_for_user(db, user.id)
        assert [(t.slug, m.role) for t, m in accessible] == [
            ("alpha", TenantRole.ANALYST),
            ("zeta", TenantRole.VIEWER),
        ]

        assert (
            MembershipRepository.get_active_membership_for_tenant(
                db, user_id=user.id, tenant_id=t_alpha.id
            )
            is not None
        )
        assert (
            MembershipRepository.get_active_membership_for_tenant(
                db, user_id=user.id, tenant_id=t_susp.id
            )
            is None
        )
        assert (
            MembershipRepository.get_active_membership_for_tenant(
                db, user_id=user.id, tenant_id=t_inv.id
            )
            is None
        )


def test_tenant_context_resolution_isolation_and_platform_admin_separation(
    tenant_app: tuple[FastAPI, sessionmaker[Session]],
) -> None:
    app, session_factory = tenant_app
    user = _seed_user(session_factory, email="analyst@example.com")
    admin_user = _seed_user(
        session_factory,
        email="platform-admin@example.com",
        is_platform_admin=True,
    )

    t1 = _seed_tenant(session_factory, name="Customer One", slug="cust-1")
    t2 = _seed_tenant(session_factory, name="Customer Two", slug="cust-2")
    t3 = _seed_tenant(session_factory, name="Customer Three", slug="cust-3")
    t_suspended = _seed_tenant(
        session_factory,
        name="Suspended",
        slug="cust-susp",
        status=TenantStatus.SUSPENDED,
    )
    t_archived = _seed_tenant(
        session_factory,
        name="Archived",
        slug="cust-arch",
        status=TenantStatus.ARCHIVED,
    )

    m1 = _seed_membership(
        session_factory, tenant_id=t1.id, user_id=user.id, role=TenantRole.ANALYST
    )
    m2 = _seed_membership(
        session_factory,
        tenant_id=t2.id,
        user_id=user.id,
        role=TenantRole.RESPONDER,
    )
    _seed_membership(
        session_factory,
        tenant_id=t_suspended.id,
        user_id=user.id,
        role=TenantRole.TENANT_ADMIN,
    )
    _seed_membership(
        session_factory,
        tenant_id=t_archived.id,
        user_id=user.id,
        role=TenantRole.TENANT_ADMIN,
    )

    # Unauthenticated request must return 401.
    anon = TestClient(app)
    assert anon.get(f"/api/v1/tenants/{t1.id}/_test/context").status_code == 401

    client = TestClient(app)
    _login(client, "analyst@example.com")

    # Invalid UUID fails path validation with 422.
    assert client.get("/api/v1/tenants/not-a-uuid/_test/context").status_code == 422

    # Valid tenant memberships resolve distinct roles and keep transaction open (no auto-commit).
    r1 = client.get(f"/api/v1/tenants/{t1.id}/_test/context")
    assert r1.status_code == 200
    assert r1.json()["tenant_id"] == str(t1.id)
    assert r1.json()["membership_id"] == str(m1.id)
    assert r1.json()["role"] == "analyst"
    assert r1.json()["in_transaction"] is True

    # Client-supplied X-Tenant-ID header cannot hijack or override path tenant_id.
    r2 = client.get(
        f"/api/v1/tenants/{t2.id}/_test/context",
        headers={"X-Tenant-ID": str(t1.id)},
    )
    assert r2.status_code == 200
    assert r2.json()["tenant_id"] == str(t2.id)
    assert r2.json()["membership_id"] == str(m2.id)
    assert r2.json()["role"] == "responder"

    # Cross-tenant access, nonexistent tenant, and non-active tenant return identical 403.
    denied_ids = [t3.id, uuid.uuid4(), t_suspended.id, t_archived.id]
    for bad_tid in denied_ids:
        denied_resp = client.get(f"/api/v1/tenants/{bad_tid}/_test/context")
        assert denied_resp.status_code == 403
        assert denied_resp.json() == {"detail": "Access to the requested tenant is denied"}

    # Non-active membership statuses (invited, suspended, revoked) are all rejected with 403.
    for bad_status in (
        MembershipStatus.INVITED,
        MembershipStatus.SUSPENDED,
        MembershipStatus.REVOKED,
    ):
        t_status = _seed_tenant(
            session_factory,
            name=f"Tenant {bad_status.value}",
            slug=f"t-{bad_status.value}",
        )
        _seed_membership(
            session_factory,
            tenant_id=t_status.id,
            user_id=user.id,
            role=TenantRole.TENANT_ADMIN,
            status=bad_status,
        )
        resp = client.get(f"/api/v1/tenants/{t_status.id}/_test/context")
        assert resp.status_code == 403
        assert resp.json() == {"detail": "Access to the requested tenant is denied"}

    # Platform admin without explicit membership is denied customer tenant access.
    admin_client = TestClient(app)
    _login(admin_client, "platform-admin@example.com")
    admin_denied = admin_client.get(f"/api/v1/tenants/{t1.id}/_test/context")
    assert admin_denied.status_code == 403
    assert admin_denied.json() == {"detail": "Access to the requested tenant is denied"}

    # All denial audits persisted safely with tenant_id=None and outcome=DENIED.
    with session_factory() as db:
        denials = list(
            db.scalars(select(AuditLog).where(AuditLog.action == "authz.tenant_access_denied"))
        )
        assert len(denials) == 8
        assert all(d.tenant_id is None for d in denials)
        assert all(d.outcome == AuditOutcome.DENIED for d in denials)
        assert any(d.actor_user_id == admin_user.id for d in denials)


def test_tenant_csrf_and_denial_audit_failure_returns_sanitized_503(
    caplog: pytest.LogCaptureFixture,
    tenant_app: tuple[FastAPI, sessionmaker[Session]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    app, session_factory = tenant_app
    _seed_user(session_factory, email="csrf-tenant@example.com")
    t1 = _seed_tenant(session_factory, name="CSRF Tenant", slug="csrf-tenant")
    t_other = _seed_tenant(session_factory, name="Other Tenant", slug="other-tenant")
    with session_factory() as db:
        user = db.scalar(select(User).where(User.email == "csrf-tenant@example.com"))
        assert user is not None
        db.add(
            Membership(
                tenant_id=t1.id,
                user_id=user.id,
                role=TenantRole.TENANT_ADMIN,
                status=MembershipStatus.ACTIVE,
            )
        )
        db.commit()

    client = TestClient(app)
    csrf = _login(client, "csrf-tenant@example.com")

    # State-changing tenant route rejects missing Origin and missing/mismatched X-CSRF-Token.
    assert (
        client.post(
            f"/api/v1/tenants/{t1.id}/_test/action", headers={"X-CSRF-Token": csrf}
        ).status_code
        == 403
    )
    assert (
        client.post(
            f"/api/v1/tenants/{t1.id}/_test/action",
            headers={"Origin": TRUSTED_ORIGIN},
        ).status_code
        == 403
    )
    ok_post = client.post(
        f"/api/v1/tenants/{t1.id}/_test/action",
        headers={"Origin": TRUSTED_ORIGIN, "X-CSRF-Token": csrf},
    )
    assert ok_post.status_code == 200
    assert ok_post.json() == {
        "tenant_id": str(t1.id),
        "role": "tenant_admin",
        "in_transaction": True,
    }

    # Denial-audit persistence failure must return sanitized 503 without leaking DB details.
    def _audit_boom(*_args: object, **_kwargs: object) -> None:
        raise SQLAlchemyError("psycopg password=supersecret host=pg.internal")

    monkeypatch.setattr(TenancyService, "record_tenant_denial_audit", _audit_boom)
    caplog.clear()
    with caplog.at_level(logging.WARNING):
        err_resp = client.get(f"/api/v1/tenants/{t_other.id}/_test/context")
    assert err_resp.status_code == 503
    assert err_resp.json() == {"detail": "Authorization service unavailable"}
    assert "supersecret" not in err_resp.text
    assert "pg.internal" not in err_resp.text

    assert "Failed to persist tenant denial audit record (SQLAlchemyError)" in caplog.text
    assert "supersecret" not in caplog.text


def test_postgres_transaction_scoped_tenant_context_and_pool_reuse() -> None:
    """Verify PostgreSQL set_config(..., true) isolation across rollback, commit, and pool reuse."""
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
    _mount_test_tenant_routes(app)

    email = f"pg-tenant-{uuid.uuid4()}@example.com"
    user_id: uuid.UUID | None = None
    tenant_ids: list[uuid.UUID] = []
    try:
        user = _seed_user(app.state.session_factory, email=email)
        user_id = user.id
        t1 = _seed_tenant(app.state.session_factory, name="PG T1", slug=f"pg-t1-{uuid.uuid4()}")
        t2 = _seed_tenant(app.state.session_factory, name="PG T2", slug=f"pg-t2-{uuid.uuid4()}")
        t3 = _seed_tenant(app.state.session_factory, name="PG T3", slug=f"pg-t3-{uuid.uuid4()}")
        tenant_ids.extend([t1.id, t2.id, t3.id])

        _seed_membership(
            app.state.session_factory,
            tenant_id=t1.id,
            user_id=user.id,
            role=TenantRole.ANALYST,
        )
        _seed_membership(
            app.state.session_factory,
            tenant_id=t2.id,
            user_id=user.id,
            role=TenantRole.TENANT_ADMIN,
        )

        client = TestClient(app, raise_server_exceptions=False)
        _login(client, email)

        # 1. Request to Tenant 1 binds set_config(..., true) on the pooled connection.
        r1 = client.get(f"/api/v1/tenants/{t1.id}/_test/context")
        assert r1.status_code == 200
        assert r1.json()["db_tenant_guc"] == str(t1.id)
        assert r1.json()["db_user_guc"] == str(user.id)
        assert r1.json()["in_transaction"] is True

        # Single pooled connection must have cleared app.current_tenant_id when returned to pool.
        with pg_engine.connect() as pooled_conn:
            row = pooled_conn.execute(
                text(
                    "SELECT current_setting('app.current_tenant_id', true), "
                    "current_setting('app.current_user_id', true)"
                )
            ).one()
            assert row[0] in (None, "")
            assert row[1] in (None, "")

        # 2. Request to Tenant 2 binds Tenant 2 cleanly on the same pooled connection.
        r2 = client.get(f"/api/v1/tenants/{t2.id}/_test/context")
        assert r2.status_code == 200
        assert r2.json()["db_tenant_guc"] == str(t2.id)
        assert r2.json()["role"] == "tenant_admin"

        # 3. Unhandled error in handler triggers rollback and clears GUC on pooled connection.
        boom = client.get(f"/api/v1/tenants/{t1.id}/_test/boom")
        assert boom.status_code == 500
        with pg_engine.connect() as pooled_conn:
            assert pooled_conn.execute(
                text("SELECT current_setting('app.current_tenant_id', true)")
            ).scalar() in (
                None,
                "",
            )

        # 4. Denied Tenant 3 request persists audit record and keeps pooled connection clean.
        r3 = client.get(f"/api/v1/tenants/{t3.id}/_test/context")
        assert r3.status_code == 403
        with pg_engine.connect() as pooled_conn:
            assert pooled_conn.execute(
                text("SELECT current_setting('app.current_tenant_id', true)")
            ).scalar() in (
                None,
                "",
            )

        # 5. Pre-tenant user context binding clears tenant GUC and resets after commit.
        with app.state.session_factory() as s:
            bind_user_db_context(s, user_id=user.id)
            row_user = s.execute(
                text(
                    "SELECT current_setting('app.current_tenant_id', true), "
                    "current_setting('app.current_user_id', true)"
                )
            ).one()
            assert row_user[0] in (None, "")
            assert row_user[1] == str(user.id)
            s.commit()
            assert s.execute(
                text("SELECT current_setting('app.current_user_id', true)")
            ).scalar() in (None, "")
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
