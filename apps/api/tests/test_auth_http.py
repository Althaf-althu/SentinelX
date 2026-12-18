"""HTTP integration and security tests for /auth/login, /auth/me, CSRF, and middleware."""

import threading
import uuid
from collections.abc import AsyncIterator, Generator
from datetime import UTC, datetime, timedelta
from typing import Annotated

import httpx
import jwt
import pytest
from fastapi import Depends, FastAPI, Request
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event, select, text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from sentinelx_api.api.deps import AuthenticatedContext, require_csrf
from sentinelx_api.config import Settings
from sentinelx_api.db import Base, build_session_factory
from sentinelx_api.main import create_app
from sentinelx_api.models import AuditLog, AuditOutcome, User, UserSession
from sentinelx_api.repositories import UserSessionRepository
from sentinelx_api.security import (
    DEFAULT_ARGON2_ACQUIRE_TIMEOUT_SECONDS,
    DEFAULT_ARGON2_MAX_CONCURRENCY,
    JWT_AUDIENCE,
    JWT_ISSUER,
    TokenPurpose,
    configure_password_concurrency,
    create_invite_token,
    create_session_token,
    decode_session_token,
    hash_password,
    hash_token,
)
from sentinelx_api.security.passwords import _LIMITER, _dummy_password_hash

TEST_SECRET = "K9mP2xQ7vL4nR8wZ1cT6yB3fH5jD0sA9"
TRUSTED_ORIGIN = "http://localhost:3000"
VALID_PASSWORD = "CorrectHorseBatteryStaple!99"


@pytest.fixture
def http_app() -> Generator[tuple[FastAPI, sessionmaker[Session]], None, None]:
    """Build a test FastAPI app backed by an isolated shared in-memory SQLite DB."""
    settings = Settings(
        app_env="test",
        auth_secret_key=TEST_SECRET,
        cors_origins=[TRUSTED_ORIGIN],
        session_ttl_minutes=60,
        max_request_body_bytes=4096,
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

    try:
        yield app, session_factory
    finally:
        engine.dispose()


def _seed_user(
    session_factory: sessionmaker[Session],
    *,
    email: str = "analyst@example.com",
    password: str | None = VALID_PASSWORD,
    is_active: bool = True,
    is_platform_admin: bool = False,
) -> User:
    with session_factory() as session:
        user = User(
            email=email,
            display_name="Security Analyst",
            password_hash=hash_password(password) if password is not None else None,
            is_active=is_active,
            is_platform_admin=is_platform_admin,
        )
        session.add(user)
        session.commit()
        session.refresh(user)
        return user


def test_login_success_cookies_and_me_profile(
    http_app: tuple[FastAPI, sessionmaker[Session]],
) -> None:
    app, session_factory = http_app
    user = _seed_user(session_factory, email="Analyst@Example.com")
    client = TestClient(app)

    response = client.post(
        "/api/v1/auth/login",
        json={"email": "analyst@example.com", "password": VALID_PASSWORD},
        headers={"Origin": TRUSTED_ORIGIN},
    )
    assert response.status_code == 200
    body = response.json()
    assert body["user"]["id"] == str(user.id)
    assert body["user"]["email"] == "analyst@example.com"
    assert body["user"]["is_platform_admin"] is False
    assert "password" not in response.text.lower()
    assert "token" not in body

    # Inspect Set-Cookie attributes directly.
    set_cookie_headers = response.headers.get_list("set-cookie")
    session_cookie_hdr = next(h for h in set_cookie_headers if h.startswith("sentinelx_session="))
    csrf_cookie_hdr = next(h for h in set_cookie_headers if h.startswith("sentinelx_csrf="))

    assert "HttpOnly" in session_cookie_hdr
    assert "SameSite=lax" in session_cookie_hdr
    assert "Path=/" in session_cookie_hdr
    assert "Max-Age=3600" in session_cookie_hdr
    assert "Secure" not in session_cookie_hdr

    assert "HttpOnly" not in csrf_cookie_hdr
    assert "SameSite=lax" in csrf_cookie_hdr
    assert "Path=/" in csrf_cookie_hdr

    raw_jwt = response.cookies.get("sentinelx_session")
    csrf_cookie_val = response.cookies.get("sentinelx_csrf")
    assert raw_jwt is not None
    assert raw_jwt not in response.text
    claims = decode_session_token(raw_jwt, secret_key=TEST_SECRET)
    assert csrf_cookie_val == claims.csrf_token

    # GET /api/v1/auth/me authenticates via HttpOnly session cookie and updates last_used_at.
    me_response = client.get("/api/v1/auth/me")
    assert me_response.status_code == 200
    me_body = me_response.json()
    assert me_body["id"] == str(user.id)
    assert me_body["email"] == "analyst@example.com"
    assert me_body["session_id"] == str(claims.session_id)

    with session_factory() as verify_db:
        db_sess = verify_db.get(UserSession, claims.session_id)
        assert db_sess is not None
        assert db_sess.token_digest == hash_token(raw_jwt)
        assert db_sess.last_used_at is not None
        audit_rows = list(verify_db.scalars(select(AuditLog)))
        assert len(audit_rows) == 1
        assert audit_rows[0].outcome == AuditOutcome.SUCCESS


def test_production_cookie_sets_secure_flag() -> None:
    settings = Settings(
        app_env="production",
        auth_secret_key=TEST_SECRET,
        database_url="postgresql+psycopg://sentinelx:prod_pw@db.internal:5432/sentinelx",
        cors_origins=["https://app.sentinelx.example"],
        rate_limit_enabled=False,
        _env_file=None,
    )
    app = create_app(settings)
    engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    session_factory = build_session_factory(engine)
    app.state.db_engine.dispose()
    app.state.db_engine = engine
    app.state.session_factory = session_factory

    try:
        _seed_user(session_factory, email="prod@example.com")
        client = TestClient(app)
        response = client.post(
            "/api/v1/auth/login",
            json={"email": "prod@example.com", "password": VALID_PASSWORD},
            headers={"Origin": "https://app.sentinelx.example"},
        )
        assert response.status_code == 200
        for header in response.headers.get_list("set-cookie"):
            assert "Secure" in header
    finally:
        engine.dispose()


def test_login_failures_and_failed_audit_durability(
    http_app: tuple[FastAPI, sessionmaker[Session]],
) -> None:
    app, session_factory = http_app
    _seed_user(session_factory, email="active@example.com", is_active=True)
    _seed_user(session_factory, email="inactive@example.com", is_active=False)
    client = TestClient(app)

    for email, pw in (
        ("unknown@example.com", VALID_PASSWORD),
        ("active@example.com", "WrongPassword!987654"),
        ("inactive@example.com", VALID_PASSWORD),
    ):
        resp = client.post(
            "/api/v1/auth/login",
            json={"email": email, "password": pw},
            headers={"Origin": TRUSTED_ORIGIN},
        )
        assert resp.status_code == 401
        assert resp.json() == {"detail": "Invalid email or password"}
        assert resp.headers.get_list("set-cookie") == []

    # Verify failed-login audit logs are durably committed and zero sessions were created.
    with session_factory() as verify_db:
        assert list(verify_db.scalars(select(UserSession))) == []
        audits = list(verify_db.scalars(select(AuditLog)))
        assert len(audits) == 3
        assert all(a.action == "auth.login" and a.outcome == AuditOutcome.FAILURE for a in audits)


def test_failed_login_audit_commit_failure_returns_sanitized_503(
    http_app: tuple[FastAPI, sessionmaker[Session]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    app, session_factory = http_app
    _seed_user(session_factory, email="auditfail@example.com")
    client = TestClient(app)

    def _boom(_self: Session) -> None:
        raise SQLAlchemyError("simulated commit failure postgresql://secret@db/sentinelx")

    monkeypatch.setattr(Session, "commit", _boom)

    resp = client.post(
        "/api/v1/auth/login",
        json={"email": "auditfail@example.com", "password": "WrongPassword!987654"},
        headers={"Origin": TRUSTED_ORIGIN},
    )
    assert resp.status_code == 503
    assert resp.json() == {"detail": "Authentication service unavailable"}
    assert "postgresql://" not in resp.text
    assert "secret" not in resp.text


def test_login_origin_referer_and_csrf_protection(
    http_app: tuple[FastAPI, sessionmaker[Session]],
) -> None:
    app, session_factory = http_app
    _seed_user(session_factory, email="csrf@example.com")

    @app.post("/api/v1/_test/csrf-protected")
    def _csrf_protected_probe(
        auth_ctx: Annotated[AuthenticatedContext, Depends(require_csrf)],
    ) -> dict[str, str]:
        return {"user_id": str(auth_ctx.user.id)}

    client = TestClient(app)

    # Missing, null, trailing-slash, and untrusted Origin on login must fail with 403.
    for bad_headers in (
        {},
        {"Origin": "null"},
        {"Origin": f"{TRUSTED_ORIGIN}/"},
        {"Origin": "https://evil.example"},
        {"Referer": "https://evil.example/login"},
    ):
        resp = client.post(
            "/api/v1/auth/login",
            json={"email": "csrf@example.com", "password": VALID_PASSWORD},
            headers=bad_headers,
        )
        assert resp.status_code == 403

    # Valid Referer fallback on login succeeds.
    login_resp = client.post(
        "/api/v1/auth/login",
        json={"email": "csrf@example.com", "password": VALID_PASSWORD},
        headers={"Referer": f"{TRUSTED_ORIGIN}/login"},
    )
    assert login_resp.status_code == 200
    csrf_token = login_resp.cookies.get("sentinelx_csrf")
    assert csrf_token is not None

    # State-changing request without X-CSRF-Token or with mismatched token must fail with 403.
    assert (
        client.post("/api/v1/_test/csrf-protected", headers={"Origin": TRUSTED_ORIGIN}).status_code
        == 403
    )
    assert (
        client.post(
            "/api/v1/_test/csrf-protected",
            headers={"Origin": TRUSTED_ORIGIN, "X-CSRF-Token": "wrong-csrf-token"},
        ).status_code
        == 403
    )

    # Modifying only the readable cookie to match a forged header must fail (JWT claim is truth).
    client.cookies.set("sentinelx_csrf", "attacker-forged-cookie-value")
    assert (
        client.post(
            "/api/v1/_test/csrf-protected",
            headers={"Origin": TRUSTED_ORIGIN, "X-CSRF-Token": "attacker-forged-cookie-value"},
        ).status_code
        == 403
    )

    # Valid Origin + X-CSRF-Token matching signed JWT csrf claim succeeds.
    ok_resp = client.post(
        "/api/v1/_test/csrf-protected",
        headers={"Origin": TRUSTED_ORIGIN, "X-CSRF-Token": csrf_token},
    )
    assert ok_resp.status_code == 200


def test_me_rejects_unauthenticated_invalid_revoked_expired_and_mismatched_sessions(
    http_app: tuple[FastAPI, sessionmaker[Session]],
) -> None:
    app, session_factory = http_app
    user = _seed_user(session_factory, email="me@example.com")
    other_user = _seed_user(session_factory, email="other@example.com")
    client = TestClient(app)

    # 1. Missing cookie -> 401.
    assert client.get("/api/v1/auth/me").status_code == 401

    # 2. Bearer header alone must NOT authenticate browser endpoints.
    now = datetime.now(UTC)
    valid_sid = uuid.uuid4()
    valid_jwt, valid_claims = create_session_token(
        user_id=user.id,
        session_id=valid_sid,
        secret_key=TEST_SECRET,
        ttl_minutes=30,
        now=now,
    )
    with session_factory() as db:
        UserSessionRepository.create_session(
            db,
            session_id=valid_sid,
            user_id=user.id,
            token_digest=hash_token(valid_jwt),
            expires_at=valid_claims.expires_at,
            created_at=now,
        )
        db.commit()

    assert (
        client.get(
            "/api/v1/auth/me",
            headers={"Authorization": f"Bearer {valid_jwt}"},
        ).status_code
        == 401
    )

    # 3. Malformed, wrong-secret, alg=none, expired, and invite tokens -> 401.
    expired_jwt, _ = create_session_token(
        user_id=user.id,
        session_id=valid_sid,
        secret_key=TEST_SECRET,
        ttl_minutes=5,
        now=now - timedelta(minutes=10),
    )
    invite_jwt, _ = create_invite_token(
        membership_id=uuid.uuid4(),
        user_id=user.id,
        tenant_id=uuid.uuid4(),
        secret_key=TEST_SECRET,
        ttl_minutes=15,
    )
    alg_none_jwt = jwt.encode(
        {
            "sub": str(user.id),
            "jti": str(valid_sid),
            "csrf": valid_claims.csrf_token,
            "purpose": TokenPurpose.SESSION.value,
            "iss": JWT_ISSUER,
            "aud": JWT_AUDIENCE,
            "iat": int(now.timestamp()),
            "exp": int((now + timedelta(minutes=15)).timestamp()),
        },
        key=None,
        algorithm="none",
    )
    for bad_cookie in ("not-a-jwt", expired_jwt, invite_jwt, alg_none_jwt):
        client.cookies.set("sentinelx_session", bad_cookie)
        assert client.get("/api/v1/auth/me").status_code == 401

    # 4. DB/JWT mismatch (jti matches, digest matches, but DB user_id differs) -> 401.
    mismatch_sid = uuid.uuid4()
    mismatch_jwt, mismatch_claims = create_session_token(
        user_id=user.id,
        session_id=mismatch_sid,
        secret_key=TEST_SECRET,
        ttl_minutes=30,
        now=now,
    )
    with session_factory() as db:
        UserSessionRepository.create_session(
            db,
            session_id=mismatch_sid,
            user_id=other_user.id,
            token_digest=hash_token(mismatch_jwt),
            expires_at=mismatch_claims.expires_at,
            created_at=now,
        )
        db.commit()
    client.cookies.set("sentinelx_session", mismatch_jwt)
    assert client.get("/api/v1/auth/me").status_code == 401

    # 5. Valid cookie authenticates, then fails once revoked or user deactivated -> 401.
    client.cookies.set("sentinelx_session", valid_jwt)
    assert client.get("/api/v1/auth/me").status_code == 200

    with session_factory() as db:
        assert UserSessionRepository.revoke_session(db, valid_sid, user_id=user.id) is True
        db.commit()
    assert client.get("/api/v1/auth/me").status_code == 401

    # 6. Inactive user with unrevoked session -> 401.
    active_sid2 = uuid.uuid4()
    jwt2, claims2 = create_session_token(
        user_id=user.id,
        session_id=active_sid2,
        secret_key=TEST_SECRET,
        ttl_minutes=30,
        now=now,
    )
    with session_factory() as db:
        UserSessionRepository.create_session(
            db,
            session_id=active_sid2,
            user_id=user.id,
            token_digest=hash_token(jwt2),
            expires_at=claims2.expires_at,
            created_at=now,
        )
        db_user = db.get(User, user.id)
        assert db_user is not None
        db_user.is_active = False
        db.commit()

    client.cookies.set("sentinelx_session", jwt2)
    assert client.get("/api/v1/auth/me").status_code == 401


def test_login_argon2_saturation_returns_503(
    http_app: tuple[FastAPI, sessionmaker[Session]],
) -> None:
    app, session_factory = http_app
    _dummy_password_hash()
    _seed_user(session_factory, email="sat@example.com")

    configure_password_concurrency(max_concurrency=1, acquire_timeout_seconds=0.05)
    entered = threading.Event()
    release = threading.Event()

    def _hold() -> None:
        with _LIMITER.acquire():
            entered.set()
            release.wait(timeout=2.0)

    worker = threading.Thread(target=_hold, daemon=True)
    worker.start()
    assert entered.wait(timeout=1.0)

    try:
        client = TestClient(app)
        resp = client.post(
            "/api/v1/auth/login",
            json={"email": "sat@example.com", "password": VALID_PASSWORD},
            headers={"Origin": TRUSTED_ORIGIN},
        )
        assert resp.status_code == 503
        assert resp.headers.get("retry-after") == "1"
    finally:
        release.set()
        worker.join(timeout=1.0)
        configure_password_concurrency(
            max_concurrency=DEFAULT_ARGON2_MAX_CONCURRENCY,
            acquire_timeout_seconds=DEFAULT_ARGON2_ACQUIRE_TIMEOUT_SECONDS,
        )


def test_cors_preflight_allows_csrf_header_and_blocks_untrusted_origin(
    http_app: tuple[FastAPI, sessionmaker[Session]],
) -> None:
    app, _ = http_app
    client = TestClient(app)

    allowed = client.options(
        "/api/v1/auth/login",
        headers={
            "Origin": TRUSTED_ORIGIN,
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "Content-Type, X-CSRF-Token",
        },
    )
    assert allowed.status_code == 200
    assert allowed.headers.get("access-control-allow-origin") == TRUSTED_ORIGIN
    assert allowed.headers.get("access-control-allow-credentials") == "true"
    assert "x-csrf-token" in allowed.headers.get("access-control-allow-headers", "").lower()

    disallowed = client.options(
        "/api/v1/auth/login",
        headers={
            "Origin": "https://evil.example",
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "Content-Type, X-CSRF-Token",
        },
    )
    assert "access-control-allow-origin" not in disallowed.headers


@pytest.mark.anyio
async def test_request_size_middleware_content_length_and_chunked_streaming(
    http_app: tuple[FastAPI, sessionmaker[Session]],
) -> None:
    app, session_factory = http_app
    _seed_user(session_factory, email="stream@example.com")

    @app.post("/api/v1/_test/stream-echo")
    async def _stream_echo(request: Request) -> dict[str, int]:
        total = 0
        async for chunk in request.stream():
            total += len(chunk)
        return {"bytes": total}

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        # 1. Oversized Content-Length returns 413 while preserving CORS headers for trusted origin.
        oversized_cl = await client.post(
            "/api/v1/auth/login",
            content=b'{"email":"a@example.com","password":"' + (b"x" * 5000) + b'"}',
            headers={
                "Origin": TRUSTED_ORIGIN,
                "Content-Type": "application/json",
            },
        )
        assert oversized_cl.status_code == 413
        assert oversized_cl.headers.get("access-control-allow-origin") == TRUSTED_ORIGIN

        # 2. Valid chunked stream (no Content-Length) streams cleanly without buffering.
        async def _small_chunks() -> AsyncIterator[bytes]:
            yield b"hello-"
            yield b"world"

        small_stream = await client.post(
            "/api/v1/_test/stream-echo",
            content=_small_chunks(),
            headers={"Origin": TRUSTED_ORIGIN},
        )
        assert small_stream.status_code == 200
        assert small_stream.json() == {"bytes": 11}

        # 3. Oversized chunked stream (no Content-Length) is rejected with 413.
        async def _large_chunks() -> AsyncIterator[bytes]:
            for _ in range(10):
                yield b"x" * 600

        oversized_stream = await client.post(
            "/api/v1/_test/stream-echo",
            content=_large_chunks(),
            headers={"Origin": TRUSTED_ORIGIN},
        )
        assert oversized_stream.status_code == 413
        assert oversized_stream.headers.get("access-control-allow-origin") == TRUSTED_ORIGIN


def test_postgres_http_login_me_and_failed_audit() -> None:
    """Exercise HTTP /auth/login and /auth/me end-to-end against real PostgreSQL."""
    settings = Settings(
        app_env="development",
        cors_origins=[TRUSTED_ORIGIN],
    )
    app = create_app(settings)
    try:
        with app.state.db_engine.connect() as conn:
            conn.execute(text("SELECT 1"))
    except SQLAlchemyError:
        app.state.db_engine.dispose()
        pytest.skip("PostgreSQL dev database is not reachable in this environment")

    test_email = f"pg-http-{uuid.uuid4()}@example.com"
    user_id: uuid.UUID | None = None
    try:
        user = _seed_user(app.state.session_factory, email=test_email)
        user_id = user.id
        client = TestClient(app)

        # Failed login persists FAILURE audit row in Postgres.
        bad = client.post(
            "/api/v1/auth/login",
            json={"email": test_email, "password": "WrongPassword!987654"},
            headers={"Origin": TRUSTED_ORIGIN},
        )
        assert bad.status_code == 401

        # Successful login + /auth/me on Postgres.
        ok = client.post(
            "/api/v1/auth/login",
            json={"email": test_email, "password": VALID_PASSWORD},
            headers={"Origin": TRUSTED_ORIGIN},
        )
        assert ok.status_code == 200
        me = client.get("/api/v1/auth/me")
        assert me.status_code == 200
        assert me.json()["id"] == str(user.id)

        with app.state.session_factory() as db:
            outcomes = list(
                db.scalars(
                    select(AuditLog.outcome)
                    .where(AuditLog.actor_user_id == user_id)
                    .order_by(AuditLog.created_at.asc())
                )
            )
            assert outcomes == [AuditOutcome.FAILURE, AuditOutcome.SUCCESS]
    finally:
        if user_id is not None:
            with app.state.session_factory() as cleanup:
                cleanup.execute(text("DELETE FROM users WHERE id = :uid"), {"uid": user_id})
                cleanup.commit()
        app.state.db_engine.dispose()
