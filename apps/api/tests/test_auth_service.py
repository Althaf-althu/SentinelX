"""Unit and integration tests for application-layer AuthService."""

import logging
import threading
import uuid
from collections.abc import Generator
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import create_engine, event, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session, sessionmaker

from sentinelx_api.config import Settings
from sentinelx_api.db import Base
from sentinelx_api.models import AuditLog, AuditOutcome, User, UserSession
from sentinelx_api.repositories import UserSessionRepository
from sentinelx_api.security import (
    DEFAULT_ARGON2_ACQUIRE_TIMEOUT_SECONDS,
    DEFAULT_ARGON2_MAX_CONCURRENCY,
    configure_password_concurrency,
    hash_password,
)
from sentinelx_api.security.passwords import _LIMITER, _dummy_password_hash
from sentinelx_api.services import (
    AuthenticatedSession,
    AuthenticationBusyError,
    AuthService,
    InvalidCredentialsError,
)

TEST_SECRET = "K9mP2xQ7vL4nR8wZ1cT6yB3fH5jD0sA9"
VALID_PASSWORD = "CorrectHorseBatteryStaple!99"


@pytest.fixture
def test_settings() -> Settings:
    """Provide isolated test Settings without touching external .env files."""
    return Settings(
        app_env="test",
        auth_secret_key=TEST_SECRET,
        session_ttl_minutes=60,
        _env_file=None,
    )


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


def _create_user(
    session: Session,
    *,
    email: str = "analyst@example.com",
    password: str | None = VALID_PASSWORD,
    is_active: bool = True,
) -> User:
    user = User(
        email=email,
        display_name="Security Analyst",
        password_hash=hash_password(password) if password is not None else None,
        is_active=is_active,
    )
    session.add(user)
    session.commit()
    return user


def test_successful_authentication_and_session_binding(
    db_session: Session,
    test_settings: Settings,
    caplog: pytest.LogCaptureFixture,
) -> None:
    user = _create_user(db_session, email="Analyst.One@Example.COM")
    now = datetime.now(UTC)

    with caplog.at_level(logging.INFO):
        result = AuthService.authenticate_with_password(
            db_session,
            email="  analyst.one@example.com ",
            password=VALID_PASSWORD,
            settings=test_settings,
            now=now,
        )
    db_session.commit()

    assert isinstance(result, AuthenticatedSession)
    assert result.user.id == user.id
    assert result.claims.user_id == user.id
    assert result.claims.session_id == result.session_record.id
    assert result.session_record.token_digest != result.session_token
    assert len(result.session_record.token_digest) == 64
    assert VALID_PASSWORD not in result.session_record.token_digest

    # Verify created JWT + SHA-256 digest + DB session authenticate cleanly together.
    verified = UserSessionRepository.verify_active_session_token(
        db_session,
        result.session_token,
        secret_key=TEST_SECRET,
        now=now + timedelta(minutes=1),
    )
    assert verified is not None
    db_row, claims = verified
    assert db_row.id == result.session_record.id
    assert claims.user_id == user.id

    audit_rows = list(db_session.scalars(select(AuditLog)))
    assert len(audit_rows) == 1
    assert audit_rows[0].action == "auth.login"
    assert audit_rows[0].outcome == AuditOutcome.SUCCESS
    assert audit_rows[0].actor_user_id == user.id
    assert audit_rows[0].resource_id == str(result.session_record.id)
    assert VALID_PASSWORD not in str(audit_rows[0].details)
    assert result.session_token not in str(audit_rows[0].details)

    # Logs must never contain passwords, JWTs, token digests, or signing secrets.
    log_text = caplog.text
    for sensitive in (
        VALID_PASSWORD,
        result.session_token,
        result.session_record.token_digest,
        TEST_SECRET,
        "analyst.one@example.com",
    ):
        assert sensitive not in log_text


def test_equivalent_generic_failures_for_unknown_malformed_inactive_and_wrong_password(
    db_session: Session,
    test_settings: Settings,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    active_user = _create_user(db_session, email="active@example.com")
    no_password_user = _create_user(db_session, email="invited@example.com", password=None)
    inactive_user = _create_user(
        db_session,
        email="inactive@example.com",
        password=VALID_PASSWORD,
        is_active=False,
    )

    dummy_calls = 0

    def _spy_dummy(password: str) -> None:
        nonlocal dummy_calls
        dummy_calls += 1
        assert len(password) > 0

    monkeypatch.setattr("sentinelx_api.services.auth.verify_dummy_password", _spy_dummy)

    # 1. Unknown email runs dummy verification.
    with caplog.at_level(logging.INFO):
        with pytest.raises(InvalidCredentialsError) as exc_unknown:
            AuthService.authenticate_with_password(
                db_session,
                email="missing@example.com",
                password=VALID_PASSWORD,
                settings=test_settings,
            )
    assert dummy_calls == 1

    # 2. Malformed/oversized email follows bounded verification path without leaking detail.
    oversized_email = ("a" * 321) + "@example.com"
    for bad_email in ("", "   ", "not-an-email", "bad\n@example.com", oversized_email):
        with pytest.raises(InvalidCredentialsError) as exc_malformed:
            AuthService.authenticate_with_password(
                db_session,
                email=bad_email,
                password=VALID_PASSWORD,
                settings=test_settings,
            )
        assert str(exc_malformed.value) == str(exc_unknown.value)
    assert dummy_calls == 6

    # 3. User without password_hash runs dummy verification.
    with pytest.raises(InvalidCredentialsError) as exc_no_pw:
        AuthService.authenticate_with_password(
            db_session,
            email=no_password_user.email,
            password=VALID_PASSWORD,
            settings=test_settings,
        )
    assert str(exc_no_pw.value) == str(exc_unknown.value)
    assert dummy_calls == 7

    # 4. Incorrect password for active user.
    with pytest.raises(InvalidCredentialsError) as exc_wrong_pw:
        AuthService.authenticate_with_password(
            db_session,
            email=active_user.email,
            password="WrongPassword!987654",
            settings=test_settings,
        )
    assert str(exc_wrong_pw.value) == str(exc_unknown.value)

    # 5. Inactive user with correct password returns identical failure and creates no session.
    with pytest.raises(InvalidCredentialsError) as exc_inactive:
        AuthService.authenticate_with_password(
            db_session,
            email=inactive_user.email,
            password=VALID_PASSWORD,
            settings=test_settings,
        )
    assert str(exc_inactive.value) == str(exc_unknown.value)
    db_session.commit()

    assert list(db_session.scalars(select(UserSession))) == []
    audit_rows = list(db_session.scalars(select(AuditLog)))
    assert len(audit_rows) == 9
    assert all(row.outcome == AuditOutcome.FAILURE for row in audit_rows)
    assert all(row.details == {"reason": "invalid_credentials"} for row in audit_rows)
    assert VALID_PASSWORD not in caplog.text
    assert TEST_SECRET not in caplog.text


def test_argon2_saturation_raises_safe_busy_error_without_creating_session(
    db_session: Session,
    test_settings: Settings,
) -> None:
    _dummy_password_hash()
    user = _create_user(db_session, email="busy@example.com")

    configure_password_concurrency(max_concurrency=1, acquire_timeout_seconds=0.05)
    entered = threading.Event()
    release = threading.Event()

    def _hold_slot() -> None:
        with _LIMITER.acquire():
            entered.set()
            release.wait(timeout=2.0)

    worker = threading.Thread(target=_hold_slot, daemon=True)
    worker.start()
    assert entered.wait(timeout=1.0)

    try:
        with pytest.raises(AuthenticationBusyError) as exc_info:
            AuthService.authenticate_with_password(
                db_session,
                email=user.email,
                password=VALID_PASSWORD,
                settings=test_settings,
            )
        assert "semaphore" not in str(exc_info.value).lower()
        assert "argon2" not in str(exc_info.value).lower()
    finally:
        release.set()
        worker.join(timeout=1.0)
        configure_password_concurrency(
            max_concurrency=DEFAULT_ARGON2_MAX_CONCURRENCY,
            acquire_timeout_seconds=DEFAULT_ARGON2_ACQUIRE_TIMEOUT_SECONDS,
        )

    assert list(db_session.scalars(select(UserSession))) == []


def test_transaction_rollback_and_audit_failure_atomicity(
    db_session: Session,
    test_settings: Settings,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    user = _create_user(db_session, email="rollback@example.com")

    # 1. Caller rollback discards uncommitted session and audit log.
    AuthService.authenticate_with_password(
        db_session,
        email=user.email,
        password=VALID_PASSWORD,
        settings=test_settings,
    )
    db_session.rollback()
    assert list(db_session.scalars(select(UserSession))) == []
    assert list(db_session.scalars(select(AuditLog))) == []

    # 2. If audit insertion fails after session creation, caller rollback leaves no partial state.
    def _failing_audit(*_args: object, **_kwargs: object) -> None:
        raise SQLAlchemyError("simulated audit failure")

    monkeypatch.setattr("sentinelx_api.services.auth.AuditLogRepository.append", _failing_audit)

    returned: AuthenticatedSession | None = None
    with pytest.raises(SQLAlchemyError, match="simulated audit failure"):
        returned = AuthService.authenticate_with_password(
            db_session,
            email=user.email,
            password=VALID_PASSWORD,
            settings=test_settings,
        )
    assert returned is None
    db_session.rollback()
    assert list(db_session.scalars(select(UserSession))) == []
    assert list(db_session.scalars(select(AuditLog))) == []
    assert uuid.UUID(str(user.id)) == user.id
