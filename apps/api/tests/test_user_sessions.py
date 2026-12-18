"""Unit and PostgreSQL integration tests for database-backed UserSession management."""

import threading
import uuid
from collections.abc import Generator
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta, timezone

import pytest
from sqlalchemy import create_engine, event, inspect, text
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import Session, sessionmaker

from sentinelx_api.config import Settings
from sentinelx_api.db import Base, build_engine, build_session_factory
from sentinelx_api.models import User, UserSession
from sentinelx_api.repositories import UserSessionRepository
from sentinelx_api.security import (
    TokenValidationError,
    create_session_token,
    hash_token,
)

TEST_SECRET = "K9mP2xQ7vL4nR8wZ1cT6yB3fH5jD0sA9"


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


def _create_user(session: Session, email: str = "analyst@example.com") -> User:
    user = User(email=email, display_name="Security Analyst")
    session.add(user)
    session.flush()
    return user


def test_user_sessions_table_and_indexes_exist() -> None:
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    inspector = inspect(engine)

    assert "user_sessions" in inspector.get_table_names()
    indexes = {idx["name"] for idx in inspector.get_indexes("user_sessions")}
    assert {"ix_user_sessions_user_id", "ix_user_sessions_expires_at"}.issubset(indexes)
    uniques = {uc["name"] for uc in inspector.get_unique_constraints("user_sessions")}
    assert "uq_user_sessions_token_digest" in uniques
    engine.dispose()


def test_session_rejects_raw_jwt_and_enforces_unique_digest(db_session: Session) -> None:
    user = _create_user(db_session)
    now = datetime.now(UTC)
    session_id = uuid.uuid4()
    raw_jwt, claims = create_session_token(
        user_id=user.id,
        session_id=session_id,
        secret_key=TEST_SECRET,
        ttl_minutes=60,
        now=now,
    )

    # Storing a raw JWT instead of SHA-256 digest must fail validation.
    with pytest.raises(ValueError, match="token_digest"):
        UserSessionRepository.create_session(
            db_session,
            session_id=session_id,
            user_id=user.id,
            token_digest=raw_jwt,
            expires_at=claims.expires_at,
            created_at=now,
        )

    digest = hash_token(raw_jwt)
    created = UserSessionRepository.create_session(
        db_session,
        session_id=session_id,
        user_id=user.id,
        token_digest=digest,
        expires_at=claims.expires_at,
        created_at=now,
    )
    db_session.commit()
    assert created.token_digest == digest
    assert created.revoked_at is None
    assert created.last_used_at is None

    # Duplicate token digest must be rejected by uq_user_sessions_token_digest.
    with pytest.raises(IntegrityError):
        UserSessionRepository.create_session(
            db_session,
            session_id=uuid.uuid4(),
            user_id=user.id,
            token_digest=digest,
            expires_at=claims.expires_at,
            created_at=now,
        )
    db_session.rollback()


def test_verify_active_session_token_bindings_and_expiration(db_session: Session) -> None:
    user_a = _create_user(db_session, "alice@example.com")
    user_b = _create_user(db_session, "bob@example.com")
    now = datetime.now(UTC)

    session_id = uuid.uuid4()
    token_a, claims_a = create_session_token(
        user_id=user_a.id,
        session_id=session_id,
        secret_key=TEST_SECRET,
        ttl_minutes=30,
        now=now,
    )
    UserSessionRepository.create_session(
        db_session,
        session_id=session_id,
        user_id=user_a.id,
        token_digest=hash_token(token_a),
        expires_at=claims_a.expires_at,
        created_at=now,
    )
    db_session.commit()

    verified = UserSessionRepository.verify_active_session_token(
        db_session,
        token_a,
        secret_key=TEST_SECRET,
        now=now + timedelta(minutes=5),
    )
    assert verified is not None
    db_row, decoded = verified
    assert db_row.id == session_id
    assert decoded.user_id == user_a.id

    # Different token with mismatched jti or user_id must not authenticate.
    forged_jti_token, _ = create_session_token(
        user_id=user_a.id,
        session_id=uuid.uuid4(),
        secret_key=TEST_SECRET,
        ttl_minutes=30,
        now=now,
    )
    assert (
        UserSessionRepository.verify_active_session_token(
            db_session,
            forged_jti_token,
            secret_key=TEST_SECRET,
            now=now + timedelta(minutes=5),
        )
        is None
    )

    # DB row whose jti or user_id does not match JWT must be rejected.
    mismatched_token, mismatched_claims = create_session_token(
        user_id=user_b.id,
        session_id=uuid.uuid4(),
        secret_key=TEST_SECRET,
        ttl_minutes=30,
        now=now,
    )
    UserSessionRepository.create_session(
        db_session,
        session_id=uuid.uuid4(),
        user_id=user_b.id,
        token_digest=hash_token(mismatched_token),
        expires_at=mismatched_claims.expires_at,
        created_at=now,
    )
    db_session.commit()
    assert (
        UserSessionRepository.verify_active_session_token(
            db_session,
            mismatched_token,
            secret_key=TEST_SECRET,
            now=now + timedelta(minutes=1),
        )
        is None
    )

    # DB row whose jti matches and digest matches, but user_id differs from JWT sub, must fail.
    user_bound_token, user_bound_claims = create_session_token(
        user_id=user_a.id,
        session_id=uuid.uuid4(),
        secret_key=TEST_SECRET,
        ttl_minutes=30,
        now=now,
    )
    UserSessionRepository.create_session(
        db_session,
        session_id=user_bound_claims.session_id,
        user_id=user_b.id,
        token_digest=hash_token(user_bound_token),
        expires_at=user_bound_claims.expires_at,
        created_at=now,
    )
    db_session.commit()
    assert (
        UserSessionRepository.verify_active_session_token(
            db_session,
            user_bound_token,
            secret_key=TEST_SECRET,
            now=now + timedelta(minutes=1),
        )
        is None
    )

    # Exact expiration boundary (now == expires_at) must reject; 1s prior must pass.
    assert (
        UserSessionRepository.verify_active_session_token(
            db_session,
            token_a,
            secret_key=TEST_SECRET,
            now=claims_a.expires_at - timedelta(seconds=1),
        )
        is not None
    )
    assert (
        UserSessionRepository.verify_active_session_token(
            db_session,
            token_a,
            secret_key=TEST_SECRET,
            now=claims_a.expires_at,
        )
        is None
    )
    assert (
        UserSessionRepository.find_active_by_digest(
            db_session,
            hash_token(token_a),
            now=claims_a.expires_at,
        )
        is None
    )

    # Expired JWT raises TokenValidationError; unexpired JWT past DB expires_at returns None.
    expired_jwt, _ = create_session_token(
        user_id=user_a.id,
        session_id=session_id,
        secret_key=TEST_SECRET,
        ttl_minutes=30,
        now=now - timedelta(minutes=35),
    )
    with pytest.raises(TokenValidationError):
        UserSessionRepository.verify_active_session_token(
            db_session,
            expired_jwt,
            secret_key=TEST_SECRET,
        )
    assert (
        UserSessionRepository.verify_active_session_token(
            db_session,
            token_a,
            secret_key=TEST_SECRET,
            now=claims_a.expires_at + timedelta(seconds=1),
        )
        is None
    )
    assert (
        UserSessionRepository.find_active_by_digest(
            db_session,
            hash_token(token_a),
            now=claims_a.expires_at + timedelta(seconds=1),
        )
        is None
    )


def test_revocation_last_used_and_transaction_control(db_session: Session) -> None:
    user_a = _create_user(db_session, "user.a@example.com")
    user_b = _create_user(db_session, "user.b@example.com")
    db_session.commit()
    now = datetime.now(UTC)

    sid_a1 = uuid.uuid4()
    sid_a2 = uuid.uuid4()
    sid_b1 = uuid.uuid4()

    tok_a1, cl_a1 = create_session_token(
        user_id=user_a.id,
        session_id=sid_a1,
        secret_key=TEST_SECRET,
        ttl_minutes=60,
        now=now,
    )
    tok_a2, cl_a2 = create_session_token(
        user_id=user_a.id,
        session_id=sid_a2,
        secret_key=TEST_SECRET,
        ttl_minutes=60,
        now=now,
    )
    tok_b1, cl_b1 = create_session_token(
        user_id=user_b.id,
        session_id=sid_b1,
        secret_key=TEST_SECRET,
        ttl_minutes=60,
        now=now,
    )

    UserSessionRepository.create_session(
        db_session,
        session_id=sid_a1,
        user_id=user_a.id,
        token_digest=hash_token(tok_a1),
        expires_at=cl_a1.expires_at,
        created_at=now,
    )
    UserSessionRepository.create_session(
        db_session,
        session_id=sid_a2,
        user_id=user_a.id,
        token_digest=hash_token(tok_a2),
        expires_at=cl_a2.expires_at,
        created_at=now,
    )
    UserSessionRepository.create_session(
        db_session,
        session_id=sid_b1,
        user_id=user_b.id,
        token_digest=hash_token(tok_b1),
        expires_at=cl_b1.expires_at,
        created_at=now,
    )

    # Repository methods must not auto-commit: rollback discards uncommitted session creation.
    db_session.rollback()
    assert (
        UserSessionRepository.find_active_by_digest(
            db_session,
            hash_token(tok_a1),
            now=now + timedelta(minutes=1),
        )
        is None
    )

    # Re-create and commit cleanly from caller.
    UserSessionRepository.create_session(
        db_session,
        session_id=sid_a1,
        user_id=user_a.id,
        token_digest=hash_token(tok_a1),
        expires_at=cl_a1.expires_at,
        created_at=now,
    )
    UserSessionRepository.create_session(
        db_session,
        session_id=sid_a2,
        user_id=user_a.id,
        token_digest=hash_token(tok_a2),
        expires_at=cl_a2.expires_at,
        created_at=now,
    )
    UserSessionRepository.create_session(
        db_session,
        session_id=sid_b1,
        user_id=user_b.id,
        token_digest=hash_token(tok_b1),
        expires_at=cl_b1.expires_at,
        created_at=now,
    )
    db_session.commit()

    # Update last_used_at monotonically.
    t1 = now + timedelta(minutes=2)
    t0 = now + timedelta(minutes=1)
    assert UserSessionRepository.update_last_used_at(db_session, sid_a1, used_at=t1) is True
    assert UserSessionRepository.update_last_used_at(db_session, sid_a1, used_at=t0) is False
    db_session.commit()

    # Cross-user revocation attempt scoped with user_id must not revoke user_a's session.
    assert (
        UserSessionRepository.revoke_session(
            db_session,
            sid_a1,
            user_id=user_b.id,
            revoked_at=now + timedelta(minutes=3),
        )
        is False
    )

    # First revocation wins and preserves original revoked_at against second concurrent call.
    first_revoke_ts = now + timedelta(minutes=4)
    second_revoke_ts = now + timedelta(minutes=10)
    assert (
        UserSessionRepository.revoke_session(
            db_session,
            sid_a1,
            user_id=user_a.id,
            revoked_at=first_revoke_ts,
        )
        is True
    )
    assert (
        UserSessionRepository.revoke_session(
            db_session,
            sid_a1,
            user_id=user_a.id,
            revoked_at=second_revoke_ts,
        )
        is False
    )
    db_session.commit()

    revoked_row = db_session.get(UserSession, sid_a1)
    assert revoked_row is not None
    assert revoked_row.revoked_at is not None
    assert revoked_row.revoked_at.replace(tzinfo=UTC) == first_revoke_ts.replace(microsecond=0) or (
        revoked_row.revoked_at.replace(tzinfo=UTC) == first_revoke_ts
    )

    # Revoked session cannot update last_used_at or authenticate.
    assert (
        UserSessionRepository.update_last_used_at(
            db_session,
            sid_a1,
            used_at=now + timedelta(minutes=5),
        )
        is False
    )
    assert (
        UserSessionRepository.verify_active_session_token(
            db_session,
            tok_a1,
            secret_key=TEST_SECRET,
            now=now + timedelta(minutes=5),
        )
        is None
    )

    # revoke_all_for_user revokes only remaining active session(s) for user_a, not user_b.
    revoked_count = UserSessionRepository.revoke_all_for_user(
        db_session,
        user_a.id,
        revoked_at=now + timedelta(minutes=6),
    )
    db_session.commit()
    assert revoked_count == 1
    assert (
        UserSessionRepository.find_active_by_digest(
            db_session,
            hash_token(tok_a2),
            now=now + timedelta(minutes=7),
        )
        is None
    )
    assert (
        UserSessionRepository.find_active_by_digest(
            db_session,
            hash_token(tok_b1),
            now=now + timedelta(minutes=7),
        )
        is not None
    )


def test_inactive_user_session_is_rejected(db_session: Session) -> None:
    user = _create_user(db_session, "deactivated@example.com")
    db_session.commit()
    now = datetime.now(UTC)
    session_id = uuid.uuid4()
    token, claims = create_session_token(
        user_id=user.id,
        session_id=session_id,
        secret_key=TEST_SECRET,
        ttl_minutes=30,
        now=now,
    )
    digest = hash_token(token)
    UserSessionRepository.create_session(
        db_session,
        session_id=session_id,
        user_id=user.id,
        token_digest=digest,
        expires_at=claims.expires_at,
        created_at=now,
    )
    db_session.commit()

    # Active user authenticates normally.
    assert (
        UserSessionRepository.verify_active_session_token(
            db_session,
            token,
            secret_key=TEST_SECRET,
            now=now + timedelta(minutes=1),
        )
        is not None
    )

    # Deactivating the user must immediately invalidate session verification.
    user.is_active = False
    db_session.commit()
    assert (
        UserSessionRepository.find_active_by_digest(
            db_session,
            digest,
            now=now + timedelta(minutes=2),
        )
        is None
    )
    assert (
        UserSessionRepository.verify_active_session_token(
            db_session,
            token,
            secret_key=TEST_SECRET,
            now=now + timedelta(minutes=2),
        )
        is None
    )
    assert (
        UserSessionRepository.update_last_used_at(
            db_session,
            session_id,
            used_at=now + timedelta(minutes=2),
        )
        is False
    )


def test_naive_datetime_rejection_and_timezone_normalization(db_session: Session) -> None:
    user = _create_user(db_session, "tz@example.com")
    db_session.commit()

    naive_dt = datetime(2026, 12, 18, 12, 0, 0)
    aware_plus_530 = datetime(
        2026,
        12,
        18,
        17,
        30,
        0,
        tzinfo=timezone(timedelta(hours=5, minutes=30)),
    )
    expires_plus_530 = aware_plus_530 + timedelta(minutes=30)

    session_id = uuid.uuid4()
    token, _ = create_session_token(
        user_id=user.id,
        session_id=session_id,
        secret_key=TEST_SECRET,
        ttl_minutes=30,
        now=aware_plus_530,
    )
    digest = hash_token(token)

    with pytest.raises(ValueError, match="created_at"):
        UserSessionRepository.create_session(
            db_session,
            session_id=session_id,
            user_id=user.id,
            token_digest=digest,
            expires_at=expires_plus_530,
            created_at=naive_dt,
        )
    with pytest.raises(ValueError, match="expires_at"):
        UserSessionRepository.create_session(
            db_session,
            session_id=session_id,
            user_id=user.id,
            token_digest=digest,
            expires_at=naive_dt,
            created_at=aware_plus_530,
        )
    with pytest.raises(ValueError, match="now"):
        UserSessionRepository.find_active_by_digest(db_session, digest, now=naive_dt)
    with pytest.raises(ValueError, match="now"):
        UserSessionRepository.verify_active_session_token(
            db_session, token, secret_key=TEST_SECRET, now=naive_dt
        )
    with pytest.raises(ValueError, match="used_at"):
        UserSessionRepository.update_last_used_at(db_session, session_id, used_at=naive_dt)
    with pytest.raises(ValueError, match="revoked_at"):
        UserSessionRepository.revoke_session(db_session, session_id, revoked_at=naive_dt)
    with pytest.raises(ValueError, match="revoked_at"):
        UserSessionRepository.revoke_all_for_user(db_session, user.id, revoked_at=naive_dt)

    # Non-UTC aware timestamps normalize cleanly to UTC.
    record = UserSessionRepository.create_session(
        db_session,
        session_id=session_id,
        user_id=user.id,
        token_digest=digest,
        expires_at=expires_plus_530,
        created_at=aware_plus_530,
    )
    db_session.commit()
    assert record.created_at.replace(tzinfo=UTC) == aware_plus_530.astimezone(UTC)
    assert (
        UserSessionRepository.find_active_by_digest(
            db_session,
            digest,
            now=aware_plus_530 + timedelta(minutes=5),
        )
        is not None
    )


def test_postgres_session_lifecycle_and_concurrent_revocation() -> None:
    """Exercise UserSession persistence and concurrent revocation on real PostgreSQL."""
    settings = Settings(app_env="development")
    engine = build_engine(settings)
    try:
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
    except SQLAlchemyError:
        engine.dispose()
        pytest.skip("PostgreSQL dev database is not reachable in this environment")

    factory = build_session_factory(engine)
    test_email = f"pg-session-{uuid.uuid4()}@example.com"
    user_id: uuid.UUID | None = None
    session_id = uuid.uuid4()
    now = datetime.now(UTC)
    token, claims = create_session_token(
        user_id=uuid.uuid4(),  # replaced after user insert below
        session_id=session_id,
        secret_key=TEST_SECRET,
        ttl_minutes=30,
        now=now,
    )

    try:
        with factory() as setup_session:
            user = User(email=test_email, display_name="PG Integration User")
            setup_session.add(user)
            setup_session.flush()
            user_id = user.id

            token, claims = create_session_token(
                user_id=user.id,
                session_id=session_id,
                secret_key=TEST_SECRET,
                ttl_minutes=30,
                now=now,
            )
            UserSessionRepository.create_session(
                setup_session,
                session_id=session_id,
                user_id=user.id,
                token_digest=hash_token(token),
                expires_at=claims.expires_at,
                created_at=now,
            )
            setup_session.commit()

        # Verify concurrent last_used_at updates and concurrent revocations race safely.
        def _race_revoke(offset_seconds: int) -> bool:
            with factory() as worker_session:
                revoked = UserSessionRepository.revoke_session(
                    worker_session,
                    session_id,
                    user_id=user_id,
                    revoked_at=now + timedelta(seconds=offset_seconds),
                )
                worker_session.commit()
                return revoked

        with ThreadPoolExecutor(max_workers=4) as pool:
            results = list(pool.map(_race_revoke, [10, 20, 30, 40]))

        # Exactly one concurrent revocation call must win.
        assert results.count(True) == 1
        assert results.count(False) == 3

        with factory() as verify_session:
            assert (
                UserSessionRepository.verify_active_session_token(
                    verify_session,
                    token,
                    secret_key=TEST_SECRET,
                    now=now + timedelta(minutes=1),
                )
                is None
            )

        # Race update_last_used_at against revoke_session on a fresh active session.
        race_sid = uuid.uuid4()
        race_token, race_claims = create_session_token(
            user_id=user_id,
            session_id=race_sid,
            secret_key=TEST_SECRET,
            ttl_minutes=30,
            now=now,
        )
        with factory() as setup_race:
            UserSessionRepository.create_session(
                setup_race,
                session_id=race_sid,
                user_id=user_id,
                token_digest=hash_token(race_token),
                expires_at=race_claims.expires_at,
                created_at=now,
            )
            setup_race.commit()

        barrier = threading.Barrier(2)

        def _race_update_last_used() -> bool:
            with factory() as s:
                barrier.wait(timeout=2.0)
                updated = UserSessionRepository.update_last_used_at(
                    s,
                    race_sid,
                    used_at=now + timedelta(minutes=2),
                )
                s.commit()
                return updated

        def _race_single_revoke() -> bool:
            with factory() as s:
                barrier.wait(timeout=2.0)
                revoked = UserSessionRepository.revoke_session(
                    s,
                    race_sid,
                    user_id=user_id,
                    revoked_at=now + timedelta(minutes=3),
                )
                s.commit()
                return revoked

        with ThreadPoolExecutor(max_workers=2) as pool:
            f_update = pool.submit(_race_update_last_used)
            f_revoke = pool.submit(_race_single_revoke)
            assert f_revoke.result() is True
            _ = f_update.result()

        # Once revocation has committed, both verification and subsequent updates must fail.
        with factory() as post_revoke:
            assert (
                UserSessionRepository.verify_active_session_token(
                    post_revoke,
                    race_token,
                    secret_key=TEST_SECRET,
                    now=now + timedelta(minutes=4),
                )
                is None
            )
            assert (
                UserSessionRepository.update_last_used_at(
                    post_revoke,
                    race_sid,
                    used_at=now + timedelta(minutes=5),
                )
                is False
            )

            # Deactivating the user on PostgreSQL must also reject an active session.
            active_sid = uuid.uuid4()
            active_tok, active_claims = create_session_token(
                user_id=user_id,
                session_id=active_sid,
                secret_key=TEST_SECRET,
                ttl_minutes=30,
                now=now,
            )
            UserSessionRepository.create_session(
                post_revoke,
                session_id=active_sid,
                user_id=user_id,
                token_digest=hash_token(active_tok),
                expires_at=active_claims.expires_at,
                created_at=now,
            )
            post_revoke.execute(
                text("UPDATE users SET is_active = false WHERE id = :uid"),
                {"uid": user_id},
            )
            post_revoke.commit()
            assert (
                UserSessionRepository.verify_active_session_token(
                    post_revoke,
                    active_tok,
                    secret_key=TEST_SECRET,
                    now=now + timedelta(minutes=1),
                )
                is None
            )
            assert (
                UserSessionRepository.update_last_used_at(
                    post_revoke,
                    active_sid,
                    used_at=now + timedelta(minutes=1),
                )
                is False
            )
    finally:
        if user_id is not None:
            with factory() as cleanup_session:
                cleanup_session.execute(
                    text("DELETE FROM users WHERE id = :uid"),
                    {"uid": user_id},
                )
                cleanup_session.commit()
        engine.dispose()
