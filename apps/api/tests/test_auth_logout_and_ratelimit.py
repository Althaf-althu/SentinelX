"""Tests for /auth/logout, /auth/sessions/revoke-all, and Redis login rate limiting."""

import hashlib
import hmac
import math
import threading
import time
import uuid
from collections.abc import Generator
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from pydantic import ValidationError
from redis import Redis
from redis.exceptions import ConnectionError as RedisConnectionError
from redis.exceptions import RedisError
from sqlalchemy import create_engine, event, select, text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool
from starlette.requests import Request

from sentinelx_api.config import Settings
from sentinelx_api.db import Base, build_session_factory
from sentinelx_api.main import create_app
from sentinelx_api.models import AuditLog, AuditOutcome, User, UserSession
from sentinelx_api.security import (
    RATE_LIMIT_KEY_PURPOSE,
    LoginRateLimiter,
    RateLimitExceededError,
    cached_trusted_proxy_networks,
    derive_rate_limit_hmac_key,
    extract_client_ip,
    hash_password,
    hash_token,
    parse_trusted_proxy_networks,
)
from sentinelx_api.security.tokens import create_session_token

TEST_SECRET = "K9mP2xQ7vL4nR8wZ1cT6yB3fH5jD0sA9"
TRUSTED_ORIGIN = "http://localhost:3000"
VALID_PASSWORD = "CorrectHorseBatteryStaple!99"


class FakeLuaRedis:
    """In-memory atomic fake implementing all Lua scripts used by LoginRateLimiter."""

    def __init__(self) -> None:
        self.counts: dict[str, int | str] = {}
        self.expires_at_ms: dict[str, int] = {}
        self._now_ms = 1_000_000_000
        self._lock = threading.Lock()

    def advance_time(self, seconds: float) -> None:
        with self._lock:
            self._now_ms += round(seconds * 1000)

    def _purge_if_expired(self, key: str) -> None:
        exp = self.expires_at_ms.get(key)
        if exp is not None and self._now_ms >= exp:
            self.counts.pop(key, None)
            self.expires_at_ms.pop(key, None)

    def _pttl(self, key: str) -> int:
        self._purge_if_expired(key)
        if key not in self.counts:
            return -2
        exp = self.expires_at_ms.get(key)
        if exp is None:
            return -1
        return max(1, exp - self._now_ms)

    def eval(self, script: str, numkeys: int, *keys_and_args: object) -> list[int]:
        with self._lock:
            if numkeys == 2 and "claim_token" in script:
                ip_acct_key = str(keys_and_args[0])
                cd_key = str(keys_and_args[1])
                claim_token = str(keys_and_args[2])

                ip_deleted = 1 if ip_acct_key in self.counts else 0
                self.counts.pop(ip_acct_key, None)
                self.expires_at_ms.pop(ip_acct_key, None)

                self._purge_if_expired(cd_key)
                if claim_token and self.counts.get(cd_key) == claim_token:
                    self.counts.pop(cd_key, None)
                    self.expires_at_ms.pop(cd_key, None)
                    return [ip_deleted, 1]
                return [ip_deleted, 0]

            if numkeys == 2 and "NX" in script:
                acct_key = str(keys_and_args[0])
                cd_key = str(keys_and_args[1])
                threshold = int(str(keys_and_args[2]))
                base_ms = int(str(keys_and_args[3]))
                max_ms = int(str(keys_and_args[4]))
                claim_token = str(keys_and_args[5])

                current_pttl = self._pttl(cd_key)
                if current_pttl > 0:
                    return [1, current_pttl]

                self._purge_if_expired(acct_key)
                raw_count = self.counts.get(acct_key)
                if raw_count is None:
                    return [0, 0]
                acct_count = int(raw_count)
                if acct_count < threshold:
                    return [0, 0]

                exponent = min(acct_count - threshold, 20)
                delay_ms = max(1, min(round(base_ms * (2**exponent)), max_ms))
                self.counts[cd_key] = claim_token
                self.expires_at_ms[cd_key] = self._now_ms + delay_ms
                return [0, delay_ms]

            if numkeys == 2 and "KEYS[2]" in script:
                acct_key = str(keys_and_args[0])
                cd_key = str(keys_and_args[1])
                window_sec = int(str(keys_and_args[2]))
                threshold = int(str(keys_and_args[3]))
                base_ms = int(str(keys_and_args[4]))
                max_ms = int(str(keys_and_args[5]))

                self._purge_if_expired(acct_key)
                acct_count = int(self.counts.get(acct_key, 0)) + 1
                self.counts[acct_key] = acct_count
                if acct_count == 1 or acct_key not in self.expires_at_ms:
                    self.expires_at_ms[acct_key] = self._now_ms + window_sec * 1000

                if acct_count < threshold:
                    return [acct_count, 0]

                exponent = min(acct_count - threshold, 20)
                delay_ms = max(1, min(round(base_ms * (2**exponent)), max_ms))
                current_pttl = self._pttl(cd_key)
                target_ms = max(delay_ms, current_pttl)
                self.counts[cd_key] = "fail"
                self.expires_at_ms[cd_key] = self._now_ms + target_ms
                return [acct_count, target_ms]

            assert numkeys == 1
            key = str(keys_and_args[0])
            self._purge_if_expired(key)
            if "INCR" in script:
                window = int(str(keys_and_args[1]))
                current = int(self.counts.get(key, 0)) + 1
                self.counts[key] = current
                if current == 1 or key not in self.expires_at_ms:
                    self.expires_at_ms[key] = self._now_ms + window * 1000
                    return [current, window]
                ttl = max(1, math.ceil((self.expires_at_ms[key] - self._now_ms) / 1000))
                return [current, ttl]

            val = self.counts.get(key)
            if val is None:
                return [0, 0]
            ttl = max(0, math.ceil((self.expires_at_ms[key] - self._now_ms) / 1000))
            return [int(val), ttl]

    def delete(self, *names: str) -> int:
        deleted = 0
        with self._lock:
            for name in names:
                if name in self.counts:
                    deleted += 1
                self.counts.pop(name, None)
                self.expires_at_ms.pop(name, None)
        return deleted

    def close(self) -> None:
        return None


class FailingRedis:
    """Redis double simulating outage/connection errors."""

    def eval(self, script: str, numkeys: int, *keys_and_args: object) -> object:
        raise RedisConnectionError("connection refused redis://user:secret@redis:6379/0")

    def delete(self, *names: str) -> int:
        raise RedisConnectionError("connection refused redis://user:secret@redis:6379/0")

    def close(self) -> None:
        return None


class RecordSuccessFailingRedis(FakeLuaRedis):
    """Redis double that works for eval() checks and fails only during record_success."""

    def eval(self, script: str, numkeys: int, *keys_and_args: object) -> list[int]:
        if "claim_token" in script:
            raise RedisConnectionError("connection reset redis://user:secret@redis:6379/0")
        return super().eval(script, numkeys, *keys_and_args)


def _build_sqlite_app(
    *,
    app_env: str = "test",
    cors_origins: list[str] | None = None,
    cookie_secure: bool | None = None,
    redis_url: str | None = None,
    rate_limiter: LoginRateLimiter | None = None,
    trusted_proxy_cidrs: list[str] | None = None,
) -> tuple[FastAPI, sessionmaker[Session]]:
    origins = cors_origins or [TRUSTED_ORIGIN]
    settings = Settings(
        app_env=app_env,  # type: ignore[arg-type]
        auth_secret_key=TEST_SECRET,
        database_url="postgresql+psycopg://sentinelx:prod_pw@db.internal:5432/sentinelx",
        redis_url=redis_url,
        cors_origins=origins,
        cookie_secure=cookie_secure,
        trusted_proxy_cidrs=trusted_proxy_cidrs or [],
        _env_file=None,
    )
    app = create_app(settings)
    if rate_limiter is not None:
        app.state.login_rate_limiter.close()
        app.state.login_rate_limiter = rate_limiter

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
    return app, session_factory


@pytest.fixture
def auth_app() -> Generator[tuple[FastAPI, sessionmaker[Session], FakeLuaRedis], None, None]:
    fake_redis = FakeLuaRedis()
    limiter = LoginRateLimiter(
        redis_client=fake_redis,
        hmac_secret=TEST_SECRET,
        window_seconds=300,
        ip_max_attempts=20,
        account_ip_max_failures=5,
        account_window_seconds=900,
        account_delay_threshold=10,
        account_delay_base_seconds=1.0,
        account_delay_max_seconds=4.0,
        fail_closed=False,
    )
    app, session_factory = _build_sqlite_app(rate_limiter=limiter)
    try:
        yield app, session_factory, fake_redis
    finally:
        app.state.db_engine.dispose()


def _seed_user(
    session_factory: sessionmaker[Session],
    *,
    email: str = "analyst@example.com",
    password: str = VALID_PASSWORD,
    is_active: bool = True,
) -> User:
    with session_factory() as db:
        user = User(
            email=email,
            display_name="Security Analyst",
            password_hash=hash_password(password),
            is_active=is_active,
        )
        db.add(user)
        db.commit()
        db.refresh(user)
        return user


def _login_client(client: TestClient, email: str) -> str:
    resp = client.post(
        "/api/v1/auth/login",
        json={"email": email, "password": VALID_PASSWORD},
        headers={"Origin": TRUSTED_ORIGIN},
    )
    assert resp.status_code == 200
    csrf = resp.cookies.get("sentinelx_csrf")
    assert csrf is not None
    return csrf


def test_logout_revokes_session_clears_cookies_and_rejects_reuse_and_repeat(
    capsys: pytest.CaptureFixture[str],
    auth_app: tuple[FastAPI, sessionmaker[Session], FakeLuaRedis],
) -> None:
    app, session_factory, _ = auth_app
    user = _seed_user(session_factory, email="logout@example.com")
    client = TestClient(app)
    csrf = _login_client(client, "logout@example.com")
    raw_jwt = client.cookies.get("sentinelx_session")
    assert raw_jwt is not None

    capsys.readouterr()
    logout_resp = client.post(
        "/api/v1/auth/logout",
        headers={"Origin": TRUSTED_ORIGIN, "X-CSRF-Token": csrf},
    )
    assert logout_resp.status_code == 200
    assert logout_resp.json() == {"detail": "Logged out"}

    set_cookies = logout_resp.headers.get_list("set-cookie")
    session_clr = next(h for h in set_cookies if h.startswith("sentinelx_session="))
    csrf_clr = next(h for h in set_cookies if h.startswith("sentinelx_csrf="))
    assert "Max-Age=0" in session_clr
    assert "HttpOnly" in session_clr
    assert "SameSite=lax" in session_clr
    assert "Path=/" in session_clr
    assert "Max-Age=0" in csrf_clr
    assert "HttpOnly" not in csrf_clr
    assert "SameSite=lax" in csrf_clr
    assert "Path=/" in csrf_clr

    client.cookies.set("sentinelx_session", raw_jwt)
    assert client.get("/api/v1/auth/me").status_code == 401
    repeat_resp = client.post(
        "/api/v1/auth/logout",
        headers={"Origin": TRUSTED_ORIGIN, "X-CSRF-Token": csrf},
    )
    assert repeat_resp.status_code == 401

    with session_factory() as db:
        sessions = list(db.scalars(select(UserSession).where(UserSession.user_id == user.id)))
        assert len(sessions) == 1
        assert sessions[0].revoked_at is not None
        logout_audits = list(db.scalars(select(AuditLog).where(AuditLog.action == "auth.logout")))
        assert len(logout_audits) == 1
        assert logout_audits[0].outcome == AuditOutcome.SUCCESS
        assert logout_audits[0].actor_user_id == user.id

    err_log = capsys.readouterr().err
    assert "auth.logout outcome=success" in err_log
    assert raw_jwt not in err_log
    assert VALID_PASSWORD not in err_log


def test_production_logout_cookie_clearing_preserves_secure_flag() -> None:
    fake_redis = FakeLuaRedis()
    limiter = LoginRateLimiter(redis_client=fake_redis, hmac_secret=TEST_SECRET)
    app, session_factory = _build_sqlite_app(
        app_env="production",
        cors_origins=["https://app.sentinelx.example"],
        cookie_secure=True,
        redis_url="rediss://cache.sentinelx.example:6380/0",
        rate_limiter=limiter,
    )
    try:
        _seed_user(session_factory, email="prod-logout@example.com")
        client = TestClient(app, base_url="https://testserver")
        login_resp = client.post(
            "/api/v1/auth/login",
            json={"email": "prod-logout@example.com", "password": VALID_PASSWORD},
            headers={"Origin": "https://app.sentinelx.example"},
        )
        assert login_resp.status_code == 200
        csrf = login_resp.cookies.get("sentinelx_csrf")
        assert csrf is not None

        logout_resp = client.post(
            "/api/v1/auth/logout",
            headers={"Origin": "https://app.sentinelx.example", "X-CSRF-Token": csrf},
        )
        assert logout_resp.status_code == 200
        for header in logout_resp.headers.get_list("set-cookie"):
            assert "Secure" in header
            assert "Max-Age=0" in header
    finally:
        app.state.db_engine.dispose()


def test_logout_and_revoke_all_enforce_csrf_and_origin(
    auth_app: tuple[FastAPI, sessionmaker[Session], FakeLuaRedis],
) -> None:
    app, session_factory, _ = auth_app
    _seed_user(session_factory, email="csrf-logout@example.com")
    client = TestClient(app)
    csrf = _login_client(client, "csrf-logout@example.com")

    for endpoint in ("/api/v1/auth/logout", "/api/v1/auth/sessions/revoke-all"):
        assert client.post(endpoint, headers={"X-CSRF-Token": csrf}).status_code == 403
        assert (
            client.post(
                endpoint,
                headers={"Origin": "https://evil.example", "X-CSRF-Token": csrf},
            ).status_code
            == 403
        )
        assert client.post(endpoint, headers={"Origin": TRUSTED_ORIGIN}).status_code == 403
        assert (
            client.post(
                endpoint,
                headers={"Origin": TRUSTED_ORIGIN, "X-CSRF-Token": "wrong-csrf"},
            ).status_code
            == 403
        )

    assert client.get("/api/v1/auth/me").status_code == 200


def test_revoke_all_sessions_isolates_other_users(
    auth_app: tuple[FastAPI, sessionmaker[Session], FakeLuaRedis],
) -> None:
    app, session_factory, _ = auth_app
    user_a = _seed_user(session_factory, email="user-a@example.com")
    user_b = _seed_user(session_factory, email="user-b@example.com")

    client_a1 = TestClient(app)
    client_a2 = TestClient(app)
    client_a3 = TestClient(app)
    client_b = TestClient(app)

    csrf_a1 = _login_client(client_a1, "user-a@example.com")
    _login_client(client_a2, "user-a@example.com")
    _login_client(client_a3, "user-a@example.com")
    _login_client(client_b, "user-b@example.com")

    raw_a1 = client_a1.cookies.get("sentinelx_session")
    assert raw_a1 is not None

    resp = client_a1.post(
        "/api/v1/auth/sessions/revoke-all",
        headers={"Origin": TRUSTED_ORIGIN, "X-CSRF-Token": csrf_a1},
    )
    assert resp.status_code == 200
    assert resp.json() == {"revoked_count": 3}
    assert any("Max-Age=0" in h for h in resp.headers.get_list("set-cookie"))

    client_a1.cookies.set("sentinelx_session", raw_a1)
    assert client_a1.get("/api/v1/auth/me").status_code == 401
    assert client_a2.get("/api/v1/auth/me").status_code == 401
    assert client_a3.get("/api/v1/auth/me").status_code == 401

    me_b = client_b.get("/api/v1/auth/me")
    assert me_b.status_code == 200
    assert me_b.json()["id"] == str(user_b.id)

    with session_factory() as db:
        audits = list(
            db.scalars(select(AuditLog).where(AuditLog.action == "auth.sessions_revoked_all"))
        )
        assert len(audits) == 1
        assert audits[0].actor_user_id == user_a.id
        assert audits[0].details == {"revoked_count": 3}


def test_logout_db_failure_does_not_clear_cookies(
    auth_app: tuple[FastAPI, sessionmaker[Session], FakeLuaRedis],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    app, session_factory, _ = auth_app
    _seed_user(session_factory, email="dberr@example.com")
    client = TestClient(app)
    csrf = _login_client(client, "dberr@example.com")

    def _boom(*_args: object, **_kwargs: object) -> bool:
        raise SQLAlchemyError("simulated revocation error")

    monkeypatch.setattr("sentinelx_api.services.auth.UserSessionRepository.revoke_session", _boom)
    resp = client.post(
        "/api/v1/auth/logout",
        headers={"Origin": TRUSTED_ORIGIN, "X-CSRF-Token": csrf},
    )
    assert resp.status_code == 503
    assert resp.headers.get_list("set-cookie") == []


def test_rate_limiting_nonblocking_cooldown_progression_non_enumeration_and_reset(
    capsys: pytest.CaptureFixture[str],
    auth_app: tuple[FastAPI, sessionmaker[Session], FakeLuaRedis],
) -> None:
    app, session_factory, fake_redis = auth_app
    _seed_user(session_factory, email="alice@example.com")
    _seed_user(session_factory, email="inactive@example.com", is_active=False)

    limiter = LoginRateLimiter(
        redis_client=fake_redis,
        hmac_secret=TEST_SECRET,
        window_seconds=300,
        ip_max_attempts=12,
        account_ip_max_failures=3,
        account_window_seconds=900,
        account_delay_threshold=4,
        account_delay_base_seconds=1.0,
        account_delay_max_seconds=4.0,
        fail_closed=False,
    )
    app.state.login_rate_limiter = limiter
    app.state.settings.trusted_proxy_cidrs = ["10.0.0.0/8"]

    proxy_client = TestClient(app, client=("10.0.0.10", 50000))

    # 1. Attacker at 192.0.2.10 fails 3 times against alice@example.com -> 4th hits ip_account 429.
    for _ in range(3):
        r = proxy_client.post(
            "/api/v1/auth/login",
            json={"email": "alice@example.com", "password": "WrongPassword!999"},
            headers={"Origin": TRUSTED_ORIGIN, "X-Forwarded-For": "192.0.2.10"},
        )
        assert r.status_code == 401

    blocked_ip_acct = proxy_client.post(
        "/api/v1/auth/login",
        json={"email": "alice@example.com", "password": VALID_PASSWORD},
        headers={"Origin": TRUSTED_ORIGIN, "X-Forwarded-For": "192.0.2.10"},
    )
    assert blocked_ip_acct.status_code == 429
    assert int(blocked_ip_acct.headers["retry-after"]) >= 1

    # 2. Legitimate user from 192.0.2.20 is NOT locked out yet (account failures = 3 < 4).
    ok_other_ip = proxy_client.post(
        "/api/v1/auth/login",
        json={"email": "alice@example.com", "password": VALID_PASSWORD},
        headers={"Origin": TRUSTED_ORIGIN, "X-Forwarded-For": "192.0.2.20"},
    )
    assert ok_other_ip.status_code == 200

    # 3. 4th failure from another IP reaches account_delay_threshold=4 and sets 1s cooldown.
    r4 = proxy_client.post(
        "/api/v1/auth/login",
        json={"email": "alice@example.com", "password": "WrongPassword!999"},
        headers={"Origin": TRUSTED_ORIGIN, "X-Forwarded-For": "192.0.2.30"},
    )
    assert r4.status_code == 401

    # Immediate attempt must NOT sleep or tie up worker threads; returns 429 + Retry-After: 1.
    started = time.monotonic()
    cd_blocked_1 = proxy_client.post(
        "/api/v1/auth/login",
        json={"email": "alice@example.com", "password": VALID_PASSWORD},
        headers={"Origin": TRUSTED_ORIGIN, "X-Forwarded-For": "192.0.2.40"},
    )
    elapsed = time.monotonic() - started
    assert elapsed < 0.5
    assert cd_blocked_1.status_code == 429
    assert cd_blocked_1.headers["retry-after"] == "1"
    assert cd_blocked_1.json() == blocked_ip_acct.json()

    # After 1.05s cooldown expires, a wrong password proceeds to 401 and escalates cooldown to 2s.
    fake_redis.advance_time(1.05)
    r5 = proxy_client.post(
        "/api/v1/auth/login",
        json={"email": "alice@example.com", "password": "WrongPassword!999"},
        headers={"Origin": TRUSTED_ORIGIN, "X-Forwarded-For": "192.0.2.31"},
    )
    assert r5.status_code == 401

    cd_blocked_2 = proxy_client.post(
        "/api/v1/auth/login",
        json={"email": "alice@example.com", "password": VALID_PASSWORD},
        headers={"Origin": TRUSTED_ORIGIN, "X-Forwarded-For": "192.0.2.40"},
    )
    assert cd_blocked_2.status_code == 429
    assert cd_blocked_2.headers["retry-after"] == "2"

    # Wait for 2s cooldown expiry; legitimate user logs in and clears cooldown atomically.
    fake_redis.advance_time(2.05)
    ok_after_expiry = proxy_client.post(
        "/api/v1/auth/login",
        json={"email": "alice@example.com", "password": VALID_PASSWORD},
        headers={"Origin": TRUSTED_ORIGIN, "X-Forwarded-For": "192.0.2.40"},
    )
    assert ok_after_expiry.status_code == 200

    # Immediate follow-up legitimate login succeeds without self-inflicted 429 cooldown.
    ok_immediate_followup = proxy_client.post(
        "/api/v1/auth/login",
        json={"email": "alice@example.com", "password": VALID_PASSWORD},
        headers={"Origin": TRUSTED_ORIGIN, "X-Forwarded-For": "192.0.2.41"},
    )
    assert ok_immediate_followup.status_code == 200

    # Account-wide failure counter (acct_key) remains retained at 5 until window expiry.
    acct_bucket = limiter._derive_key("acct", "alice@example.com")
    assert fake_redis.counts[acct_bucket] == 5

    # Concurrent attempts immediately after cooldown expiry (e.g. during another attempt or after
    # a subsequent failure) cannot bypass single-slot claiming.
    r_fail_again = proxy_client.post(
        "/api/v1/auth/login",
        json={"email": "alice@example.com", "password": "WrongPassword!999"},
        headers={"Origin": TRUSTED_ORIGIN, "X-Forwarded-For": "192.0.2.32"},
    )
    assert r_fail_again.status_code == 401
    assert fake_redis.counts[acct_bucket] == 6

    fake_redis.advance_time(4.05)
    barrier = threading.Barrier(6)

    def _burst_check(idx: int) -> str:
        barrier.wait(timeout=3.0)
        try:
            limiter.check_login_attempt(
                client_ip=f"192.0.2.{41 + idx}",
                account_identifier="alice@example.com",
            )
            return "allowed"
        except RateLimitExceededError as exc:
            return exc.scope

    with ThreadPoolExecutor(max_workers=6) as pool:
        burst_outcomes = list(pool.map(_burst_check, range(6)))

    assert burst_outcomes.count("allowed") == 1
    assert burst_outcomes.count("account_cooldown") == 5

    # 4. Non-enumeration: inactive and nonexistent emails get identical cooldown & 429s.
    fake_redis.advance_time(2.05)
    for target_email in ("inactive@example.com", "nonexistent@example.com"):
        for idx in range(4):
            ip = f"198.51.100.{10 + idx}"
            resp = proxy_client.post(
                "/api/v1/auth/login",
                json={"email": target_email, "password": "WrongPassword!999"},
                headers={"Origin": TRUSTED_ORIGIN, "X-Forwarded-For": ip},
            )
            assert resp.status_code == 401
            assert resp.json() == {"detail": "Invalid email or password"}

        cd_resp = proxy_client.post(
            "/api/v1/auth/login",
            json={"email": target_email, "password": "WrongPassword!999"},
            headers={"Origin": TRUSTED_ORIGIN, "X-Forwarded-For": "198.51.100.99"},
        )
        assert cd_resp.status_code == 429
        assert cd_resp.headers["retry-after"] == "1"
        assert cd_resp.json() == cd_blocked_1.json()

    # 5. Successful login resets the caller's (IP, account) failure counter.
    fake_redis.advance_time(10.0)
    for _ in range(2):
        assert (
            proxy_client.post(
                "/api/v1/auth/login",
                json={"email": "alice@example.com", "password": "WrongPassword!999"},
                headers={"Origin": TRUSTED_ORIGIN, "X-Forwarded-For": "192.0.2.50"},
            ).status_code
            == 401
        )
        fake_redis.advance_time(5.0)
    assert (
        proxy_client.post(
            "/api/v1/auth/login",
            json={"email": "alice@example.com", "password": VALID_PASSWORD},
            headers={"Origin": TRUSTED_ORIGIN, "X-Forwarded-For": "192.0.2.50"},
        ).status_code
        == 200
    )
    fake_redis.advance_time(5.0)
    for _ in range(2):
        assert (
            proxy_client.post(
                "/api/v1/auth/login",
                json={"email": "alice@example.com", "password": "WrongPassword!999"},
                headers={"Origin": TRUSTED_ORIGIN, "X-Forwarded-For": "192.0.2.50"},
            ).status_code
            == 401
        )
        fake_redis.advance_time(5.0)

    # 6. Per-IP cap across distinct/unknown emails blocks with identical 429.
    for i in range(12):
        resp = proxy_client.post(
            "/api/v1/auth/login",
            json={"email": f"unknown-{i}@example.com", "password": "WrongPassword!999"},
            headers={"Origin": TRUSTED_ORIGIN, "X-Forwarded-For": "192.0.2.60"},
        )
        assert resp.status_code == 401
    ip_blocked = proxy_client.post(
        "/api/v1/auth/login",
        json={"email": "unknown-final@example.com", "password": "WrongPassword!999"},
        headers={"Origin": TRUSTED_ORIGIN, "X-Forwarded-For": "192.0.2.60"},
    )
    assert ip_blocked.status_code == 429
    assert ip_blocked.json() == blocked_ip_acct.json()

    for key in fake_redis.counts:
        assert key.startswith("sentinelx:rl:login:")
        assert "alice@example.com" not in key
        assert "192.0.2." not in key

    with session_factory() as db:
        rl_audits = list(db.scalars(select(AuditLog).where(AuditLog.action == "auth.rate_limited")))
        assert len(rl_audits) >= 3
        scopes = {a.details["scope"] for a in rl_audits}
        assert {"ip_account", "account_cooldown", "ip"}.issubset(scopes)

    err_log = capsys.readouterr().err
    assert "alice@example.com" not in err_log
    assert "inactive@example.com" not in err_log
    assert VALID_PASSWORD not in err_log
    assert TEST_SECRET not in err_log


def test_extract_client_ip_trusted_proxy_cidrs_and_http_spoofing() -> None:
    def _make_req(peer: str | None, xff: list[str] | None = None) -> Request:
        headers: list[tuple[bytes, bytes]] = []
        if xff is not None:
            for item in xff:
                headers.append((b"x-forwarded-for", item.encode("latin-1")))
        scope = {
            "type": "http",
            "headers": headers,
            "client": (peer, 12345) if peer is not None else None,
        }
        return Request(scope)

    # Empty trusted CIDRs: X-Forwarded-For is always ignored.
    assert (
        extract_client_ip(_make_req("10.0.0.2", ["203.0.113.9"]), trusted_proxies=()) == "10.0.0.2"
    )

    # Untrusted direct caller cannot spoof X-Forwarded-For.
    trusted = parse_trusted_proxy_networks(["10.0.0.0/8", "fd00::/8"])
    assert (
        extract_client_ip(_make_req("198.51.100.4", ["203.0.113.9"]), trusted_proxies=trusted)
        == "198.51.100.4"
    )

    # Single trusted proxy (IPv4) extracts client IP.
    assert (
        extract_client_ip(_make_req("10.0.0.2", ["203.0.113.9"]), trusted_proxies=trusted)
        == "203.0.113.9"
    )

    # Spoofed leftmost prefix behind trusted proxy is ignored when walking right-to-left.
    assert (
        extract_client_ip(
            _make_req("10.0.0.2", ["1.2.3.4, 203.0.113.9"]),
            trusted_proxies=trusted,
        )
        == "203.0.113.9"
    )

    # Multi-proxy IPv4 + IPv6 chain skips trusted proxies and canonicalizes IPv6 client IP.
    assert (
        extract_client_ip(
            _make_req("fd00::1", ["1.1.1.1, 2001:0db8::0005, 10.0.0.9, fd00::2"]),
            trusted_proxies=trusted,
        )
        == "2001:db8::5"
    )

    # Multiple X-Forwarded-For headers handled right-to-left.
    assert (
        extract_client_ip(
            _make_req("10.0.0.1", ["1.1.1.1", "203.0.113.8, 10.0.0.5"]),
            trusted_proxies=trusted,
        )
        == "203.0.113.8"
    )

    # Malformed trailing hop falls back to peer IP safely (never falls back to attacker prefix).
    assert (
        extract_client_ip(
            _make_req("10.0.0.2", ["203.0.113.9, not-an-ip"]),
            trusted_proxies=trusted,
        )
        == "10.0.0.2"
    )
    assert (
        extract_client_ip(
            _make_req("10.0.0.2", ["203.0.113.9:443"]),
            trusted_proxies=trusted,
        )
        == "10.0.0.2"
    )
    assert (
        extract_client_ip(
            _make_req("10.0.0.2", ["203.0.113.9, "]),
            trusted_proxies=trusted,
        )
        == "10.0.0.2"
    )

    # Malformed attacker prefix before valid trusted-proxy-appended client IP resolves client IP.
    assert (
        extract_client_ip(
            _make_req("10.0.0.2", ["not-an-ip, 203.0.113.9"]),
            trusted_proxies=trusted,
        )
        == "203.0.113.9"
    )

    # All hops trusted falls back cleanly to peer IP; missing client host returns "unknown".
    assert (
        extract_client_ip(
            _make_req("10.0.0.2", ["10.0.0.3, fd00::2"]),
            trusted_proxies=trusted,
        )
        == "10.0.0.2"
    )
    assert extract_client_ip(_make_req(None, ["203.0.113.9"]), trusted_proxies=trusted) == "unknown"


def test_multi_worker_shared_redis_and_untrusted_xff_spoof_protection() -> None:
    shared_redis = FakeLuaRedis()
    limiter_1 = LoginRateLimiter(
        redis_client=shared_redis,
        hmac_secret=TEST_SECRET,
        ip_max_attempts=10,
        account_ip_max_failures=2,
    )
    limiter_2 = LoginRateLimiter(
        redis_client=shared_redis,
        hmac_secret=TEST_SECRET,
        ip_max_attempts=10,
        account_ip_max_failures=2,
    )
    app_1, sf = _build_sqlite_app(
        rate_limiter=limiter_1,
        trusted_proxy_cidrs=["10.0.0.0/8"],
    )
    settings_2 = Settings(
        app_env="test",
        auth_secret_key=TEST_SECRET,
        cors_origins=[TRUSTED_ORIGIN],
        trusted_proxy_cidrs=["10.0.0.0/8"],
        _env_file=None,
    )
    app_2 = create_app(settings_2)
    app_2.state.db_engine.dispose()
    app_2.state.db_engine = app_1.state.db_engine
    app_2.state.session_factory = sf
    app_2.state.login_rate_limiter.close()
    app_2.state.login_rate_limiter = limiter_2

    try:
        _seed_user(sf, email="worker@example.com")
        # Direct untrusted peer (198.51.100.50 not in 10.0.0.0/8) cannot spoof XFF.
        c1 = TestClient(app_1, client=("198.51.100.50", 50000))
        c2 = TestClient(app_2, client=("198.51.100.50", 50001))

        assert (
            c1.post(
                "/api/v1/auth/login",
                json={"email": "worker@example.com", "password": "WrongPassword!999"},
                headers={"Origin": TRUSTED_ORIGIN, "X-Forwarded-For": "203.0.113.1"},
            ).status_code
            == 401
        )
        assert (
            c2.post(
                "/api/v1/auth/login",
                json={"email": "worker@example.com", "password": "WrongPassword!999"},
                headers={"Origin": TRUSTED_ORIGIN, "X-Forwarded-For": "203.0.113.2"},
            ).status_code
            == 401
        )
        assert (
            c1.post(
                "/api/v1/auth/login",
                json={"email": "worker@example.com", "password": VALID_PASSWORD},
                headers={"Origin": TRUSTED_ORIGIN, "X-Forwarded-For": "203.0.113.3"},
            ).status_code
            == 429
        )

        # Trusted proxy forwarding a distinct client IP (203.0.113.77) still authenticates.
        trusted_c = TestClient(app_1, client=("10.0.0.5", 50002))
        assert (
            trusted_c.post(
                "/api/v1/auth/login",
                json={"email": "worker@example.com", "password": VALID_PASSWORD},
                headers={"Origin": TRUSTED_ORIGIN, "X-Forwarded-For": "203.0.113.77"},
            ).status_code
            == 200
        )
    finally:
        app_1.state.db_engine.dispose()


def test_post_commit_redis_failure_during_record_success_still_succeeds(
    capsys: pytest.CaptureFixture[str],
) -> None:
    redis_double = RecordSuccessFailingRedis()
    limiter = LoginRateLimiter(
        redis_client=redis_double,
        hmac_secret=TEST_SECRET,
        fail_closed=True,
    )
    app, session_factory = _build_sqlite_app(
        app_env="production",
        cors_origins=["https://app.sentinelx.example"],
        cookie_secure=True,
        redis_url="rediss://cache.sentinelx.example:6380/0",
        rate_limiter=limiter,
    )
    try:
        user = _seed_user(session_factory, email="postcommit@example.com")
        client = TestClient(app, base_url="https://testserver")
        capsys.readouterr()

        resp = client.post(
            "/api/v1/auth/login",
            json={"email": "postcommit@example.com", "password": VALID_PASSWORD},
            headers={"Origin": "https://app.sentinelx.example"},
        )
        assert resp.status_code == 200
        assert resp.cookies.get("sentinelx_session") is not None
        assert resp.cookies.get("sentinelx_csrf") is not None

        with session_factory() as db:
            sessions = list(db.scalars(select(UserSession).where(UserSession.user_id == user.id)))
            assert len(sessions) == 1
            audits = list(
                db.scalars(
                    select(AuditLog).where(
                        AuditLog.actor_user_id == user.id,
                        AuditLog.action == "auth.login",
                    )
                )
            )
            assert len(audits) == 1
            assert audits[0].outcome == AuditOutcome.SUCCESS

        err_log = capsys.readouterr().err
        assert "rate_limit.redis_unavailable policy=fail_open error_type=ConnectionError" in err_log
        assert "redis://user:secret" not in err_log
        assert "postcommit@example.com" not in err_log
        assert TEST_SECRET not in err_log
    finally:
        app.state.db_engine.dispose()


def test_redis_outage_and_production_config_validation(
    capsys: pytest.CaptureFixture[str],
) -> None:
    open_limiter = LoginRateLimiter(
        redis_client=FailingRedis(),
        hmac_secret=TEST_SECRET,
        fail_closed=False,
    )
    app_open, sf_open = _build_sqlite_app(rate_limiter=open_limiter)
    try:
        _seed_user(sf_open, email="open@example.com")
        client = TestClient(app_open)
        resp = client.post(
            "/api/v1/auth/login",
            json={"email": "open@example.com", "password": VALID_PASSWORD},
            headers={"Origin": TRUSTED_ORIGIN},
        )
        assert resp.status_code == 200
        err_output = capsys.readouterr().err
        assert "rate_limit.redis_unavailable policy=fail_open" in err_output
        assert "redis://user:secret" not in err_output
    finally:
        app_open.state.db_engine.dispose()

    closed_limiter = LoginRateLimiter(
        redis_client=FailingRedis(),
        hmac_secret=TEST_SECRET,
        fail_closed=True,
    )
    app_closed, sf_closed = _build_sqlite_app(rate_limiter=closed_limiter)
    try:
        _seed_user(sf_closed, email="closed@example.com")
        client = TestClient(app_closed)
        resp = client.post(
            "/api/v1/auth/login",
            json={"email": "closed@example.com", "password": VALID_PASSWORD},
            headers={"Origin": TRUSTED_ORIGIN},
        )
        assert resp.status_code == 503
        assert resp.json() == {"detail": "Authentication service unavailable"}
        assert "redis://" not in resp.text
    finally:
        app_closed.state.db_engine.dispose()

    # Staging/production + rate_limit_enabled=True requires explicit Redis & fail-closed,
    # even when redis_required=False.
    for env in ("staging", "production"):
        with pytest.raises(ValidationError):
            Settings(
                app_env=env,  # type: ignore[arg-type]
                auth_secret_key=TEST_SECRET,
                database_url="postgresql+psycopg://u:p@db:5432/sentinelx",
                rate_limit_enabled=True,
                redis_required=False,
                redis_url=None,
                _env_file=None,
            )
        with pytest.raises(ValidationError):
            Settings(
                app_env=env,  # type: ignore[arg-type]
                auth_secret_key=TEST_SECRET,
                database_url="postgresql+psycopg://u:p@db:5432/sentinelx",
                rate_limit_enabled=True,
                redis_url="redis://localhost:6379/0",
                _env_file=None,
            )
        with pytest.raises(ValidationError):
            Settings(
                app_env=env,  # type: ignore[arg-type]
                auth_secret_key=TEST_SECRET,
                database_url="postgresql+psycopg://u:p@db:5432/sentinelx",
                rate_limit_enabled=True,
                redis_url="rediss://cache:6380/0",
                rate_limit_fail_closed=False,
                _env_file=None,
            )

        valid_prod = Settings(
            app_env=env,  # type: ignore[arg-type]
            auth_secret_key=TEST_SECRET,
            database_url="postgresql+psycopg://u:p@db:5432/sentinelx",
            rate_limit_enabled=True,
            redis_required=False,
            redis_url="rediss://cache:6380/0",
            _env_file=None,
        )
        assert valid_prod.rate_limit_fail_closed is True

        # Disabled rate limiting + redis_required=False never substitutes dev Redis URL.
        no_redis_prod = Settings(
            app_env=env,  # type: ignore[arg-type]
            auth_secret_key=TEST_SECRET,
            database_url="postgresql+psycopg://u:p@db:5432/sentinelx",
            rate_limit_enabled=False,
            redis_required=False,
            redis_url=None,
            _env_file=None,
        )
        assert no_redis_prod.redis_url is None

    # Development/test preserve convenient defaults.
    dev_settings = Settings(app_env="development", auth_secret_key=TEST_SECRET, _env_file=None)
    assert dev_settings.resolved_redis_url() == "redis://localhost:6379/0"
    assert dev_settings.rate_limit_fail_closed is False

    # TRUSTED_PROXY_CIDRS validation + removal of TRUST_PROXY_HEADERS.
    parsed_cfg = Settings(
        app_env="test",
        trusted_proxy_cidrs="10.0.0.0/8, fd00::/8",  # type: ignore[arg-type]
        _env_file=None,
    )
    assert parsed_cfg.trusted_proxy_cidrs == ["10.0.0.0/8", "fd00::/8"]
    empty_cfg = Settings(app_env="test", trusted_proxy_cidrs="", _env_file=None)  # type: ignore[arg-type]
    assert empty_cfg.trusted_proxy_cidrs == []

    for bad_cidr in ("not-a-cidr", "192.168.1.5/24", "0.0.0.0/0", "::/0"):
        with pytest.raises(ValidationError):
            Settings(app_env="test", trusted_proxy_cidrs=[bad_cidr], _env_file=None)

    with pytest.raises(ValidationError):
        Settings(app_env="test", trust_proxy_headers=True, _env_file=None)

    # REDIS_URL URL parsing rejects missing hostnames, malformed URLs, bad ports, and whitespace.
    for bad_redis in (
        "",
        "   ",
        "redis://",
        "rediss://:secret@",
        "redis://cache.internal:notaport/0",
        "redis://[invalid-ipv6/0",
        "redis://cache.internal:6379/0 extra",
        "http://cache.internal:6379/0",
    ):
        with pytest.raises(ValidationError):
            Settings(
                app_env="production",
                auth_secret_key=TEST_SECRET,
                database_url="postgresql+psycopg://u:p@db:5432/sentinelx",
                redis_url=bad_redis,
                _env_file=None,
            )

    for good_redis in (
        "redis://cache.internal:6379/0",
        "rediss://:pw@cache.internal:6380/2",
        "rediss://[::1]:6380/0",
    ):
        ok_cfg = Settings(
            app_env="production",
            auth_secret_key=TEST_SECRET,
            database_url="postgresql+psycopg://u:p@db:5432/sentinelx",
            redis_url=good_redis,
            _env_file=None,
        )
        assert ok_cfg.resolved_redis_url() == good_redis

    # Cached trusted proxy networks preserve immutable tuple and avoid reparsing per login.
    cached_trusted_proxy_networks.cache_clear()
    net_1 = parsed_cfg.parsed_trusted_proxy_networks()
    net_2 = parsed_cfg.parsed_trusted_proxy_networks()
    assert isinstance(net_1, tuple)
    assert net_1 is net_2
    assert cached_trusted_proxy_networks.cache_info().hits >= 1


def test_record_success_preserves_concurrent_failure_cooldown() -> None:
    fake_redis = FakeLuaRedis()
    limiter = LoginRateLimiter(
        redis_client=fake_redis,
        hmac_secret=TEST_SECRET,
        window_seconds=300,
        ip_max_attempts=50,
        account_ip_max_failures=5,
        account_window_seconds=900,
        account_delay_threshold=3,
        account_delay_base_seconds=1.0,
        account_delay_max_seconds=4.0,
    )
    acct = "race@example.com"

    # Reach threshold from IP A and let initial cooldown expire.
    for _ in range(3):
        limiter.record_failed_attempt(client_ip="192.0.2.10", account_identifier=acct)
    fake_redis.advance_time(1.1)

    # Legitimate login from IP B passes check_login_attempt and claims cooldown token.
    check_res = limiter.check_login_attempt(client_ip="192.0.2.20", account_identifier=acct)
    assert check_res.cooldown_claim_token is not None

    # Concurrent failure from IP C overwrites acct_cd_key with a failure-owned cooldown.
    limiter.record_failed_attempt(client_ip="192.0.2.30", account_identifier=acct)

    # IP B commits and runs record_success; IP B's ip_acct is cleaned, but IP C's newer failure
    # cooldown and acct_key MUST remain intact.
    limiter.record_success(
        client_ip="192.0.2.20",
        account_identifier=acct,
        cooldown_claim_token=check_res.cooldown_claim_token,
    )
    with pytest.raises(RateLimitExceededError) as exc_info:
        limiter.check_login_attempt(client_ip="192.0.2.40", account_identifier=acct)
    assert exc_info.value.scope == "account_cooldown"

    # Similarly, if a pre-auth check saw no cooldown (token=None) and a concurrent failure set
    # one afterwards, record_success must preserve it.
    limiter.record_success(
        client_ip="192.0.2.20",
        account_identifier=acct,
        cooldown_claim_token=None,
    )
    with pytest.raises(RateLimitExceededError) as exc_info_2:
        limiter.check_login_attempt(client_ip="192.0.2.41", account_identifier=acct)
    assert exc_info_2.value.scope == "account_cooldown"
    assert fake_redis.counts[limiter._derive_key("acct", acct)] == 4


def test_domain_separated_hmac_key_derivation() -> None:
    derived_1 = derive_rate_limit_hmac_key(TEST_SECRET)
    derived_2 = derive_rate_limit_hmac_key(TEST_SECRET)
    assert derived_1 == derived_2
    assert len(derived_1) == 32
    assert derived_1 != TEST_SECRET.encode("utf-8")
    assert derived_1 != derive_rate_limit_hmac_key(TEST_SECRET, purpose=b"sentinelx:other_v1")
    assert derived_1 != derive_rate_limit_hmac_key("Z" * 32)

    limiter = LoginRateLimiter(redis_client=None, hmac_secret=TEST_SECRET)
    expected_bucket = (
        "sentinelx:rl:login:ip:"
        + hmac.new(derived_1, b"ip:203.0.113.5", hashlib.sha256).hexdigest()
    )
    raw_secret_bucket = (
        "sentinelx:rl:login:ip:"
        + hmac.new(TEST_SECRET.encode("utf-8"), b"ip:203.0.113.5", hashlib.sha256).hexdigest()
    )
    actual_bucket = limiter._derive_key("ip", "203.0.113.5")
    assert actual_bucket == expected_bucket
    assert actual_bucket != raw_secret_bucket
    assert RATE_LIMIT_KEY_PURPOSE == b"sentinelx:rate_limit_key_v1"


def test_postgres_and_redis_logout_concurrency_and_rate_limit() -> None:
    """Exercise concurrent logout on PostgreSQL 16 and atomic cooldown Lua scripts on Redis 7."""
    settings_1 = Settings(
        app_env="development",
        cors_origins=[TRUSTED_ORIGIN],
        rate_limit_login_ip_max=50,
        rate_limit_login_account_ip_max=10,
        rate_limit_account_delay_threshold=3,
        rate_limit_account_delay_base_seconds=0.15,
        rate_limit_account_delay_max_seconds=0.30,
    )
    settings_2 = Settings(
        app_env="development",
        cors_origins=[TRUSTED_ORIGIN],
        rate_limit_login_ip_max=50,
        rate_limit_login_account_ip_max=10,
        rate_limit_account_delay_threshold=3,
        rate_limit_account_delay_base_seconds=0.15,
        rate_limit_account_delay_max_seconds=0.30,
    )
    app_1 = create_app(settings_1)
    app_2 = create_app(settings_2)

    redis_probe: Redis[str] | None = None
    try:
        with app_1.state.db_engine.connect() as conn:
            conn.execute(text("SELECT 1"))
        redis_probe = Redis.from_url(
            settings_1.resolved_redis_url(),
            socket_timeout=1.0,
            socket_connect_timeout=1.0,
            decode_responses=True,
        )
        redis_probe.ping()
    except (SQLAlchemyError, RedisError, OSError):
        app_1.state.db_engine.dispose()
        app_2.state.db_engine.dispose()
        app_1.state.login_rate_limiter.close()
        app_2.state.login_rate_limiter.close()
        if redis_probe is not None:
            redis_probe.close()
        pytest.skip("PostgreSQL and Redis dev services are not reachable in this environment")

    test_email = f"pg-redis-{uuid.uuid4()}@example.com"
    user_id: uuid.UUID | None = None
    try:
        user = _seed_user(app_1.state.session_factory, email=test_email)
        user_id = user.id

        # 1. Concurrent POST /auth/logout threads against PostgreSQL 16.
        now = datetime.now(UTC)
        sid = uuid.uuid4()
        raw_jwt, claims = create_session_token(
            user_id=user.id,
            session_id=sid,
            secret_key=settings_1.resolved_auth_secret(),
            ttl_minutes=30,
            now=now,
        )
        with app_1.state.session_factory() as db:
            from sentinelx_api.repositories import UserSessionRepository

            UserSessionRepository.create_session(
                db,
                session_id=sid,
                user_id=user.id,
                token_digest=hash_token(raw_jwt),
                expires_at=claims.expires_at,
                created_at=now,
            )
            db.commit()

        barrier = threading.Barrier(4)

        def _concurrent_logout() -> int:
            c = TestClient(app_1)
            c.cookies.set(settings_1.session_cookie_name, raw_jwt)
            barrier.wait(timeout=3.0)
            r = c.post(
                "/api/v1/auth/logout",
                headers={"Origin": TRUSTED_ORIGIN, "X-CSRF-Token": claims.csrf_token},
            )
            return r.status_code

        with ThreadPoolExecutor(max_workers=4) as pool:
            statuses = list(pool.map(lambda _i: _concurrent_logout(), range(4)))

        assert statuses.count(200) == 1
        assert statuses.count(401) == 3

        # 2. Real Redis 7 coordination across two app instances: trigger cooldown -> immediate 429
        #    -> wait for TTL expiry -> concurrent burst cannot bypass single-slot claim.
        c1 = TestClient(app_1)
        c2 = TestClient(app_2)
        for idx, client_inst in enumerate((c1, c2, c1)):
            bad = client_inst.post(
                "/api/v1/auth/login",
                json={"email": test_email, "password": f"WrongPassword!{idx}999"},
                headers={"Origin": TRUSTED_ORIGIN},
            )
            assert bad.status_code == 401

        cooldown_blocked = c2.post(
            "/api/v1/auth/login",
            json={"email": test_email, "password": VALID_PASSWORD},
            headers={"Origin": TRUSTED_ORIGIN},
        )
        assert cooldown_blocked.status_code == 429
        assert int(cooldown_blocked.headers["retry-after"]) >= 1

        # Wait past the 0.15s Redis cooldown TTL and fire 4 concurrent attempts.
        time.sleep(0.22)
        login_barrier = threading.Barrier(4)

        def _concurrent_cooldown_probe(idx: int) -> int:
            client_inst = TestClient(app_1 if idx % 2 == 0 else app_2)
            login_barrier.wait(timeout=3.0)
            resp = client_inst.post(
                "/api/v1/auth/login",
                json={"email": test_email, "password": VALID_PASSWORD},
                headers={"Origin": TRUSTED_ORIGIN},
            )
            return resp.status_code

        with ThreadPoolExecutor(max_workers=4) as pool:
            cd_statuses = list(pool.map(_concurrent_cooldown_probe, range(4)))

        assert cd_statuses.count(200) == 1
        assert cd_statuses.count(429) == 3

        # Winning successful login cleared acct_cd_key on Redis 7 so an immediate follow-up
        # legitimate login succeeds without waiting, while retaining acct_key.
        immediate_ok = c1.post(
            "/api/v1/auth/login",
            json={"email": test_email, "password": VALID_PASSWORD},
            headers={"Origin": TRUSTED_ORIGIN},
        )
        assert immediate_ok.status_code == 200

        assert redis_probe is not None
        acct_key = app_1.state.login_rate_limiter._derive_key("acct", test_email)
        assert redis_probe.get(acct_key) == "3"
        rl_keys = list(redis_probe.scan_iter("sentinelx:rl:login:*"))
        assert len(rl_keys) >= 2
        assert all(test_email not in k for k in rl_keys)
    finally:
        if redis_probe is not None:
            for key in list(redis_probe.scan_iter("sentinelx:rl:login:*")):
                redis_probe.delete(key)
            redis_probe.close()
        if user_id is not None:
            with app_1.state.session_factory() as cleanup:
                cleanup.execute(text("DELETE FROM users WHERE id = :uid"), {"uid": user_id})
                cleanup.commit()
        app_1.state.login_rate_limiter.close()
        app_2.state.login_rate_limiter.close()
        app_1.state.db_engine.dispose()
        app_2.state.db_engine.dispose()
