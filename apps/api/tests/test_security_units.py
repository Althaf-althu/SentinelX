"""Focused unit tests for Milestone 3A & 3A.1 security primitives and config."""

import math
import threading
import time
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

import jwt
import pytest
from pydantic import ValidationError

from sentinelx_api.config import Settings
from sentinelx_api.security import (
    ARGON2_MEMORY_COST_KIB,
    ARGON2_PARALLELISM,
    ARGON2_TIME_COST,
    DEFAULT_ARGON2_ACQUIRE_TIMEOUT_SECONDS,
    DEFAULT_ARGON2_MAX_CONCURRENCY,
    JWT_ALGORITHM,
    JWT_AUDIENCE,
    JWT_ISSUER,
    MAX_PASSWORD_LENGTH,
    MIN_PASSWORD_LENGTH,
    PasswordHashingBusyError,
    TokenPurpose,
    TokenValidationError,
    configure_password_concurrency,
    create_invite_token,
    create_session_token,
    decode_invite_token,
    decode_session_token,
    generate_csrf_token,
    hash_password,
    hash_token,
    validate_csrf_token,
    validate_origin_or_referer,
    validate_password_policy,
    verify_dummy_password,
    verify_password,
)
from sentinelx_api.security.passwords import _LIMITER, _dummy_password_hash

TEST_SECRET = "K9mP2xQ7vL4nR8wZ1cT6yB3fH5jD0sA9"
TEST_DB_URL = "postgresql+psycopg://sentinelx:prod_secret@db.internal:5432/sentinelx"
TEST_REDIS_URL = "rediss://cache.internal:6380/0"


def test_argon2id_hashing_parameters_and_verification() -> None:
    password = "CorrectHorseBatteryStaple!99"
    hashed = hash_password(password)

    assert hashed.startswith("$argon2id$")
    assert f"m={ARGON2_MEMORY_COST_KIB},t={ARGON2_TIME_COST},p={ARGON2_PARALLELISM}" in hashed
    assert verify_password(password, hashed) is True
    assert verify_password("WrongPassword12345", hashed) is False
    assert verify_password("x" * (MAX_PASSWORD_LENGTH + 1), hashed) is False

    # Malformed or unknown hash formats must fail safely as False without raising.
    assert verify_password(password, "not-a-valid-hash") is False
    assert verify_password(password, "$bcrypt$2b$12$invalid") is False

    # Dummy hash must share the exact same Argon2id parameter profile.
    dummy_hash = _dummy_password_hash()
    assert dummy_hash.startswith("$argon2id$")
    assert f"m={ARGON2_MEMORY_COST_KIB},t={ARGON2_TIME_COST},p={ARGON2_PARALLELISM}" in dummy_hash
    verify_dummy_password("AnyInputPassword123")


def test_argon2id_bounded_concurrency_and_saturation() -> None:
    # Warm dummy hash cache before testing single-slot saturation.
    _dummy_password_hash()
    valid_hash = hash_password("ValidPassphrase!234")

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
        start = time.monotonic()
        with pytest.raises(PasswordHashingBusyError):
            hash_password("AnotherValidPass!234")
        elapsed = time.monotonic() - start
        assert elapsed < 0.5

        with pytest.raises(PasswordHashingBusyError):
            verify_password("ValidPassphrase!234", valid_hash)

        with pytest.raises(PasswordHashingBusyError):
            verify_dummy_password("AnyPassword!234")
    finally:
        release.set()
        worker.join(timeout=1.0)
        configure_password_concurrency(
            max_concurrency=DEFAULT_ARGON2_MAX_CONCURRENCY,
            acquire_timeout_seconds=DEFAULT_ARGON2_ACQUIRE_TIMEOUT_SECONDS,
        )

    # Slot must be usable again once saturation clears.
    assert verify_password("ValidPassphrase!234", valid_hash) is True


def test_password_policy_bounds() -> None:
    with pytest.raises(ValueError):
        validate_password_policy("too-short")
    with pytest.raises(ValueError):
        validate_password_policy("a" * (MAX_PASSWORD_LENGTH + 1))
    with pytest.raises(ValueError):
        validate_password_policy("valid-length-\nnewline")

    validate_password_policy("a" * MIN_PASSWORD_LENGTH)
    validate_password_policy("a" * MAX_PASSWORD_LENGTH)


def test_session_token_roundtrip_and_strict_validation() -> None:
    user_id = uuid.uuid4()
    session_id = uuid.uuid4()
    now = datetime.now(UTC)

    token, created = create_session_token(
        user_id=user_id,
        session_id=session_id,
        secret_key=TEST_SECRET,
        ttl_minutes=60,
        now=now,
    )
    decoded = decode_session_token(token, secret_key=TEST_SECRET)

    assert decoded.user_id == user_id
    assert decoded.session_id == session_id
    assert decoded.csrf_token == created.csrf_token
    assert decoded.expires_at > decoded.issued_at

    # Wrong or weak signing secrets rejected directly inside token utilities.
    with pytest.raises(TokenValidationError):
        decode_session_token(token, secret_key="D9xQ2mP7vL4nR8wZ1cT6yB3fH5jK0sA9")
    with pytest.raises(TokenValidationError):
        create_session_token(
            user_id=user_id,
            session_id=session_id,
            secret_key="too-short",
            ttl_minutes=15,
        )
    with pytest.raises(TokenValidationError):
        decode_session_token(token, secret_key="too-short")

    # Expired token rejected.
    expired_token, _ = create_session_token(
        user_id=user_id,
        session_id=session_id,
        secret_key=TEST_SECRET,
        ttl_minutes=5,
        now=now - timedelta(minutes=10),
    )
    with pytest.raises(TokenValidationError):
        decode_session_token(expired_token, secret_key=TEST_SECRET)

    base_claims = {
        "sub": str(user_id),
        "jti": str(session_id),
        "csrf": generate_csrf_token(),
        "purpose": TokenPurpose.SESSION.value,
        "iss": JWT_ISSUER,
        "aud": JWT_AUDIENCE,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(minutes=10)).timestamp()),
    }

    # Wrong issuer or audience rejected.
    bad_iss = jwt.encode(
        {**base_claims, "iss": "other-issuer"},
        TEST_SECRET,
        algorithm=JWT_ALGORITHM,
    )
    with pytest.raises(TokenValidationError):
        decode_session_token(bad_iss, secret_key=TEST_SECRET)

    bad_aud = jwt.encode(
        {**base_claims, "aud": "other-audience"},
        TEST_SECRET,
        algorithm=JWT_ALGORITHM,
    )
    with pytest.raises(TokenValidationError):
        decode_session_token(bad_aud, secret_key=TEST_SECRET)

    # Algorithm substitution (alg=none and HS512) rejected.
    alg_none = jwt.encode(base_claims, key=None, algorithm="none")
    with pytest.raises(TokenValidationError):
        decode_session_token(alg_none, secret_key=TEST_SECRET)

    alg_hs512 = jwt.encode(base_claims, TEST_SECRET, algorithm="HS512")
    with pytest.raises(TokenValidationError):
        decode_session_token(alg_hs512, secret_key=TEST_SECRET)


def test_jwt_malformed_timestamps_and_non_canonical_uuids() -> None:
    user_id = uuid.uuid4()
    session_id = uuid.uuid4()
    now = datetime.now(UTC)
    valid_exp = int((now + timedelta(minutes=15)).timestamp())

    base_claims = {
        "sub": str(user_id),
        "jti": str(session_id),
        "csrf": generate_csrf_token(),
        "purpose": TokenPurpose.SESSION.value,
        "iss": JWT_ISSUER,
        "aud": JWT_AUDIENCE,
        "iat": int(now.timestamp()),
        "exp": valid_exp,
    }

    # Boolean, non-finite, and out-of-range iat values must convert to TokenValidationError.
    for bad_iat in (True, False, math.nan, math.inf, 1e20, "1700000000"):
        token = jwt.encode({**base_claims, "iat": bad_iat}, TEST_SECRET, algorithm=JWT_ALGORITHM)
        with pytest.raises(TokenValidationError):
            decode_session_token(token, secret_key=TEST_SECRET)

    # Non-canonical UUID variants (uppercase, braces, unhyphenated hex) must be rejected.
    for bad_sub in (str(user_id).upper(), f"{{{user_id}}}", user_id.hex):
        token = jwt.encode({**base_claims, "sub": bad_sub}, TEST_SECRET, algorithm=JWT_ALGORITHM)
        with pytest.raises(TokenValidationError):
            decode_session_token(token, secret_key=TEST_SECRET)


def test_invite_token_binding_and_purpose_isolation() -> None:
    membership_id = uuid.uuid4()
    user_id = uuid.uuid4()
    tenant_id = uuid.uuid4()

    invite_token, created = create_invite_token(
        membership_id=membership_id,
        user_id=user_id,
        tenant_id=tenant_id,
        secret_key=TEST_SECRET,
        ttl_minutes=30,
    )
    decoded = decode_invite_token(invite_token, secret_key=TEST_SECRET)

    assert decoded.token_id == created.token_id
    assert decoded.membership_id == membership_id
    assert decoded.user_id == user_id
    assert decoded.tenant_id == tenant_id

    # Cross-purpose token substitution must fail.
    with pytest.raises(TokenValidationError):
        decode_session_token(invite_token, secret_key=TEST_SECRET)

    session_token, _ = create_session_token(
        user_id=user_id,
        session_id=uuid.uuid4(),
        secret_key=TEST_SECRET,
        ttl_minutes=30,
    )
    with pytest.raises(TokenValidationError):
        decode_invite_token(session_token, secret_key=TEST_SECRET)

    assert len(hash_token(invite_token)) == 64


def test_csrf_token_and_parsed_origin_validation() -> None:
    nonce = generate_csrf_token()
    assert validate_csrf_token(nonce, nonce) is True
    assert validate_csrf_token(None, nonce) is False
    assert validate_csrf_token("wrong-token", nonce) is False

    allowed = ["http://localhost:3000", "https://app.sentinelx.example"]

    assert (
        validate_origin_or_referer(
            origin="http://localhost:3000",
            referer=None,
            allowed_origins=allowed,
        )
        is True
    )
    # Default port equivalence (443 for https) must match; trailing slash or non-default port fails.
    assert (
        validate_origin_or_referer(
            origin="https://app.sentinelx.example:443",
            referer=None,
            allowed_origins=allowed,
        )
        is True
    )
    assert (
        validate_origin_or_referer(
            origin="https://app.sentinelx.example/",
            referer=None,
            allowed_origins=allowed,
        )
        is False
    )
    assert (
        validate_origin_or_referer(
            origin="https://app.sentinelx.example:8443",
            referer=None,
            allowed_origins=allowed,
        )
        is False
    )
    # Scheme, subdomain-suffix spoofing, userinfo, null origin, and path on Origin must fail.
    assert (
        validate_origin_or_referer(
            origin="https://localhost:3000",
            referer=None,
            allowed_origins=allowed,
        )
        is False
    )
    assert (
        validate_origin_or_referer(
            origin="http://localhost:3000.evil.com",
            referer=None,
            allowed_origins=allowed,
        )
        is False
    )
    assert (
        validate_origin_or_referer(
            origin="https://user@app.sentinelx.example",
            referer=None,
            allowed_origins=allowed,
        )
        is False
    )
    assert (
        validate_origin_or_referer(
            origin="null",
            referer=None,
            allowed_origins=allowed,
        )
        is False
    )
    assert (
        validate_origin_or_referer(
            origin="https://app.sentinelx.example/evil",
            referer=None,
            allowed_origins=allowed,
        )
        is False
    )
    # Referer fallback validates scheme/host/port while allowing path.
    assert (
        validate_origin_or_referer(
            origin=None,
            referer="https://app.sentinelx.example/incidents/123?tab=timeline",
            allowed_origins=allowed,
        )
        is True
    )
    assert (
        validate_origin_or_referer(
            origin=None,
            referer="https://evil.example/login",
            allowed_origins=allowed,
        )
        is False
    )
    assert (
        validate_origin_or_referer(
            origin=None,
            referer=None,
            allowed_origins=allowed,
            require_header=True,
        )
        is False
    )


def test_settings_fail_closed_for_secrets_urls_cookies_and_cors() -> None:
    # Test env permits safe automatic test secret and dev fallback URLs.
    test_settings = Settings(app_env="test", _env_file=None)
    assert len(test_settings.resolved_auth_secret()) >= 32
    assert test_settings.cookie_secure is False

    # Missing secret fails closed in development, staging, and production.
    for env in ("development", "staging", "production"):
        with pytest.raises(ValidationError):
            Settings(app_env=env, auth_secret_key=None, database_url=TEST_DB_URL, _env_file=None)

    # Short, placeholder, repetitive, or weak-pattern secrets fail closed.
    for bad_secret in (
        "too-short",
        "replace_with_a_strong_32_plus_char_secret",
        "secret_key_that_is_over_32_characters_long",
        "a" * 40,
        "abababababababababababababababababab",
        "my_super_long_password_1234567890_extra",
    ):
        with pytest.raises(ValidationError):
            Settings(
                app_env="production",
                auth_secret_key=bad_secret,
                database_url=TEST_DB_URL,
                _env_file=None,
            )

    # Staging and production require explicit non-dev DATABASE_URL.
    for env in ("staging", "production"):
        with pytest.raises(ValidationError):
            Settings(app_env=env, auth_secret_key=TEST_SECRET, database_url=None, _env_file=None)
        with pytest.raises(ValidationError):
            Settings(
                app_env=env,
                auth_secret_key=TEST_SECRET,
                database_url="postgresql+psycopg://sentinelx:local_dev_only@localhost:5433/sentinelx",
                _env_file=None,
            )

    # REDIS_URL is optional in staging/prod only when redis_required and rate_limit_enabled=False.
    prod_without_redis = Settings(
        app_env="production",
        auth_secret_key=TEST_SECRET,
        database_url=TEST_DB_URL,
        redis_required=False,
        rate_limit_enabled=False,
        _env_file=None,
    )
    assert prod_without_redis.cookie_secure is True
    assert prod_without_redis.redis_url is None

    with pytest.raises(ValidationError):
        Settings(
            app_env="production",
            auth_secret_key=TEST_SECRET,
            database_url=TEST_DB_URL,
            redis_required=True,
            redis_url=None,
            _env_file=None,
        )

    prod_with_redis = Settings(
        app_env="production",
        auth_secret_key=TEST_SECRET,
        database_url=TEST_DB_URL,
        redis_required=True,
        redis_url=TEST_REDIS_URL,
        _env_file=None,
    )
    assert prod_with_redis.redis_url is not None

    # Insecure cookies fail closed in staging and production.
    for env in ("staging", "production"):
        with pytest.raises(ValidationError):
            Settings(
                app_env=env,
                auth_secret_key=TEST_SECRET,
                database_url=TEST_DB_URL,
                rate_limit_enabled=False,
                cookie_secure=False,
                _env_file=None,
            )

    # Strict CORS origin validation rejects missing scheme, paths, trailing slash, userinfo, port.
    for bad_origin in (
        "localhost:3000",
        "https://app.sentinelx.example/",
        "https://app.sentinelx.example/app",
        "https://user@app.sentinelx.example",
        "https://app.sentinelx.example:99999",
        "ftp://app.sentinelx.example",
        "*",
    ):
        with pytest.raises(ValidationError):
            Settings(app_env="test", cors_origins=bad_origin, _env_file=None)


def test_migration_database_url_validation_and_role_separation() -> None:
    # Unset MIGRATION_DATABASE_URL is allowed at API startup in staging/production,
    # while resolved_migration_database_url() fails closed for migrations.
    prod_runtime_only = Settings(
        app_env="production",
        auth_secret_key=TEST_SECRET,
        database_url="postgresql+psycopg://sentinelx_app:prod_app_pw@db.internal:5432/sentinelx",
        rate_limit_enabled=False,
        _env_file=None,
    )
    assert prod_runtime_only.migration_database_url is None
    with pytest.raises(RuntimeError, match="MIGRATION_DATABASE_URL"):
        prod_runtime_only.resolved_migration_database_url()

    # Development/test fall back to DATABASE_URL when MIGRATION_DATABASE_URL is unset.
    dev_fallback = Settings(
        app_env="development",
        auth_secret_key=TEST_SECRET,
        database_url="postgresql+psycopg://sentinelx:dev_pw@localhost:5433/sentinelx",
        _env_file=None,
    )
    assert dev_fallback.resolved_migration_database_url() == dev_fallback.resolved_database_url()

    # Valid distinct runtime and migration principals succeed in staging and production.
    for env in ("staging", "production"):
        valid = Settings(
            app_env=env,
            auth_secret_key=TEST_SECRET,
            database_url="postgresql+psycopg://sentinelx_app:prod_app_pw@db.internal:5432/sentinelx",
            migration_database_url=(
                "postgresql+psycopg://sentinelx_migrator:prod_mig_pw@db.internal:5432/sentinelx"
            ),
            rate_limit_enabled=False,
            _env_file=None,
        )
        assert "sentinelx_migrator" in valid.resolved_migration_database_url()

        # Identical URLs or identical usernames between runtime and migration roles fail closed.
        with pytest.raises(ValidationError):
            Settings(
                app_env=env,
                auth_secret_key=TEST_SECRET,
                database_url=TEST_DB_URL,
                migration_database_url=TEST_DB_URL,
                rate_limit_enabled=False,
                _env_file=None,
            )
        with pytest.raises(ValidationError):
            Settings(
                app_env=env,
                auth_secret_key=TEST_SECRET,
                database_url="postgresql+psycopg://shared_user:pw1@db.internal:5432/sentinelx",
                migration_database_url=(
                    "postgresql+psycopg://shared_user:pw2@db.internal:5432/sentinelx"
                ),
                rate_limit_enabled=False,
                _env_file=None,
            )
        # Percent-encoded, case-folded, query-parameter, and missing usernames are rejected.
        for eq_runtime, eq_migration in (
            (
                "postgresql+psycopg://SENTINELX_APP:pw1@db.internal:5432/sentinelx",
                "postgresql+psycopg://%73entinelx_app:pw2@db.internal:5432/sentinelx",
            ),
            (
                "postgresql+psycopg://sentinelx_app:pw1@db.internal:5432/sentinelx",
                "postgresql+psycopg://db.internal:5432/sentinelx?user=SENTINELX_APP",
            ),
            (
                "postgresql+psycopg://%22CustomRole%22:pw1@db.internal:5432/sentinelx",
                "postgresql+psycopg://db.internal:5432/sentinelx?user=%22CustomRole%22",
            ),
            (
                "postgresql+psycopg://:pw1@db.internal:5432/sentinelx",
                "postgresql+psycopg://sentinelx_migrator:pw2@db.internal:5432/sentinelx",
            ),
            (
                "postgresql+psycopg://sentinelx_app:pw1@db.internal:5432/sentinelx",
                "postgresql+psycopg://db.internal:5432/sentinelx?user=%20",
            ),
        ):
            with pytest.raises(ValidationError) as exc_info:
                Settings(
                    app_env=env,
                    auth_secret_key=TEST_SECRET,
                    database_url=eq_runtime,
                    migration_database_url=eq_migration,
                    rate_limit_enabled=False,
                    _env_file=None,
                )
            assert "pw1" not in str(exc_info.value)
            assert "pw2" not in str(exc_info.value)

        # Quoted case-sensitive roles differing only by case are distinct principals.
        quoted_distinct = Settings(
            app_env=env,
            auth_secret_key=TEST_SECRET,
            database_url="postgresql+psycopg://%22AppRole%22:pw1@db.internal:5432/sentinelx",
            migration_database_url=(
                "postgresql+psycopg://%22approle%22:pw2@db.internal:5432/sentinelx"
            ),
            rate_limit_enabled=False,
            _env_file=None,
        )
        assert "AppRole" in quoted_distinct.resolved_database_url()

    # Malformed, unsupported scheme, whitespace, missing host, or dev placeholder values fail.
    for bad_mig_url in (
        "",
        "   ",
        "mysql+pymysql://u:p@db.internal:3306/sentinelx",
        "postgresql+psycopg://u:p@/sentinelx",
        "postgresql+psycopg://u:p@db.internal:5432/sentinelx with_space",
        "postgresql+psycopg://sentinelx:local_dev_only@localhost:5433/sentinelx",
        "postgresql+psycopg://sentinelx:replace_with_pw@localhost:5433/sentinelx",
    ):
        with pytest.raises(ValidationError):
            Settings(
                app_env="production",
                auth_secret_key=TEST_SECRET,
                database_url="postgresql+psycopg://sentinelx_app:prod_pw@db.internal:5432/sentinelx",
                migration_database_url=bad_mig_url,
                rate_limit_enabled=False,
                _env_file=None,
            )


def test_bootstrap_dev_roles_sql_contains_no_hardcoded_secrets() -> None:
    repo_root = Path(__file__).resolve().parents[3]
    script_path = repo_root / "apps" / "api" / "scripts" / "bootstrap_dev_roles.sql"
    sql_text = script_path.read_text(encoding="utf-8")

    assert "\\getenv" in sql_text
    assert "\\set ECHO none" in sql_text
    assert "NOSUPERUSER" in sql_text
    assert "NOBYPASSRLS" in sql_text
    assert "sentinelx_runtime" in sql_text
    assert "sentinelx_app" in sql_text
    assert "sentinelx_rls_test" in sql_text
    assert "PASSWORD '" not in sql_text
    assert 'PASSWORD "' not in sql_text
