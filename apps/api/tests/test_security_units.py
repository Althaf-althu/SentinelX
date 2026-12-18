"""Focused unit tests for Milestone 3A security primitives and fail-closed config."""

import uuid
from datetime import UTC, datetime, timedelta

import jwt
import pytest
from pydantic import ValidationError

from sentinelx_api.config import Settings
from sentinelx_api.security import (
    ARGON2_MEMORY_COST_KIB,
    ARGON2_PARALLELISM,
    ARGON2_TIME_COST,
    JWT_ALGORITHM,
    JWT_AUDIENCE,
    JWT_ISSUER,
    MAX_PASSWORD_LENGTH,
    MIN_PASSWORD_LENGTH,
    TokenPurpose,
    TokenValidationError,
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
from sentinelx_api.security.passwords import _dummy_password_hash

TEST_SECRET = "a-very-strong-test-secret-key-at-least-32-chars"


def test_argon2id_hashing_parameters_and_verification() -> None:
    password = "CorrectHorseBatteryStaple!99"
    hashed = hash_password(password)

    assert hashed.startswith("$argon2id$")
    assert f"m={ARGON2_MEMORY_COST_KIB},t={ARGON2_TIME_COST},p={ARGON2_PARALLELISM}" in hashed
    assert verify_password(password, hashed) is True
    assert verify_password("WrongPassword12345", hashed) is False
    assert verify_password("x" * (MAX_PASSWORD_LENGTH + 1), hashed) is False

    # Dummy hash must share the exact same Argon2id parameter profile.
    dummy_hash = _dummy_password_hash()
    assert dummy_hash.startswith("$argon2id$")
    assert f"m={ARGON2_MEMORY_COST_KIB},t={ARGON2_TIME_COST},p={ARGON2_PARALLELISM}" in dummy_hash
    verify_dummy_password("AnyInputPassword123")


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

    # Wrong signing secret rejected.
    with pytest.raises(TokenValidationError):
        decode_session_token(token, secret_key="different-secret-key-at-least-32-chars")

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

    # Wrong issuer, audience, or missing required claim rejected.
    bad_iss = jwt.encode(
        {
            "sub": str(user_id),
            "jti": str(session_id),
            "csrf": generate_csrf_token(),
            "purpose": TokenPurpose.SESSION.value,
            "iss": "other-issuer",
            "aud": JWT_AUDIENCE,
            "iat": int(now.timestamp()),
            "exp": int((now + timedelta(minutes=10)).timestamp()),
        },
        TEST_SECRET,
        algorithm=JWT_ALGORITHM,
    )
    with pytest.raises(TokenValidationError):
        decode_session_token(bad_iss, secret_key=TEST_SECRET)

    bad_aud = jwt.encode(
        {
            "sub": str(user_id),
            "jti": str(session_id),
            "csrf": generate_csrf_token(),
            "purpose": TokenPurpose.SESSION.value,
            "iss": JWT_ISSUER,
            "aud": "other-audience",
            "iat": int(now.timestamp()),
            "exp": int((now + timedelta(minutes=10)).timestamp()),
        },
        TEST_SECRET,
        algorithm=JWT_ALGORITHM,
    )
    with pytest.raises(TokenValidationError):
        decode_session_token(bad_aud, secret_key=TEST_SECRET)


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
    # Default port equivalence (443 for https) must match, non-default ports must not.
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


def test_settings_fail_closed_for_auth_secrets_and_secure_cookies() -> None:
    # Test env permits safe automatic test secret.
    test_settings = Settings(app_env="test", _env_file=None)
    assert len(test_settings.resolved_auth_secret()) >= 32
    assert test_settings.cookie_secure is False

    # Missing secret fails closed in development, staging, and production.
    for env in ("development", "staging", "production"):
        with pytest.raises(ValidationError):
            Settings(app_env=env, auth_secret_key=None, _env_file=None)

    # Short or placeholder secrets fail closed.
    with pytest.raises(ValidationError):
        Settings(app_env="production", auth_secret_key="too-short", _env_file=None)
    with pytest.raises(ValidationError):
        Settings(
            app_env="production",
            auth_secret_key="replace_with_a_strong_32_plus_char_secret",
            _env_file=None,
        )

    # Insecure cookies fail closed in staging and production.
    for env in ("staging", "production"):
        with pytest.raises(ValidationError):
            Settings(
                app_env=env,
                auth_secret_key=TEST_SECRET,
                cookie_secure=False,
                _env_file=None,
            )

    prod_settings = Settings(app_env="production", auth_secret_key=TEST_SECRET, _env_file=None)
    assert prod_settings.cookie_secure is True
