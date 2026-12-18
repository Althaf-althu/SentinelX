"""Signed JWT utilities for server-verifiable sessions and single-use invitations."""

import hashlib
import math
import secrets
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from typing import Any

import jwt
from jwt import InvalidTokenError

JWT_ALGORITHM = "HS256"
JWT_ISSUER = "sentinelx"
JWT_AUDIENCE = "sentinelx-api"
MIN_TOKEN_SECRET_BYTES = 32


class TokenPurpose(StrEnum):
    """Explicit token purpose values to prevent cross-context token reuse."""

    SESSION = "session"
    TENANT_INVITE = "tenant_invite"


class TokenValidationError(ValueError):
    """Raised when a session or invitation token fails validation."""


@dataclass(frozen=True, slots=True)
class SessionTokenClaims:
    """Validated claims extracted from a session JWT."""

    user_id: uuid.UUID
    session_id: uuid.UUID
    csrf_token: str
    issued_at: datetime
    expires_at: datetime


@dataclass(frozen=True, slots=True)
class InviteTokenClaims:
    """Validated claims extracted from a single-use tenant invitation JWT."""

    token_id: uuid.UUID
    membership_id: uuid.UUID
    user_id: uuid.UUID
    tenant_id: uuid.UUID
    issued_at: datetime
    expires_at: datetime


def generate_csrf_token() -> str:
    """Generate a high-entropy URL-safe CSRF token."""
    return secrets.token_urlsafe(32)


def hash_token(raw_value: str) -> str:
    """Return SHA-256 hex digest for storing opaque session or invite references."""
    return hashlib.sha256(raw_value.encode("utf-8")).hexdigest()


def _validate_secret_key(secret_key: str) -> str:
    if not isinstance(secret_key, str) or not secret_key.strip():
        raise TokenValidationError("Signing secret key is required")
    if len(secret_key.encode("utf-8")) < MIN_TOKEN_SECRET_BYTES:
        raise TokenValidationError(
            f"Signing secret key must be at least {MIN_TOKEN_SECRET_BYTES} bytes"
        )
    return secret_key


def _parse_uuid(value: object, field_name: str) -> uuid.UUID:
    if not isinstance(value, str):
        raise TokenValidationError(f"Missing or invalid UUID claim: {field_name}")
    try:
        parsed = uuid.UUID(value)
    except ValueError as exc:
        raise TokenValidationError(f"Invalid UUID format for claim: {field_name}") from exc
    if str(parsed) != value:
        raise TokenValidationError(f"Non-canonical UUID format for claim: {field_name}")
    return parsed


def _parse_epoch_datetime(value: object, field_name: str) -> datetime:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise TokenValidationError(f"Missing or invalid timestamp claim: {field_name}")
    if not math.isfinite(value):
        raise TokenValidationError(f"Non-finite timestamp claim: {field_name}")
    try:
        return datetime.fromtimestamp(value, tz=UTC)
    except (ValueError, OverflowError, OSError) as exc:
        raise TokenValidationError(f"Out-of-range timestamp claim: {field_name}") from exc


def _decode_strict_jwt(
    token: str,
    *,
    secret_key: str,
    expected_purpose: TokenPurpose,
    required_claims: list[str],
) -> dict[str, Any]:
    if not token:
        raise TokenValidationError("Token is required")
    validated_secret = _validate_secret_key(secret_key)
    try:
        required = ["exp", "iat", "sub", "jti", "iss", "aud", "purpose", *required_claims]
        payload: dict[str, Any] = jwt.decode(
            token,
            validated_secret,
            algorithms=[JWT_ALGORITHM],
            issuer=JWT_ISSUER,
            audience=JWT_AUDIENCE,
            leeway=0,
            options={"require": required},
        )
    except InvalidTokenError as exc:
        raise TokenValidationError("Invalid or expired token") from exc

    if payload.get("purpose") != expected_purpose.value:
        raise TokenValidationError("Unexpected token purpose")
    return payload


def create_session_token(
    *,
    user_id: uuid.UUID,
    session_id: uuid.UUID,
    secret_key: str,
    ttl_minutes: int,
    csrf_token: str | None = None,
    now: datetime | None = None,
) -> tuple[str, SessionTokenClaims]:
    """Create a signed session JWT bound to a DB session ID and CSRF nonce."""
    validated_secret = _validate_secret_key(secret_key)
    if ttl_minutes < 1:
        raise ValueError("ttl_minutes must be positive")
    issued_at = (now or datetime.now(UTC)).astimezone(UTC)
    expires_at = issued_at + timedelta(minutes=ttl_minutes)
    bound_csrf = csrf_token or generate_csrf_token()

    payload = {
        "sub": str(user_id),
        "jti": str(session_id),
        "csrf": bound_csrf,
        "purpose": TokenPurpose.SESSION.value,
        "iss": JWT_ISSUER,
        "aud": JWT_AUDIENCE,
        "iat": int(issued_at.timestamp()),
        "exp": int(expires_at.timestamp()),
    }
    encoded = jwt.encode(payload, validated_secret, algorithm=JWT_ALGORITHM)
    claims = SessionTokenClaims(
        user_id=user_id,
        session_id=session_id,
        csrf_token=bound_csrf,
        issued_at=issued_at.replace(microsecond=0),
        expires_at=expires_at.replace(microsecond=0),
    )
    return encoded, claims


def decode_session_token(token: str, *, secret_key: str) -> SessionTokenClaims:
    """Strictly verify and decode a session JWT."""
    payload = _decode_strict_jwt(
        token,
        secret_key=secret_key,
        expected_purpose=TokenPurpose.SESSION,
        required_claims=["csrf"],
    )
    csrf_value = payload.get("csrf")
    if not isinstance(csrf_value, str) or len(csrf_value) < 16:
        raise TokenValidationError("Missing or invalid csrf claim")

    return SessionTokenClaims(
        user_id=_parse_uuid(payload.get("sub"), "sub"),
        session_id=_parse_uuid(payload.get("jti"), "jti"),
        csrf_token=csrf_value,
        issued_at=_parse_epoch_datetime(payload.get("iat"), "iat"),
        expires_at=_parse_epoch_datetime(payload.get("exp"), "exp"),
    )


def create_invite_token(
    *,
    membership_id: uuid.UUID,
    user_id: uuid.UUID,
    tenant_id: uuid.UUID,
    secret_key: str,
    ttl_minutes: int,
    token_id: uuid.UUID | None = None,
    now: datetime | None = None,
) -> tuple[str, InviteTokenClaims]:
    """Create a short-lived, single-use invitation JWT bound to membership, user, and tenant."""
    validated_secret = _validate_secret_key(secret_key)
    if ttl_minutes < 1:
        raise ValueError("ttl_minutes must be positive")
    issued_at = (now or datetime.now(UTC)).astimezone(UTC)
    expires_at = issued_at + timedelta(minutes=ttl_minutes)
    resolved_token_id = token_id or uuid.uuid4()

    payload = {
        "sub": str(user_id),
        "jti": str(resolved_token_id),
        "membership_id": str(membership_id),
        "tenant_id": str(tenant_id),
        "purpose": TokenPurpose.TENANT_INVITE.value,
        "iss": JWT_ISSUER,
        "aud": JWT_AUDIENCE,
        "iat": int(issued_at.timestamp()),
        "exp": int(expires_at.timestamp()),
    }
    encoded = jwt.encode(payload, validated_secret, algorithm=JWT_ALGORITHM)
    claims = InviteTokenClaims(
        token_id=resolved_token_id,
        membership_id=membership_id,
        user_id=user_id,
        tenant_id=tenant_id,
        issued_at=issued_at.replace(microsecond=0),
        expires_at=expires_at.replace(microsecond=0),
    )
    return encoded, claims


def decode_invite_token(token: str, *, secret_key: str) -> InviteTokenClaims:
    """Strictly verify and decode a tenant invitation JWT."""
    payload = _decode_strict_jwt(
        token,
        secret_key=secret_key,
        expected_purpose=TokenPurpose.TENANT_INVITE,
        required_claims=["membership_id", "tenant_id"],
    )
    return InviteTokenClaims(
        token_id=_parse_uuid(payload.get("jti"), "jti"),
        membership_id=_parse_uuid(payload.get("membership_id"), "membership_id"),
        user_id=_parse_uuid(payload.get("sub"), "sub"),
        tenant_id=_parse_uuid(payload.get("tenant_id"), "tenant_id"),
        issued_at=_parse_epoch_datetime(payload.get("iat"), "iat"),
        expires_at=_parse_epoch_datetime(payload.get("exp"), "exp"),
    )
