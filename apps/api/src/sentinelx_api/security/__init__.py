"""Security primitives for password hashing, signed tokens, rate limits, and CSRF checks."""

from typing import TYPE_CHECKING

from sentinelx_api.security.csrf import (
    parse_origin_tuple,
    validate_csrf_token,
    validate_origin_or_referer,
)
from sentinelx_api.security.passwords import (
    ARGON2_MEMORY_COST_KIB,
    ARGON2_PARALLELISM,
    ARGON2_TIME_COST,
    DEFAULT_ARGON2_ACQUIRE_TIMEOUT_SECONDS,
    DEFAULT_ARGON2_MAX_CONCURRENCY,
    MAX_PASSWORD_LENGTH,
    MIN_PASSWORD_LENGTH,
    PasswordHashingBusyError,
    configure_password_concurrency,
    hash_password,
    validate_password_policy,
    verify_dummy_password,
    verify_password,
)
from sentinelx_api.security.rate_limit import (
    RATE_LIMIT_KEY_PURPOSE,
    LoginRateLimiter,
    RateLimitBackendUnavailableError,
    RateLimitCheckResult,
    RateLimitExceededError,
    cached_trusted_proxy_networks,
    derive_rate_limit_hmac_key,
    extract_client_ip,
    normalize_rate_limit_account,
    parse_trusted_proxy_networks,
)
from sentinelx_api.security.tokens import (
    JWT_ALGORITHM,
    JWT_AUDIENCE,
    JWT_ISSUER,
    MIN_TOKEN_SECRET_BYTES,
    InviteTokenClaims,
    SessionTokenClaims,
    TokenPurpose,
    TokenValidationError,
    create_invite_token,
    create_session_token,
    decode_invite_token,
    decode_session_token,
    generate_csrf_token,
    hash_token,
)

__all__ = [
    "ARGON2_MEMORY_COST_KIB",
    "ARGON2_PARALLELISM",
    "ARGON2_TIME_COST",
    "DEFAULT_ARGON2_ACQUIRE_TIMEOUT_SECONDS",
    "DEFAULT_ARGON2_MAX_CONCURRENCY",
    "JWT_ALGORITHM",
    "JWT_AUDIENCE",
    "JWT_ISSUER",
    "MAX_PASSWORD_LENGTH",
    "MIN_PASSWORD_LENGTH",
    "MIN_TOKEN_SECRET_BYTES",
    "RATE_LIMIT_KEY_PURPOSE",
    "ROLE_PERMISSIONS",
    "InviteTokenClaims",
    "LoginRateLimiter",
    "PasswordHashingBusyError",
    "Permission",
    "RateLimitBackendUnavailableError",
    "RateLimitCheckResult",
    "RateLimitExceededError",
    "SessionTokenClaims",
    "TokenPurpose",
    "TokenValidationError",
    "cached_trusted_proxy_networks",
    "configure_password_concurrency",
    "create_invite_token",
    "create_session_token",
    "decode_invite_token",
    "decode_session_token",
    "derive_rate_limit_hmac_key",
    "extract_client_ip",
    "generate_csrf_token",
    "hash_password",
    "hash_token",
    "normalize_rate_limit_account",
    "parse_origin_tuple",
    "parse_trusted_proxy_networks",
    "permissions_for_role",
    "role_has_permission",
    "validate_csrf_token",
    "validate_origin_or_referer",
    "validate_password_policy",
    "verify_dummy_password",
    "verify_password",
]

if TYPE_CHECKING:
    from sentinelx_api.security.permissions import (
        ROLE_PERMISSIONS,
        Permission,
        permissions_for_role,
        role_has_permission,
    )

_LAZY_PERMISSION_EXPORTS = frozenset(
    {
        "Permission",
        "ROLE_PERMISSIONS",
        "permissions_for_role",
        "role_has_permission",
    }
)


def __getattr__(name: str) -> object:
    """Lazily resolve permission exports to break config -> security -> models cycles."""
    if name in _LAZY_PERMISSION_EXPORTS:
        from sentinelx_api.security import permissions

        return getattr(permissions, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
