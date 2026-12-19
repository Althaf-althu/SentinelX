"""Application configuration loaded from environment variables."""

import secrets
from functools import lru_cache
from pathlib import Path
from typing import Annotated, Literal
from urllib.parse import parse_qs, unquote, urlparse

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict

from sentinelx_api.security.csrf import parse_origin_tuple
from sentinelx_api.security.rate_limit import (
    IPNetwork,
    cached_trusted_proxy_networks,
    parse_trusted_proxy_networks,
)

MIN_AUTH_SECRET_LENGTH = 32
_MIN_DISTINCT_SECRET_CHARS = 8
_DISALLOWED_SECRET_PREFIXES = ("replace_with_", "changeme", "dev-secret", "test-secret", "secret")
_DISALLOWED_SECRET_SUBSTRINGS = ("password", "12345678", "qwertyui")
_DEV_DEFAULT_DATABASE_URL = "postgresql+psycopg://sentinelx:local_dev_only@localhost:5433/sentinelx"
_DEV_DEFAULT_REDIS_URL = "redis://localhost:6379/0"


@lru_cache(maxsize=1)
def _ephemeral_test_secret() -> str:
    """Return a process-local random signing secret for isolated app_env='test' runs."""
    return secrets.token_urlsafe(32)


def _default_env_file() -> Path | None:
    """Return workspace root .env path if present, avoiding hard failures in CI/tests."""
    candidate = Path(__file__).resolve().parents[4] / ".env"
    return candidate if candidate.is_file() else None


def _validate_database_url_value(
    raw_url: str,
    *,
    field_name: str,
    app_env: str,
    allow_sqlite: bool,
) -> str:
    """Validate database URL syntax, scheme, host, and non-placeholder safety."""
    db_val = raw_url.strip()
    if not db_val or any(ch.isspace() for ch in db_val):
        raise ValueError(f"{field_name} must not be empty or contain whitespace")
    try:
        parsed = urlparse(db_val)
    except ValueError as exc:
        raise ValueError(f"{field_name} is malformed") from exc

    allowed_schemes = (
        ("postgresql", "postgresql+psycopg", "sqlite")
        if allow_sqlite
        else (
            "postgresql",
            "postgresql+psycopg",
        )
    )
    if parsed.scheme not in allowed_schemes:
        allowed_desc = ", ".join(allowed_schemes)
        raise ValueError(f"{field_name} must use one of: {allowed_desc}")
    if parsed.scheme.startswith("postgresql"):
        if not parsed.hostname:
            raise ValueError(f"{field_name} must include a valid hostname")
        try:
            _ = parsed.port
        except ValueError as exc:
            raise ValueError(f"{field_name} has an invalid port") from exc

    if app_env in ("staging", "production") and (
        "local_dev_only" in db_val or "replace_with_" in db_val
    ):
        raise ValueError(
            f"{field_name} must not use development placeholders in staging/production"
        )
    return db_val


def _extract_normalized_db_username(raw_url: str) -> str | None:
    """Extract and normalize PostgreSQL username from URL netloc or query string."""
    try:
        parsed = urlparse(raw_url)
    except ValueError:
        return None

    candidate = parsed.username
    if not candidate:
        query_users = parse_qs(parsed.query, keep_blank_values=False).get("user")
        if query_users:
            candidate = query_users[0]
    if not candidate:
        return None

    decoded = unquote(candidate).strip()
    if not decoded:
        return None
    if len(decoded) >= 2 and decoded.startswith('"') and decoded.endswith('"'):
        unescaped = decoded[1:-1].replace('""', '"')
        return unescaped or None
    return decoded.lower()


def _validate_auth_secret_value(raw_secret: str) -> str:
    """Reject obvious weak or placeholder secrets.

    Note: Minimum length, blocklists, and character variety only catch trivial
    mistakes and placeholders; they do not prove true cryptographic entropy.
    Operators must generate secrets with a CSPRNG.
    """
    stripped = raw_secret.strip()
    if len(stripped) < MIN_AUTH_SECRET_LENGTH:
        raise ValueError(f"AUTH_SECRET_KEY must be at least {MIN_AUTH_SECRET_LENGTH} characters")
    lowered = stripped.lower()
    if any(lowered.startswith(prefix) for prefix in _DISALLOWED_SECRET_PREFIXES):
        raise ValueError("AUTH_SECRET_KEY must not use a placeholder value")
    if any(token in lowered for token in _DISALLOWED_SECRET_SUBSTRINGS):
        raise ValueError("AUTH_SECRET_KEY must not contain obvious weak patterns")
    if len(set(stripped)) < _MIN_DISTINCT_SECRET_CHARS:
        raise ValueError("AUTH_SECRET_KEY appears trivially repetitive")
    return stripped


class Settings(BaseSettings):
    """Typed runtime configuration for the SentinelX API."""

    model_config = SettingsConfigDict(
        env_file=_default_env_file(),
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    app_name: str = "SentinelX API"
    app_env: Literal["development", "test", "staging", "production"] = "development"
    api_v1_prefix: str = "/api/v1"
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = "INFO"

    database_url: SecretStr | None = None
    migration_database_url: SecretStr | None = None
    redis_url: SecretStr | None = None
    redis_required: bool = False

    cors_origins: Annotated[list[str], NoDecode] = Field(
        default_factory=lambda: ["http://localhost:3000"]
    )
    db_pool_pre_ping: bool = True
    db_connect_timeout_seconds: int = Field(default=5, ge=1, le=30)

    auth_secret_key: SecretStr | None = None
    session_ttl_minutes: int = Field(default=60, ge=5, le=1440)
    invite_ttl_minutes: int = Field(default=60, ge=5, le=1440)
    cookie_secure: bool | None = None
    cookie_samesite: Literal["lax", "strict"] = "lax"
    session_cookie_name: str = "sentinelx_session"
    csrf_cookie_name: str = "sentinelx_csrf"
    max_request_body_bytes: int = Field(default=65536, ge=1024, le=1048576)
    argon2_max_concurrency: int = Field(default=4, ge=1, le=32)
    argon2_acquire_timeout_seconds: float = Field(default=2.0, gt=0.0, le=30.0)
    redis_socket_timeout_seconds: float = Field(default=1.0, gt=0.1, le=10.0)
    rate_limit_enabled: bool = True
    rate_limit_window_seconds: int = Field(default=300, ge=30, le=3600)
    rate_limit_login_ip_max: int = Field(default=20, ge=1, le=1000)
    rate_limit_login_account_ip_max: int = Field(default=5, ge=1, le=100)
    rate_limit_account_window_seconds: int = Field(default=900, ge=60, le=7200)
    rate_limit_account_delay_threshold: int = Field(default=10, ge=1, le=500)
    rate_limit_account_delay_base_seconds: float = Field(default=0.25, gt=0.0, le=5.0)
    rate_limit_account_delay_max_seconds: float = Field(default=2.0, gt=0.0, le=10.0)
    rate_limit_fail_closed: bool | None = None
    trusted_proxy_cidrs: Annotated[list[str], NoDecode] = Field(default_factory=list)
    trust_proxy_headers: bool | None = Field(default=None, exclude=True)

    @field_validator("trusted_proxy_cidrs", mode="before")
    @classmethod
    def parse_trusted_proxy_cidrs_raw(cls, value: object) -> list[str]:
        """Accept empty values, comma-separated CIDR strings, or lists of CIDRs."""
        if value is None:
            return []
        if isinstance(value, str):
            return [item.strip() for item in value.split(",") if item.strip()]
        if isinstance(value, list):
            return [str(item).strip() for item in value if str(item).strip()]
        raise ValueError("trusted_proxy_cidrs must be a list or comma-separated string")

    @field_validator("trusted_proxy_cidrs")
    @classmethod
    def validate_trusted_proxy_cidrs(cls, cidrs: list[str]) -> list[str]:
        """Validate IPv4/IPv6 trusted proxy CIDRs strictly and reject wildcard nets."""
        networks = parse_trusted_proxy_networks(cidrs)
        return [str(net) for net in networks]

    @field_validator("cors_origins", mode="before")
    @classmethod
    def parse_cors_origins(cls, value: object) -> list[str]:
        """Accept either a comma-separated string or a list of origins."""
        if isinstance(value, str):
            origins = [item.strip() for item in value.split(",") if item.strip()]
            if not origins:
                raise ValueError("cors_origins must not be empty")
            return origins
        if isinstance(value, list):
            origins = [str(item).strip() for item in value if str(item).strip()]
            if not origins:
                raise ValueError("cors_origins must not be empty")
            return origins
        raise ValueError("cors_origins must be a list or comma-separated string")

    @field_validator("cors_origins")
    @classmethod
    def validate_cors_origins(cls, origins: list[str]) -> list[str]:
        """Strictly validate every CORS origin (reject '*', missing scheme, paths, userinfo)."""
        for origin in origins:
            if "*" in origin:
                raise ValueError("Wildcard '*' CORS origin is not permitted")
            if parse_origin_tuple(origin, allow_path=False) is None:
                raise ValueError(f"Invalid CORS origin: {origin!r}")
        return origins

    @model_validator(mode="after")
    def validate_security_settings(self) -> "Settings":
        """Fail closed when auth secrets, URLs, or secure cookie settings are invalid."""
        if self.auth_secret_key is None:
            if self.app_env == "test":
                self.auth_secret_key = SecretStr(_ephemeral_test_secret())
            else:
                raise ValueError("AUTH_SECRET_KEY must be configured when app_env is not 'test'")
        else:
            validated_secret = _validate_auth_secret_value(self.auth_secret_key.get_secret_value())
            self.auth_secret_key = SecretStr(validated_secret)

        is_prod_like = self.app_env in ("staging", "production")
        allow_sqlite = self.app_env in ("development", "test")

        if self.database_url is None:
            if is_prod_like:
                raise ValueError(
                    "DATABASE_URL must be explicitly configured in staging and production"
                )
            self.database_url = SecretStr(_DEV_DEFAULT_DATABASE_URL)
        else:
            db_val = _validate_database_url_value(
                self.database_url.get_secret_value(),
                field_name="DATABASE_URL",
                app_env=self.app_env,
                allow_sqlite=allow_sqlite,
            )
            self.database_url = SecretStr(db_val)

        if self.migration_database_url is not None:
            mig_val = _validate_database_url_value(
                self.migration_database_url.get_secret_value(),
                field_name="MIGRATION_DATABASE_URL",
                app_env=self.app_env,
                allow_sqlite=allow_sqlite,
            )
            if is_prod_like:
                runtime_user = _extract_normalized_db_username(self.database_url.get_secret_value())
                migration_user = _extract_normalized_db_username(mig_val)
                if runtime_user is None or migration_user is None:
                    raise ValueError(
                        "DATABASE_URL and MIGRATION_DATABASE_URL must specify explicit "
                        "database usernames in staging and production"
                    )
                if (
                    mig_val == self.database_url.get_secret_value()
                    or runtime_user == migration_user
                ):
                    raise ValueError(
                        "MIGRATION_DATABASE_URL must use a separate database principal "
                        "from DATABASE_URL in staging and production"
                    )
            self.migration_database_url = SecretStr(mig_val)

        if self.trust_proxy_headers is True:
            raise ValueError(
                "TRUST_PROXY_HEADERS is removed; configure TRUSTED_PROXY_CIDRS instead"
            )

        redis_needed = self.redis_required or self.rate_limit_enabled

        if self.redis_url is None:
            if is_prod_like:
                if redis_needed:
                    raise ValueError(
                        "REDIS_URL must be explicitly configured in staging and production "
                        "when redis_required or rate_limit_enabled is true"
                    )
            else:
                self.redis_url = SecretStr(_DEV_DEFAULT_REDIS_URL)
        else:
            redis_val = self.redis_url.get_secret_value().strip()
            if not redis_val or any(ch.isspace() for ch in redis_val):
                raise ValueError("REDIS_URL must not be empty or contain whitespace")
            try:
                parsed_redis = urlparse(redis_val)
            except ValueError as exc:
                raise ValueError("REDIS_URL is malformed") from exc
            if parsed_redis.scheme not in ("redis", "rediss"):
                raise ValueError("REDIS_URL must use redis:// or rediss:// scheme")
            if not parsed_redis.hostname:
                raise ValueError("REDIS_URL must include a valid hostname")
            try:
                _ = parsed_redis.port
            except ValueError as exc:
                raise ValueError("REDIS_URL has an invalid port") from exc
            if is_prod_like and (
                "replace_with_" in redis_val
                or "local_dev_only" in redis_val
                or redis_val == _DEV_DEFAULT_REDIS_URL
            ):
                raise ValueError(
                    "REDIS_URL must not use development or placeholder values in staging/production"
                )
            self.redis_url = SecretStr(redis_val)

        if self.cookie_secure is None:
            self.cookie_secure = self.app_env in ("staging", "production")
        elif self.app_env in ("staging", "production") and not self.cookie_secure:
            raise ValueError("COOKIE_SECURE must be true in staging and production")

        if self.rate_limit_account_delay_max_seconds < self.rate_limit_account_delay_base_seconds:
            raise ValueError(
                "RATE_LIMIT_ACCOUNT_DELAY_MAX_SECONDS must be >= "
                "RATE_LIMIT_ACCOUNT_DELAY_BASE_SECONDS"
            )

        must_fail_closed = is_prod_like and (self.rate_limit_enabled or self.redis_required)
        if self.rate_limit_fail_closed is None:
            self.rate_limit_fail_closed = must_fail_closed
        elif must_fail_closed and not self.rate_limit_fail_closed:
            raise ValueError(
                "RATE_LIMIT_FAIL_CLOSED must be true in staging and production "
                "when rate_limit_enabled or redis_required is true"
            )

        return self

    def resolved_auth_secret(self) -> str:
        """Return the validated signing secret value."""
        if self.auth_secret_key is None:
            raise RuntimeError("AUTH_SECRET_KEY is not configured")
        return self.auth_secret_key.get_secret_value()

    def resolved_database_url(self) -> str:
        """Return the validated runtime database connection URL."""
        if self.database_url is None:
            raise RuntimeError("DATABASE_URL is not configured")
        return self.database_url.get_secret_value()

    def resolved_migration_database_url(self) -> str:
        """Return the migration database URL, failing closed in staging/production."""
        if self.migration_database_url is not None:
            return self.migration_database_url.get_secret_value()
        if self.app_env in ("staging", "production"):
            raise RuntimeError(
                "MIGRATION_DATABASE_URL must be configured for migrations in staging and production"
            )
        return self.resolved_database_url()

    def resolved_redis_url(self) -> str:
        """Return the validated Redis connection URL."""
        if self.redis_url is None:
            raise RuntimeError("REDIS_URL is not configured")
        return self.redis_url.get_secret_value()

    def parsed_trusted_proxy_networks(self) -> tuple[IPNetwork, ...]:
        """Return cached, immutable IPv4/IPv6 network objects for trusted reverse proxies."""
        return cached_trusted_proxy_networks(tuple(self.trusted_proxy_cidrs))


@lru_cache
def get_settings() -> Settings:
    """Return a cached Settings instance."""
    return Settings()
