"""Application configuration loaded from environment variables."""

import secrets
from functools import lru_cache
from pathlib import Path
from typing import Annotated, Literal

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict

from sentinelx_api.security.csrf import parse_origin_tuple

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

        if self.database_url is None:
            if self.app_env in ("staging", "production"):
                raise ValueError(
                    "DATABASE_URL must be explicitly configured in staging and production"
                )
            self.database_url = SecretStr(_DEV_DEFAULT_DATABASE_URL)
        else:
            db_val = self.database_url.get_secret_value().strip()
            if not db_val or (
                self.app_env in ("staging", "production")
                and ("local_dev_only" in db_val or "replace_with_" in db_val)
            ):
                raise ValueError(
                    "DATABASE_URL must not be empty or use dev placeholders in staging/production"
                )
            self.database_url = SecretStr(db_val)

        if self.redis_url is None:
            if self.redis_required and self.app_env in ("staging", "production"):
                raise ValueError(
                    "REDIS_URL must be explicitly configured when redis_required is true"
                )
            self.redis_url = SecretStr(_DEV_DEFAULT_REDIS_URL)
        else:
            redis_val = self.redis_url.get_secret_value().strip()
            if not redis_val.startswith(("redis://", "rediss://")):
                raise ValueError("REDIS_URL must use redis:// or rediss:// scheme")
            if (
                self.redis_required
                and self.app_env in ("staging", "production")
                and "replace_with_" in redis_val
            ):
                raise ValueError("REDIS_URL must not use placeholders in staging/production")
            self.redis_url = SecretStr(redis_val)

        if self.cookie_secure is None:
            self.cookie_secure = self.app_env in ("staging", "production")
        elif self.app_env in ("staging", "production") and not self.cookie_secure:
            raise ValueError("COOKIE_SECURE must be true in staging and production")

        return self

    def resolved_auth_secret(self) -> str:
        """Return the validated signing secret value."""
        if self.auth_secret_key is None:
            raise RuntimeError("AUTH_SECRET_KEY is not configured")
        return self.auth_secret_key.get_secret_value()

    def resolved_database_url(self) -> str:
        """Return the validated database connection URL."""
        if self.database_url is None:
            raise RuntimeError("DATABASE_URL is not configured")
        return self.database_url.get_secret_value()


@lru_cache
def get_settings() -> Settings:
    """Return a cached Settings instance."""
    return Settings()
