"""Application configuration loaded from environment variables."""

import secrets
from functools import lru_cache
from pathlib import Path
from typing import Annotated, Literal

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict

MIN_AUTH_SECRET_LENGTH = 32
_DISALLOWED_SECRET_PREFIXES = ("replace_with_", "changeme", "dev-secret", "test-secret")


@lru_cache(maxsize=1)
def _ephemeral_test_secret() -> str:
    """Return a process-local random signing secret for isolated app_env='test' runs."""
    return secrets.token_urlsafe(32)


def _default_env_file() -> Path | None:
    """Return workspace root .env path if present, avoiding hard failures in CI/tests."""
    candidate = Path(__file__).resolve().parents[4] / ".env"
    return candidate if candidate.is_file() else None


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

    database_url: SecretStr = Field(
        default=SecretStr("postgresql+psycopg://sentinelx:local_dev_only@localhost:5433/sentinelx")
    )
    redis_url: SecretStr = Field(default=SecretStr("redis://localhost:6379/0"))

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
    max_request_body_bytes: int = Field(default=65536, ge=1024, le=1048576)

    @field_validator("cors_origins", mode="before")
    @classmethod
    def parse_cors_origins(cls, value: object) -> list[str]:
        """Accept either a comma-separated string or a list of origins."""
        if isinstance(value, str):
            origins = [item.strip() for item in value.split(",") if item.strip()]
            return origins or ["http://localhost:3000"]
        if isinstance(value, list):
            return [str(item).strip() for item in value if str(item).strip()]
        raise ValueError("cors_origins must be a list or comma-separated string")

    @field_validator("cors_origins")
    @classmethod
    def reject_wildcard_origin(cls, origins: list[str]) -> list[str]:
        """Disallow wildcard CORS origins when credentialed requests are enabled."""
        if "*" in origins:
            raise ValueError("Wildcard '*' CORS origin is not permitted")
        return origins

    @model_validator(mode="after")
    def validate_security_settings(self) -> "Settings":
        """Fail closed when auth secrets or secure cookie settings are invalid."""
        if self.auth_secret_key is None:
            if self.app_env == "test":
                self.auth_secret_key = SecretStr(_ephemeral_test_secret())
            else:
                raise ValueError("AUTH_SECRET_KEY must be configured when app_env is not 'test'")
        else:
            raw_secret = self.auth_secret_key.get_secret_value().strip()
            lowered = raw_secret.lower()
            if len(raw_secret) < MIN_AUTH_SECRET_LENGTH:
                raise ValueError(
                    f"AUTH_SECRET_KEY must be at least {MIN_AUTH_SECRET_LENGTH} characters"
                )
            if any(lowered.startswith(prefix) for prefix in _DISALLOWED_SECRET_PREFIXES):
                raise ValueError("AUTH_SECRET_KEY must not use a placeholder value")
            self.auth_secret_key = SecretStr(raw_secret)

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


@lru_cache
def get_settings() -> Settings:
    """Return a cached Settings instance."""
    return Settings()
