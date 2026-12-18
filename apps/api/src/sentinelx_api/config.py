"""Application configuration loaded from environment variables."""

from functools import lru_cache
from pathlib import Path
from typing import Annotated, Literal

from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict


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


@lru_cache
def get_settings() -> Settings:
    """Return a cached Settings instance."""
    return Settings()
