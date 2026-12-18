"""Tests for health checks and configuration validation."""

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError
from sqlalchemy.engine import Engine

from sentinelx_api.config import Settings
from sentinelx_api.main import create_app


def test_liveness_returns_ok() -> None:
    app = create_app(Settings(app_env="test"))
    client = TestClient(app)

    response = client.get("/healthz")

    assert response.status_code == 200
    assert response.json() == {"status": "ok", "database": None}
    assert "X-Request-ID" in response.headers


def test_readiness_returns_ok_when_database_healthy(monkeypatch: pytest.MonkeyPatch) -> None:
    app = create_app(Settings(app_env="test"))
    monkeypatch.setattr("sentinelx_api.api.v1.health.check_database_health", lambda _e: True)
    client = TestClient(app)

    response = client.get("/api/v1/health")

    assert response.status_code == 200
    assert response.json() == {"status": "ok", "database": "ok"}


def test_readiness_returns_503_without_leaking_credentials(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    secret_url = "postgresql+psycopg://sentinelx:super_secret_pw@localhost:5433/sentinelx"
    settings = Settings(app_env="test", database_url=secret_url)
    app = create_app(settings)

    def _failing_check(_engine: Engine) -> bool:
        return False

    monkeypatch.setattr("sentinelx_api.api.v1.health.check_database_health", _failing_check)
    client = TestClient(app)

    response = client.get("/api/v1/health")

    assert response.status_code == 503
    assert response.json() == {"status": "degraded", "database": "unavailable"}
    assert "super_secret_pw" not in response.text


def test_settings_rejects_wildcard_cors_origin() -> None:
    with pytest.raises(ValidationError):
        Settings(cors_origins="*")


def test_settings_parses_comma_separated_cors_origins() -> None:
    settings = Settings(cors_origins="http://localhost:3000, https://app.example.com")
    assert settings.cors_origins == ["http://localhost:3000", "https://app.example.com"]
