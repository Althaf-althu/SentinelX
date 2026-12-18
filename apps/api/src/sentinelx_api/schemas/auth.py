"""Pydantic schemas for HTTP authentication endpoints."""

import uuid
from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field


class LoginRequest(BaseModel):
    """Credentials payload for POST /api/v1/auth/login."""

    model_config = ConfigDict(extra="forbid")

    email: str = Field(..., min_length=1, max_length=320)
    password: str = Field(..., min_length=1, max_length=256)


class AuthenticatedUserResponse(BaseModel):
    """Public user profile fields (never includes password hashes or tokens)."""

    id: uuid.UUID
    email: str
    display_name: str
    is_active: bool
    is_platform_admin: bool


class LoginResponse(BaseModel):
    """Response returned on successful authentication (JWT delivered via HttpOnly cookie)."""

    user: AuthenticatedUserResponse
    session_expires_at: datetime


class AuthMeResponse(BaseModel):
    """Current authenticated user and session metadata for GET /api/v1/auth/me."""

    id: uuid.UUID
    email: str
    display_name: str
    is_active: bool
    is_platform_admin: bool
    session_id: uuid.UUID
    session_expires_at: datetime


class LogoutResponse(BaseModel):
    """Confirmation returned on POST /api/v1/auth/logout."""

    detail: str


class RevokeAllSessionsResponse(BaseModel):
    """Summary returned on POST /api/v1/auth/sessions/revoke-all."""

    revoked_count: int
