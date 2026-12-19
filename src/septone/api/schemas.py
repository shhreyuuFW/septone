"""Strict Pydantic v2 request/response schemas for the FastAPI control plane."""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from septone.core.config import SafetyProfile
from septone.models.finding import TriageState


class PlatformRole(StrEnum):
    """RBAC role hierarchy for Septone Team Platform mode."""

    VIEWER = "viewer"
    ANALYST = "analyst"
    ADMIN = "admin"


ROLE_RANK: dict[PlatformRole, int] = {
    PlatformRole.VIEWER: 0,
    PlatformRole.ANALYST: 1,
    PlatformRole.ADMIN: 2,
}


class JobStatus(StrEnum):
    """Lifecycle states of a DB-backed scan/lint job."""

    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


class JobKind(StrEnum):
    """Supported background job types."""

    SCAN = "scan"
    LINT_OPENAPI = "lint_openapi"
    LINT_GRAPHQL = "lint_graphql"
    LINT_OIDC = "lint_oidc"


class BootstrapRequest(BaseModel):
    """Initial admin account creation request (only allowed when 0 users exist)."""

    model_config = ConfigDict(extra="forbid")

    email: str = Field(min_length=3, max_length=320)
    password: str = Field(min_length=12, max_length=256)


class LoginRequest(BaseModel):
    """Email/password authentication request."""

    model_config = ConfigDict(extra="forbid")

    email: str = Field(min_length=3, max_length=320)
    password: str = Field(min_length=1, max_length=256)


class CreateUserRequest(BaseModel):
    """Admin-only user creation request."""

    model_config = ConfigDict(extra="forbid")

    email: str = Field(min_length=3, max_length=320)
    password: str = Field(min_length=12, max_length=256)
    role: PlatformRole = PlatformRole.ANALYST


class UserResponse(BaseModel):
    """Non-secret public user representation."""

    model_config = ConfigDict(frozen=True)

    id: str
    email: str
    role: PlatformRole
    is_active: bool
    created_at: datetime


class AuthSessionResponse(BaseModel):
    """Authenticated user profile plus CSRF synchronizer token."""

    model_config = ConfigDict(frozen=True)

    user: UserResponse
    csrf_token: str


class CreateApiKeyRequest(BaseModel):
    """Request to mint a hashed CI API key (`spt_...`)."""

    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=128)
    role: PlatformRole = PlatformRole.ANALYST


class ApiKeyResponse(BaseModel):
    """Non-secret API key metadata."""

    model_config = ConfigDict(frozen=True)

    id: str
    name: str
    key_prefix: str
    role: PlatformRole
    revoked: bool
    created_at: datetime
    last_used_at: datetime | None = None


class CreatedApiKeyResponse(ApiKeyResponse):
    """One-time response containing the plaintext CI API key upon creation."""

    api_key: str


class CreateJobRequest(BaseModel):
    """Request to enqueue a scan or offline lint job into the DB queue."""

    model_config = ConfigDict(extra="forbid")

    job_kind: JobKind
    target_base_url: str | None = Field(default=None, max_length=1024)
    safety_profile: SafetyProfile = SafetyProfile.SAFE_ACTIVE
    openapi_spec: dict[str, Any] | None = None
    graphql_sdl: str | None = None
    oidc_config: dict[str, Any] | None = None
    environment: str = Field(default="production", max_length=64)
    use_builtin_templates: bool = False


class JobResponse(BaseModel):
    """Status snapshot for a DB-backed scan/lint job."""

    model_config = ConfigDict(frozen=True)

    job_id: str
    status: JobStatus
    job_kind: JobKind
    target_base_url: str
    safety_profile: SafetyProfile
    scan_id: str | None = None
    cancel_requested: bool
    progress_completed: int
    progress_total: int
    findings_count: int
    error_message: str | None = None
    created_at: datetime
    started_at: datetime | None = None
    completed_at: datetime | None = None


class UpdateTriageRequest(BaseModel):
    """Request to update persistent fingerprint-keyed triage state."""

    model_config = ConfigDict(extra="forbid")

    triage_state: TriageState
    reason: str = Field(default="", max_length=1000)


class TriageResponse(BaseModel):
    """Persisted triage decision representation."""

    model_config = ConfigDict(frozen=True)

    fingerprint: str
    triage_state: TriageState
    reason: str
    updated_by: str
    updated_at: datetime
