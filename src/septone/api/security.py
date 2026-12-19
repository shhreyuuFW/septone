"""Argon2id password hashing, CSPRNG tokens, CSRF checks, and security headers middleware."""

from __future__ import annotations

import hashlib
import hmac
import secrets
from typing import Literal

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from pydantic import BaseModel, ConfigDict
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.requests import Request
from starlette.responses import Response

from septone.api.schemas import PlatformRole

SESSION_COOKIE_NAME = "septone_session"
CSRF_HEADER_NAME = "X-CSRF-Token"
API_KEY_PREFIX = "spt_"

_PASSWORD_HASHER = PasswordHasher()


class AuthenticatedPrincipal(BaseModel):
    """Authenticated user or CI API key principal resolved per request."""

    model_config = ConfigDict(frozen=True)

    user_id: str
    email: str
    role: PlatformRole
    auth_method: Literal["session", "api_key"]
    csrf_token: str | None = None


def hash_password(password: str) -> str:
    """Hash a password with Argon2id."""
    return _PASSWORD_HASHER.hash(password)


def verify_password(password: str, password_hash: str) -> bool:
    """Verify a password against an Argon2id hash using constant-time comparison."""
    try:
        return bool(_PASSWORD_HASHER.verify(password_hash, password))
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def generate_session_token() -> str:
    """Generate a 256-bit CSPRNG opaque session token."""
    return secrets.token_urlsafe(32)


def generate_csrf_token() -> str:
    """Generate a 256-bit CSPRNG CSRF synchronizer token."""
    return secrets.token_urlsafe(32)


def generate_api_key() -> tuple[str, str, str]:
    """Generate a `spt_...` API key returning `(full_key, display_prefix, sha256_hash)`."""
    raw_secret = secrets.token_urlsafe(32)
    full_key = f"{API_KEY_PREFIX}{raw_secret}"
    display_prefix = full_key[:12]
    return full_key, display_prefix, hash_token(full_key)


def hash_token(token: str) -> str:
    """Return SHA-256 hex digest of a high-entropy bearer/session/API token."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def verify_csrf_token(expected: str, provided: str | None) -> bool:
    """Constant-time CSRF synchronizer token verification."""
    if not provided:
        return False
    return hmac.compare_digest(expected.encode("utf-8"), provided.encode("utf-8"))


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """Applies defensive HTTP response headers across all control-plane endpoints."""

    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; frame-ancestors 'none'; object-src 'none'",
        )
        if request.url.scheme == "https":
            response.headers.setdefault(
                "Strict-Transport-Security",
                "max-age=31536000; includeSubDomains",
            )
        if request.url.path.startswith("/api/"):
            response.headers.setdefault("Cache-Control", "no-store")
        return response
