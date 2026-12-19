"""Target authentication profile models, role matrix, and AES-256-GCM vault helpers."""

from __future__ import annotations

import json
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, SecretStr, ValidationError

from septone.security.vault import CredentialVault

_AUTH_PROFILE_AAD = "septone-auth-profile"


class AuthError(ValueError):
    """Raised when auth profile configuration, login flow, or JWT/OIDC parsing fails."""


class AuthProfileKind(StrEnum):
    """Supported target API authentication strategies."""

    ANONYMOUS = "anonymous"
    BEARER = "bearer"
    API_KEY = "api_key"
    COOKIE_CSRF = "cookie_csrf"
    LOGIN_FLOW = "login_flow"
    OAUTH2_CLIENT_CREDENTIALS = "oauth2_client_credentials"


class LoginStep(BaseModel):
    """Single HTTP step in a declarative multi-step login flow."""

    model_config = ConfigDict(frozen=True)

    method: str = "POST"
    url: str
    headers: dict[str, str] = Field(default_factory=dict)
    json_body: dict[str, Any] | None = None
    form_body: dict[str, str] | None = None
    token_json_path: str | None = None
    token_header: str = "Authorization"  # noqa: S105
    token_prefix: str = "Bearer "  # noqa: S105
    csrf_cookie_name: str | None = None
    csrf_header_name: str = "X-CSRF-Token"


class OAuth2ClientCredentialsConfig(BaseModel):
    """OAuth2 client_credentials grant configuration for service authentication."""

    model_config = ConfigDict(frozen=True)

    token_url: str
    client_id: str
    client_secret: SecretStr
    scope: str = ""
    audience: str | None = None


class TargetAuthProfile(BaseModel):
    """Authentication identity and tenant context for a target API scan."""

    model_config = ConfigDict(frozen=True)

    name: str
    role: str = "user"
    tenant_id: str = "default"
    kind: AuthProfileKind = AuthProfileKind.ANONYMOUS
    bearer_token: SecretStr | None = None
    api_key_name: str = "X-API-Key"
    api_key_value: SecretStr | None = None
    api_key_in: Literal["header", "query"] = "header"
    cookies: dict[str, SecretStr] = Field(default_factory=dict)
    csrf_header_name: str = "X-CSRF-Token"
    csrf_token: SecretStr | None = None
    login_steps: tuple[LoginStep, ...] = ()
    oauth2: OAuth2ClientCredentialsConfig | None = None
    extra_headers: dict[str, str] = Field(default_factory=dict)

    def redacted_summary(self) -> dict[str, Any]:
        """Return a non-secret representation safe for logging or UI display."""
        return {
            "name": self.name,
            "role": self.role,
            "tenant_id": self.tenant_id,
            "kind": self.kind.value,
            "bearer_token_configured": self.bearer_token is not None,
            "api_key_name": self.api_key_name,
            "api_key_in": self.api_key_in,
            "api_key_configured": self.api_key_value is not None,
            "cookie_names": sorted(self.cookies.keys()),
            "csrf_header_name": self.csrf_header_name,
            "csrf_token_configured": self.csrf_token is not None,
            "login_step_count": len(self.login_steps),
            "oauth2_configured": self.oauth2 is not None,
            "extra_header_names": sorted(self.extra_headers.keys()),
        }


class RoleMatrix(BaseModel):
    """Collection of role- and tenant-scoped authentication profiles."""

    model_config = ConfigDict(frozen=True)

    profiles: tuple[TargetAuthProfile, ...] = ()

    def get_profile(self, name: str) -> TargetAuthProfile | None:
        """Look up a profile by exact name."""
        for profile in self.profiles:
            if profile.name == name:
                return profile
        return None

    def by_tenant(self, tenant_id: str) -> list[TargetAuthProfile]:
        """Return all profiles belonging to a given tenant ID."""
        return [profile for profile in self.profiles if profile.tenant_id == tenant_id]


def encrypt_auth_profile(profile: TargetAuthProfile, vault: CredentialVault) -> str:
    """Serialize a TargetAuthProfile with secrets unwrapped and encrypt via AES-256-GCM."""
    payload = profile.model_dump(mode="json")
    payload["bearer_token"] = (
        profile.bearer_token.get_secret_value() if profile.bearer_token is not None else None
    )
    payload["api_key_value"] = (
        profile.api_key_value.get_secret_value() if profile.api_key_value is not None else None
    )
    payload["csrf_token"] = (
        profile.csrf_token.get_secret_value() if profile.csrf_token is not None else None
    )
    payload["cookies"] = {k: v.get_secret_value() for k, v in profile.cookies.items()}
    if profile.oauth2 is not None:
        payload["oauth2"]["client_secret"] = profile.oauth2.client_secret.get_secret_value()

    return vault.encrypt_str(json.dumps(payload), aad=_AUTH_PROFILE_AAD)


def decrypt_auth_profile(token: str, vault: CredentialVault) -> TargetAuthProfile:
    """Decrypt and validate a vault-protected TargetAuthProfile envelope."""
    plaintext = vault.decrypt_str(token, aad=_AUTH_PROFILE_AAD)
    try:
        raw = json.loads(plaintext)
        return TargetAuthProfile.model_validate(raw)
    except (json.JSONDecodeError, ValidationError) as exc:
        raise AuthError(f"Decrypted auth profile payload is invalid: {exc}") from exc
