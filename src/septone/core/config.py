"""Typed runtime configuration for Septone v3."""

from enum import StrEnum
from urllib.parse import urlsplit, urlunsplit

from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class SafetyProfile(StrEnum):
    """Execution safety profile governing allowed probe behavior."""

    PASSIVE = "passive"
    SAFE_ACTIVE = "safe-active"
    AGGRESSIVE = "aggressive"


class DeploymentMode(StrEnum):
    """Runtime mode for Septone execution."""

    LOCAL_CLI = "local-cli"
    TEAM_PLATFORM = "team-platform"


class SeptoneSettings(BaseSettings):
    """Global settings loaded from environment variables (`SEPTONE_*`) and `.env`."""

    model_config = SettingsConfigDict(
        env_prefix="SEPTONE_",
        env_file=".env",
        extra="ignore",
    )

    deployment_mode: DeploymentMode = DeploymentMode.LOCAL_CLI
    safety_profile: SafetyProfile = SafetyProfile.SAFE_ACTIVE
    database_url: str = "sqlite+aiosqlite:///./septone.db"
    log_level: str = "INFO"
    request_timeout_seconds: float = Field(default=15.0, ge=1.0, le=120.0)
    max_concurrency: int = Field(default=10, ge=1, le=100)
    rate_limit_rps: float = Field(default=0.0, ge=0.0, le=1000.0)
    allow_remote_refs: bool = False
    regex_timeout_seconds: float = Field(default=0.5, ge=0.05, le=5.0)
    verify_ssl: bool = True
    allowed_cidrs: tuple[str, ...] = ()
    max_redirects: int = Field(default=5, ge=0, le=20)
    cors_origins: tuple[str, ...] = ("http://localhost:5173",)
    session_ttl_seconds: int = Field(default=28_800, ge=300, le=604_800)
    cookie_secure: bool = True
    master_key: SecretStr | None = None
    pii_hmac_key: SecretStr | None = None

    def redacted_summary(self) -> dict[str, object]:
        """Return a non-secret summary of active configuration settings."""
        return {
            "deployment_mode": self.deployment_mode.value,
            "safety_profile": self.safety_profile.value,
            "database_url": _redact_url_credentials(self.database_url),
            "log_level": self.log_level,
            "request_timeout_seconds": self.request_timeout_seconds,
            "max_concurrency": self.max_concurrency,
            "rate_limit_rps": self.rate_limit_rps,
            "allow_remote_refs": self.allow_remote_refs,
            "regex_timeout_seconds": self.regex_timeout_seconds,
            "verify_ssl": self.verify_ssl,
            "allowed_cidrs": self.allowed_cidrs,
            "max_redirects": self.max_redirects,
            "cors_origins": self.cors_origins,
            "cookie_secure": self.cookie_secure,
            "master_key_configured": self.master_key is not None,
            "pii_hmac_key_configured": self.pii_hmac_key is not None,
        }


def _redact_url_credentials(raw_url: str) -> str:
    """Mask any username/password embedded in a database or service URL."""
    try:
        parsed = urlsplit(raw_url)
    except ValueError:
        return "<invalid-url>"

    if parsed.password is None and parsed.username is None:
        return raw_url

    host = parsed.hostname or ""
    if parsed.port is not None:
        host = f"{host}:{parsed.port}"
    user = parsed.username or ""
    netloc = f"{user}:***@{host}" if user else f"***@{host}"
    return urlunsplit((parsed.scheme, netloc, parsed.path, parsed.query, parsed.fragment))
