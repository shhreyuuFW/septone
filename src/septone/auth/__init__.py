"""Target authentication session management and passive JWT/OIDC auditing."""

from septone.auth.jwt_auditor import (
    MAX_OIDC_CONFIG_BYTES,
    DecodedJwt,
    audit_jwt_token,
    audit_jwt_tokens,
    audit_oidc_configuration,
    audit_oidc_file,
    decode_jwt_unverified,
)
from septone.auth.models import (
    AuthError,
    AuthProfileKind,
    LoginStep,
    OAuth2ClientCredentialsConfig,
    RoleMatrix,
    TargetAuthProfile,
    decrypt_auth_profile,
    encrypt_auth_profile,
)
from septone.auth.session import AuthSessionManager

__all__ = [
    "MAX_OIDC_CONFIG_BYTES",
    "AuthError",
    "AuthProfileKind",
    "AuthSessionManager",
    "DecodedJwt",
    "LoginStep",
    "OAuth2ClientCredentialsConfig",
    "RoleMatrix",
    "TargetAuthProfile",
    "audit_jwt_token",
    "audit_jwt_tokens",
    "audit_oidc_configuration",
    "audit_oidc_file",
    "decode_jwt_unverified",
    "decrypt_auth_profile",
    "encrypt_auth_profile",
]
