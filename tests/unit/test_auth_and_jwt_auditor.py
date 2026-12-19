"""Unit tests for TargetAuthProfile, AuthSessionManager, and passive JWT/OIDC auditing."""

from __future__ import annotations

import base64
import json
from pathlib import Path
from typing import Any

import httpx
import pytest
from pydantic import SecretStr
from typer.testing import CliRunner

from septone.auth import (
    AuthError,
    AuthProfileKind,
    AuthSessionManager,
    LoginStep,
    OAuth2ClientCredentialsConfig,
    RoleMatrix,
    TargetAuthProfile,
    audit_jwt_token,
    audit_jwt_tokens,
    audit_oidc_configuration,
    decode_jwt_unverified,
    decrypt_auth_profile,
    encrypt_auth_profile,
)
from septone.cli.main import app
from septone.security.vault import CredentialVault


def _b64url_json(obj: dict[str, Any]) -> str:
    raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _make_fake_jwt(header: dict[str, Any], payload: dict[str, Any], sig: str = "sig123") -> str:
    return f"{_b64url_json(header)}.{_b64url_json(payload)}.{sig}"


def test_auth_profile_redaction_role_matrix_and_vault_roundtrip() -> None:
    vault = CredentialVault(CredentialVault.generate_master_key())
    profile = TargetAuthProfile(
        name="tenant-a-admin",
        role="admin",
        tenant_id="tenant-a",
        kind=AuthProfileKind.OAUTH2_CLIENT_CREDENTIALS,
        bearer_token=SecretStr("super-secret-bearer"),
        api_key_value=SecretStr("super-secret-apikey"),
        cookies={"sid": SecretStr("super-secret-cookie")},
        csrf_token=SecretStr("super-secret-csrf"),
        oauth2=OAuth2ClientCredentialsConfig(
            token_url="https://idp.example.test/oauth/token",  # noqa: S106
            client_id="client-a",
            client_secret=SecretStr("super-secret-oauth"),
            scope="read write",
        ),
        extra_headers={"X-Tenant": "tenant-a"},
    )

    summary = json.dumps(profile.redacted_summary())
    assert "super-secret-bearer" not in summary
    assert "super-secret-apikey" not in summary
    assert "super-secret-cookie" not in summary
    assert "super-secret-csrf" not in summary
    assert "super-secret-oauth" not in summary

    envelope = encrypt_auth_profile(profile, vault)
    restored = decrypt_auth_profile(envelope, vault)
    assert restored.bearer_token is not None
    assert restored.bearer_token.get_secret_value() == "super-secret-bearer"
    assert restored.api_key_value is not None
    assert restored.api_key_value.get_secret_value() == "super-secret-apikey"
    assert restored.cookies["sid"].get_secret_value() == "super-secret-cookie"
    assert restored.csrf_token is not None
    assert restored.csrf_token.get_secret_value() == "super-secret-csrf"
    assert restored.oauth2 is not None
    assert restored.oauth2.client_secret.get_secret_value() == "super-secret-oauth"

    matrix = RoleMatrix(
        profiles=(
            profile,
            TargetAuthProfile(name="tenant-b-user", role="user", tenant_id="tenant-b"),
        )
    )
    assert matrix.get_profile("tenant-a-admin") == profile
    assert matrix.get_profile("missing") is None
    assert len(matrix.by_tenant("tenant-b")) == 1


async def test_session_manager_static_modes() -> None:
    bearer_mgr = AuthSessionManager(
        TargetAuthProfile(
            name="b",
            kind=AuthProfileKind.BEARER,
            bearer_token=SecretStr("tok-123"),
        )
    )
    apikey_q_mgr = AuthSessionManager(
        TargetAuthProfile(
            name="k",
            kind=AuthProfileKind.API_KEY,
            api_key_name="api_key",
            api_key_value=SecretStr("k-999"),
            api_key_in="query",
        )
    )
    cookie_mgr = AuthSessionManager(
        TargetAuthProfile(
            name="c",
            kind=AuthProfileKind.COOKIE_CSRF,
            cookies={"session": SecretStr("sess-val")},
            csrf_token=SecretStr("csrf-val"),
        )
    )

    async with httpx.AsyncClient(
        transport=httpx.MockTransport(lambda _r: httpx.Response(200))
    ) as client:
        await bearer_mgr.ensure_authenticated(client)
        assert bearer_mgr.extract_bearer_token() == "tok-123"

        await apikey_q_mgr.ensure_authenticated(client)
        _, _, params = apikey_q_mgr.build_request_auth()
        assert params == {"api_key": "k-999"}

        await cookie_mgr.ensure_authenticated(client)
        headers, cookies, _ = cookie_mgr.build_request_auth()
        assert cookies == {"session": "sess-val"}
        assert headers["X-CSRF-Token"] == "csrf-val"


async def test_session_manager_login_flow_and_oauth2_401_retry() -> None:
    login_profile = TargetAuthProfile(
        name="login-user",
        kind=AuthProfileKind.LOGIN_FLOW,
        login_steps=(
            LoginStep(
                url="/auth/login",
                json_body={"user": "alice", "password": "pw"},
                token_json_path="data.access_token",  # noqa: S106
                csrf_cookie_name="csrf_token",
            ),
        ),
    )

    def _login_handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/auth/login":
            return httpx.Response(
                200,
                headers={"Set-Cookie": "csrf_token=xyz; Path=/"},
                json={"data": {"access_token": "jwt-step-1"}},
            )
        assert req.headers.get("authorization") == "Bearer jwt-step-1"
        assert req.headers.get("x-csrf-token") == "xyz"
        return httpx.Response(200, json={"ok": True})

    login_mgr = AuthSessionManager(login_profile, base_url="https://api.example.test")
    async with httpx.AsyncClient(transport=httpx.MockTransport(_login_handler)) as client:
        resp = await login_mgr.send_authenticated(
            client,
            "GET",
            "https://api.example.test/api/profile",
        )
        assert resp.status_code == 200

    # OAuth2 client credentials + single-retry refresh on 401
    token_calls = 0
    api_calls = 0

    def _oauth_handler(req: httpx.Request) -> httpx.Response:
        nonlocal token_calls, api_calls
        if req.url.path == "/oauth/token":
            token_calls += 1
            return httpx.Response(
                200,
                json={"access_token": f"tok-v{token_calls}", "expires_in": 3600},
            )
        api_calls += 1
        if req.headers.get("authorization") == "Bearer tok-v1":
            return httpx.Response(401, json={"error": "expired"})
        assert req.headers.get("authorization") == "Bearer tok-v2"
        return httpx.Response(200, json={"ok": True})

    oauth_profile = TargetAuthProfile(
        name="svc",
        kind=AuthProfileKind.OAUTH2_CLIENT_CREDENTIALS,
        oauth2=OAuth2ClientCredentialsConfig(
            token_url="/oauth/token",  # noqa: S106
            client_id="svc-id",
            client_secret=SecretStr("svc-secret"),
            scope="api.read",
        ),
    )
    oauth_mgr = AuthSessionManager(oauth_profile, base_url="https://api.example.test")
    async with httpx.AsyncClient(transport=httpx.MockTransport(_oauth_handler)) as client:
        resp = await oauth_mgr.send_authenticated(
            client,
            "GET",
            "https://api.example.test/api/orders",
        )
        assert resp.status_code == 200
        assert token_calls == 2
        assert api_calls == 2


def test_passive_jwt_auditor_flags_weak_and_accepts_hardened() -> None:
    now = 1_700_000_000
    weak_jwt = _make_fake_jwt(
        {"alg": "none", "jku": "https://evil.example/jwks.json", "kid": "../../key"},
        {"sub": "1", "email": "alice@example.com", "password": "secret"},
        sig="",
    )
    decoded = decode_jwt_unverified(f"Bearer {weak_jwt}")
    assert decoded.algorithm == "none"
    assert decoded.has_signature is False

    findings = audit_jwt_token(weak_jwt, now_timestamp=now)
    rule_ids = {f.rule_id for f in findings}
    assert {
        "SPT-JWT-001",
        "SPT-JWT-002",
        "SPT-JWT-004",
        "SPT-JWT-005",
        "SPT-JWT-006",
    }.issubset(rule_ids)
    # Raw email or password value must never leak into evidence summaries
    for f in findings:
        assert "alice@example.com" not in f.evidence.summary
        assert "secret" not in f.evidence.summary
        assert f.cvss_score is not None

    long_ttl_jwt = _make_fake_jwt(
        {"alg": "RS256", "kid": "key-1"},
        {"sub": "1", "iat": now, "exp": now + 172_800, "iss": "https://idp", "aud": "api"},
    )
    ttl_res = audit_jwt_tokens([long_ttl_jwt])
    assert [f.rule_id for f in ttl_res.findings] == ["SPT-JWT-003"]

    hardened_jwt = _make_fake_jwt(
        {"alg": "RS256", "kid": "key-2026"},
        {"sub": "1", "iat": now, "exp": now + 900, "iss": "https://idp", "aud": "api"},
    )
    assert audit_jwt_token(hardened_jwt, now_timestamp=now) == []

    with pytest.raises(AuthError, match="3-part JWT"):
        decode_jwt_unverified("not-a-jwt")


def test_passive_oidc_auditor_and_cli_lint(tmp_path: Path) -> None:
    flawed_oidc: dict[str, Any] = {
        "issuer": "http://auth.prod.example.com",
        "authorization_endpoint": "http://auth.prod.example.com/authorize",
        "token_endpoint": "https://auth.prod.example.com/token",
        "response_types_supported": ["code", "id_token token"],
        "grant_types_supported": ["authorization_code", "password"],
        "code_challenge_methods_supported": ["plain"],
        "id_token_signing_alg_values_supported": ["RS256", "none"],
    }
    res = audit_oidc_configuration(flawed_oidc)
    assert {f.rule_id for f in res.findings} == {
        "SPT-OAUTH-001",
        "SPT-OAUTH-002",
        "SPT-OAUTH-003",
        "SPT-OAUTH-004",
    }
    assert all(f.cvss_score is not None for f in res.findings)

    hardened_oidc: dict[str, Any] = {
        "issuer": "https://auth.example.com",
        "authorization_endpoint": "https://auth.example.com/authorize",
        "token_endpoint": "https://auth.example.com/token",
        "jwks_uri": "https://auth.example.com/.well-known/jwks.json",
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "code_challenge_methods_supported": ["S256"],
        "id_token_signing_alg_values_supported": ["RS256", "ES256"],
    }
    assert audit_oidc_configuration(hardened_oidc).findings == []

    runner = CliRunner()
    flawed_file = tmp_path / "oidc_bad.json"
    flawed_file.write_text(json.dumps(flawed_oidc), encoding="utf-8")
    hardened_file = tmp_path / "oidc_good.json"
    hardened_file.write_text(json.dumps(hardened_oidc), encoding="utf-8")
    sarif_out = tmp_path / "oidc.sarif"

    fail_res = runner.invoke(
        app,
        ["lint", "--oidc-config", str(flawed_file), "--sarif", str(sarif_out), "--fail-on", "high"],
    )
    assert fail_res.exit_code == 1
    assert sarif_out.is_file()
    assert "SPT-OAUTH-001" in fail_res.output

    pass_res = runner.invoke(
        app,
        ["lint", "--oidc-config", str(hardened_file), "--fail-on", "low"],
    )
    assert pass_res.exit_code == 0

    conflict_res = runner.invoke(
        app,
        ["lint", "--oidc-config", str(hardened_file), "--openapi", "spec.yaml"],
    )
    assert conflict_res.exit_code == 2
