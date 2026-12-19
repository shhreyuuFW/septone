"""Async target authentication session manager with login-flow and OAuth2 refresh."""

from __future__ import annotations

import asyncio
import time
from typing import Any
from urllib.parse import urljoin

import httpx

from septone.auth.models import AuthError, AuthProfileKind, TargetAuthProfile


def _extract_json_path(data: Any, dot_path: str) -> str | None:
    """Resolve a dot-separated key path (e.g. `data.access_token`) from parsed JSON."""
    current: Any = data
    for segment in dot_path.split("."):
        if isinstance(current, dict) and segment in current:
            current = current[segment]
        else:
            return None
    if current is None:
        return None
    if isinstance(current, (str, int, float)):
        return str(current)
    return None


class AuthSessionManager:
    """Maintains authenticated headers, cookies, and query parameters for a target profile."""

    def __init__(self, profile: TargetAuthProfile, *, base_url: str = "") -> None:
        self.profile = profile
        self.base_url = base_url.rstrip("/")
        self._headers: dict[str, str] = {}
        self._cookies: dict[str, str] = {}
        self._query_params: dict[str, str] = {}
        self._initialized = False
        self._expires_at: float | None = None
        self._lock = asyncio.Lock()

    def _resolve_url(self, raw_url: str) -> str:
        cleaned = raw_url.strip()
        if cleaned.lower().startswith(("http://", "https://")):
            return cleaned
        if self.base_url:
            return urljoin(f"{self.base_url}/", cleaned.lstrip("/"))
        return cleaned

    def _reset_state(self) -> None:
        self._headers = dict(self.profile.extra_headers)
        self._cookies = {}
        self._query_params = {}
        self._expires_at = None

    async def _refresh_unlocked(self, client: httpx.AsyncClient) -> None:
        self._reset_state()
        kind = self.profile.kind

        if kind is AuthProfileKind.ANONYMOUS:
            self._initialized = True
            return

        if kind is AuthProfileKind.BEARER:
            if self.profile.bearer_token is None:
                raise AuthError(f"Profile '{self.profile.name}' is missing bearer_token.")
            bearer_val = self.profile.bearer_token.get_secret_value()
            self._headers["Authorization"] = f"Bearer {bearer_val}"
            self._initialized = True
            return

        if kind is AuthProfileKind.API_KEY:
            if self.profile.api_key_value is None:
                raise AuthError(f"Profile '{self.profile.name}' is missing api_key_value.")
            secret = self.profile.api_key_value.get_secret_value()
            if self.profile.api_key_in == "query":
                self._query_params[self.profile.api_key_name] = secret
            else:
                self._headers[self.profile.api_key_name] = secret
            self._initialized = True
            return

        if kind is AuthProfileKind.COOKIE_CSRF:
            for c_name, c_secret in self.profile.cookies.items():
                self._cookies[c_name] = c_secret.get_secret_value()
            if self.profile.csrf_token is not None:
                self._headers[self.profile.csrf_header_name] = (
                    self.profile.csrf_token.get_secret_value()
                )
            self._initialized = True
            return

        if kind is AuthProfileKind.LOGIN_FLOW:
            if not self.profile.login_steps:
                raise AuthError(f"Profile '{self.profile.name}' defines no login_steps.")
            for idx, step in enumerate(self.profile.login_steps):
                step_url = self._resolve_url(step.url)
                merged_headers = {**self._headers, **step.headers}
                response = await client.request(
                    method=step.method.upper(),
                    url=step_url,
                    headers=merged_headers,
                    cookies=self._cookies or None,
                    json=step.json_body,
                    data=step.form_body,
                    follow_redirects=False,
                )
                if not (200 <= response.status_code < 300):
                    raise AuthError(
                        f"Login step {idx} for profile '{self.profile.name}' failed "
                        f"with HTTP {response.status_code}."
                    )

                for c_name, c_val in response.cookies.items():
                    self._cookies[c_name] = c_val

                if step.csrf_cookie_name and step.csrf_cookie_name in self._cookies:
                    self._headers[step.csrf_header_name] = self._cookies[step.csrf_cookie_name]

                if step.token_json_path:
                    try:
                        parsed = response.json()
                    except ValueError as exc:
                        raise AuthError(
                            f"Login step {idx} returned non-JSON body while expecting "
                            f"token at '{step.token_json_path}'."
                        ) from exc
                    extracted = _extract_json_path(parsed, step.token_json_path)
                    if not extracted:
                        raise AuthError(
                            f"Login step {idx} response missing token path "
                            f"'{step.token_json_path}'."
                        )
                    self._headers[step.token_header] = f"{step.token_prefix}{extracted}"

            self._initialized = True
            return

        if kind is AuthProfileKind.OAUTH2_CLIENT_CREDENTIALS:
            cfg = self.profile.oauth2
            if cfg is None:
                raise AuthError(f"Profile '{self.profile.name}' is missing oauth2 configuration.")
            form_data: dict[str, str] = {
                "grant_type": "client_credentials",
                "client_id": cfg.client_id,
                "client_secret": cfg.client_secret.get_secret_value(),
            }
            if cfg.scope:
                form_data["scope"] = cfg.scope
            if cfg.audience:
                form_data["audience"] = cfg.audience

            token_url = self._resolve_url(cfg.token_url)
            response = await client.post(
                token_url,
                data=form_data,
                headers={"Accept": "application/json"},
                follow_redirects=False,
            )
            if not (200 <= response.status_code < 300):
                raise AuthError(
                    f"OAuth2 token request for profile '{self.profile.name}' failed "
                    f"with HTTP {response.status_code}."
                )
            try:
                payload = response.json()
            except ValueError as exc:
                raise AuthError("OAuth2 token endpoint returned invalid JSON.") from exc

            access_token = payload.get("access_token") if isinstance(payload, dict) else None
            if not isinstance(access_token, str) or not access_token:
                raise AuthError("OAuth2 token response missing 'access_token'.")

            self._headers["Authorization"] = f"Bearer {access_token}"
            expires_in = payload.get("expires_in")
            if isinstance(expires_in, (int, float)) and expires_in > 0:
                self._expires_at = time.monotonic() + max(1.0, float(expires_in) - 30.0)
            self._initialized = True
            return

    async def refresh(self, client: httpx.AsyncClient) -> None:
        """Refresh credentials unconditionally under an async lock."""
        async with self._lock:
            await self._refresh_unlocked(client)

    async def ensure_authenticated(self, client: httpx.AsyncClient) -> None:
        """Authenticate lazily if uninitialized or past token expiry."""
        async with self._lock:
            expired = self._expires_at is not None and time.monotonic() >= self._expires_at
            if not self._initialized or expired:
                await self._refresh_unlocked(client)

    def build_request_auth(self) -> tuple[dict[str, str], dict[str, str], dict[str, str]]:
        """Return copies of active `(headers, cookies, query_params)`."""
        return dict(self._headers), dict(self._cookies), dict(self._query_params)

    def extract_bearer_token(self) -> str | None:
        """Extract active Bearer JWT/token string if present in Authorization header."""
        for key, value in self._headers.items():
            if key.lower() == "authorization" and value.lower().startswith("bearer "):
                return value[7:].strip() or None
        return None

    async def send_authenticated(
        self,
        client: httpx.AsyncClient,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        params: dict[str, str] | None = None,
        cookies: dict[str, str] | None = None,
        json_body: Any = None,
        content: bytes | None = None,
    ) -> httpx.Response:
        """Send a request with profile auth and auto-refresh once on HTTP 401."""
        await self.ensure_authenticated(client)

        def _merge() -> tuple[dict[str, str], dict[str, str]]:
            s_headers, s_cookies, s_params = self.build_request_auth()
            merged_headers = {**s_headers, **(headers or {})}
            merged_cookies = {**s_cookies, **(cookies or {})}
            if merged_cookies:
                cookie_header = "; ".join(f"{k}={v}" for k, v in merged_cookies.items())
                existing = merged_headers.get("Cookie") or merged_headers.get("cookie")
                merged_headers["Cookie"] = (
                    f"{existing}; {cookie_header}" if existing else cookie_header
                )
            return merged_headers, {**s_params, **(params or {})}

        req_headers, req_params = _merge()
        response = await client.request(
            method=method.upper(),
            url=url,
            headers=req_headers,
            params=req_params or None,
            json=json_body,
            content=content,
            follow_redirects=False,
        )

        can_refresh = self.profile.kind in {
            AuthProfileKind.LOGIN_FLOW,
            AuthProfileKind.OAUTH2_CLIENT_CREDENTIALS,
        }
        if response.status_code == 401 and can_refresh:
            await self.refresh(client)
            req_headers, req_params = _merge()
            response = await client.request(
                method=method.upper(),
                url=url,
                headers=req_headers,
                params=req_params or None,
                json=json_body,
                content=content,
                follow_redirects=False,
            )

        return response
