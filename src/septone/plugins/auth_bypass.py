"""Unauthenticated protected endpoint check (`SPT-AUTH-001`)."""

from __future__ import annotations

import json
import time
from typing import Any

import httpx

from septone.core.config import SafetyProfile
from septone.models.finding import (
    Confidence,
    ControlReference,
    Evidence,
    Finding,
    HttpTransaction,
    Severity,
)
from septone.models.operation import OperationNode, ProtocolType
from septone.plugins.base import CheckPlugin

_SAFE_ACTIVE_METHODS: frozenset[str] = frozenset({"GET", "HEAD", "OPTIONS"})
_AUTH_ERROR_MARKERS: tuple[str, ...] = (
    "unauth",
    "forbidden",
    "login",
    "token",
    "missing",
    "invalid",
    "access denied",
    "credential",
)
_AUTH_ERROR_KEYS: frozenset[str] = frozenset({"error", "detail", "message", "status", "code"})


def _is_html_login_form(content_type: str, body: str) -> bool:
    """Detect HTML login/redirect forms returned with 200 OK."""
    lower_ct = content_type.lower()
    lower_body = body.lower()
    if "text/html" in lower_ct or "<html" in lower_body or "<!doctype html" in lower_body:
        if "<form" in lower_body or "login" in lower_body or "sign in" in lower_body:
            return True
    return False


def _is_json_auth_error_envelope(parsed: Any) -> bool:
    """Return True if a JSON 2xx payload is actually an auth-failure envelope."""
    if not isinstance(parsed, dict) or not parsed:
        return False
    keys = {str(k).lower() for k in parsed}
    if not keys.issubset(_AUTH_ERROR_KEYS):
        return False
    serialized = json.dumps(parsed).lower()
    return any(marker in serialized for marker in _AUTH_ERROR_MARKERS)


class UnauthenticatedProtectedEndpointCheck(CheckPlugin):
    """Verify endpoints marked as requiring auth actually reject unauthenticated calls."""

    rule_id = "SPT-AUTH-001"
    name = "Unauthenticated Access to Protected Endpoint"
    description = (
        "Checks whether an operation declared with security requirements in the API "
        "specification responds with substantive data when called without credentials."
    )
    min_safety_profile = SafetyProfile.SAFE_ACTIVE
    supported_protocols = frozenset({ProtocolType.REST})

    async def execute(
        self,
        operation: OperationNode,
        client: httpx.AsyncClient,
        safety_profile: SafetyProfile,
    ) -> list[Finding]:
        if safety_profile is SafetyProfile.PASSIVE:
            return []
        if not operation.requires_auth:
            return []

        method = operation.method.upper()
        if safety_profile is SafetyProfile.SAFE_ACTIVE and method not in _SAFE_ACTIVE_METHODS:
            return []

        resolved_path = operation.resolved_path()
        url = f"{operation.base_url.rstrip('/')}{resolved_path}"
        request_headers = {"Accept": "application/json"}

        start = time.perf_counter()
        response = await client.request(
            method=method,
            url=url,
            headers=request_headers,
            follow_redirects=False,
        )
        elapsed_ms = round((time.perf_counter() - start) * 1000.0, 2)

        if not (200 <= response.status_code < 300):
            return []

        body_text = response.text or ""
        if method != "HEAD" and not body_text.strip():
            return []

        content_type = response.headers.get("content-type", "")
        if _is_html_login_form(content_type, body_text):
            return []

        confidence = Confidence.FIRM
        parsed_json: Any = None
        is_json = "json" in content_type.lower() or body_text.lstrip().startswith(("{", "["))
        if is_json and body_text.strip():
            try:
                parsed_json = response.json()
            except ValueError:
                parsed_json = None

            if parsed_json is not None:
                if _is_json_auth_error_envelope(parsed_json):
                    return []
                if isinstance(parsed_json, list) and len(parsed_json) > 0:
                    confidence = Confidence.CONFIRMED
                elif isinstance(parsed_json, dict) and len(parsed_json) > 0:
                    confidence = Confidence.CONFIRMED
                else:
                    return []
        elif "text/html" in content_type.lower():
            # Avoid false positives on generic HTML pages returned by SPA catch-alls
            return []

        transaction = HttpTransaction(
            method=method,
            url=url,
            request_headers=request_headers,
            status_code=response.status_code,
            response_headers={k.lower(): v for k, v in response.headers.items()},
            response_body_preview=body_text[:1000],
            elapsed_ms=elapsed_ms,
        )

        schemes_text = ", ".join(operation.security_schemes) or "declared security"
        evidence = Evidence(
            summary=(
                f"Unauthenticated {method} {resolved_path} returned HTTP {response.status_code} "
                f"with substantive response body despite requiring {schemes_text}."
            ),
            transactions=(transaction,),
            details={
                "security_schemes": list(operation.security_schemes),
                "status_code": response.status_code,
                "content_type": content_type,
                "body_length": len(body_text),
            },
        )

        controls = (
            ControlReference(
                framework="OWASP API Top 10 (2023)",
                control_id="API2:2023",
                title="Broken Authentication",
            ),
            ControlReference(
                framework="OWASP ASVS",
                control_id="V2.1",
                title="Password and Authentication Verification Requirements",
            ),
            ControlReference(
                framework="CWE",
                control_id="CWE-306",
                title="Missing Authentication for Critical Function",
            ),
        )

        return [
            Finding(
                rule_id=self.rule_id,
                title=(
                    f"Unauthenticated access permitted on protected endpoint "
                    f"{method} {operation.path}"
                ),
                description=(
                    f"Operation '{operation.operation_id}' ({method} {operation.path}) declares "
                    f"authentication requirements ({schemes_text}), but an unauthenticated "
                    f"request succeeded with HTTP {response.status_code}."
                ),
                severity=Severity.HIGH,
                confidence=confidence,
                operation_id=operation.operation_id,
                endpoint=operation.path,
                method=method,
                protocol=operation.protocol,
                evidence=evidence,
                remediation=(
                    "Enforce authentication middleware/dependencies on this route before "
                    "executing business logic and return HTTP 401/403 for unauthenticated callers."
                ),
                cwe_id="CWE-306",
                control_references=controls,
            )
        ]
