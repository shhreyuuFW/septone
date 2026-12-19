"""Passive, read-only JWT and OIDC/OAuth2 configuration auditor."""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import time
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict

from septone.auth.models import AuthError
from septone.compliance import ControlReferenceMapper
from septone.core.config import SafetyProfile
from septone.models.finding import Confidence, Evidence, Finding, Severity
from septone.models.operation import ProtocolType
from septone.models.scan import ScanResult
from septone.security.redactor import PIIRedactor

MAX_OIDC_CONFIG_BYTES = 1 * 1024 * 1024  # 1 MiB

_SENSITIVE_CLAIM_KEYS: frozenset[str] = frozenset(
    {
        "password",
        "password_hash",
        "secret",
        "private_key",
        "ssn",
        "aadhaar",
        "credit_card",
        "cvv",
        "api_key",
    }
)
_OIDC_URL_KEYS: tuple[str, ...] = (
    "issuer",
    "authorization_endpoint",
    "token_endpoint",
    "userinfo_endpoint",
    "jwks_uri",
)


class DecodedJwt(BaseModel):
    """Unverified read-only view of a 3-part JWS/JWT token."""

    model_config = ConfigDict(frozen=True)

    header: dict[str, Any]
    payload: dict[str, Any]
    has_signature: bool
    algorithm: str


def _b64url_decode_json(segment: str, label: str) -> dict[str, Any]:
    padded = segment + ("=" * ((4 - (len(segment) % 4)) % 4))
    try:
        raw = base64.urlsafe_b64decode(padded.encode("ascii"))
        parsed = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeEncodeError, UnicodeDecodeError, binascii.Error) as exc:
        raise AuthError(f"Invalid JWT {label} encoding: {exc}") from exc
    if not isinstance(parsed, dict):
        raise AuthError(f"JWT {label} must decode to a JSON object.")
    return parsed


def _auth_fingerprint(rule_id: str, endpoint: str, operation_id: str) -> str:
    raw = f"{rule_id}|rest|PASSIVE|{endpoint}|{operation_id}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def _is_loopback_host(host: str | None) -> bool:
    if not host:
        return False
    cleaned = host.strip().lower().strip("[]")
    return cleaned in {"localhost", "127.0.0.1", "::1"} or cleaned.endswith(".local")


def decode_jwt_unverified(token: str) -> DecodedJwt:
    """Decode a JWT's header and payload strictly read-only without verifying or forging."""
    cleaned = token.strip()
    if cleaned.lower().startswith("bearer "):
        cleaned = cleaned[7:].strip()

    parts = cleaned.split(".")
    if len(parts) != 3:
        raise AuthError(f"Expected 3-part JWT format (header.payload.signature); got {len(parts)}.")

    header = _b64url_decode_json(parts[0], "header")
    payload = _b64url_decode_json(parts[1], "payload")
    has_signature = bool(parts[2].strip())
    algorithm = str(header.get("alg", "")).strip()
    return DecodedJwt(
        header=header,
        payload=payload,
        has_signature=has_signature,
        algorithm=algorithm,
    )


def audit_jwt_token(
    token: str,
    *,
    endpoint: str = "/auth/token",
    max_ttl_seconds: int = 86_400,
    now_timestamp: float | None = None,
    redactor: PIIRedactor | None = None,
) -> list[Finding]:
    """Passively audit a JWT header and claim set for configuration risks."""
    decoded = decode_jwt_unverified(token)
    active_redactor = redactor or PIIRedactor()
    mapper = ControlReferenceMapper()
    now = time.time() if now_timestamp is None else now_timestamp
    raw_findings: list[Finding] = []

    # SPT-JWT-001: alg:none or missing signature segment
    if decoded.algorithm.lower() == "none" or not decoded.has_signature:
        op_id = "auth:jwt:alg-none"
        raw_findings.append(
            Finding(
                rule_id="SPT-JWT-001",
                title="JWT uses unsigned 'none' algorithm or empty signature",
                description=(
                    f"Inspected JWT declares algorithm '{decoded.algorithm or '<empty>'}' "
                    f"(has_signature={decoded.has_signature}), allowing unsigned token acceptance "
                    "if server-side algorithm allowlisting is missing."
                ),
                severity=Severity.CRITICAL,
                confidence=Confidence.CONFIRMED,
                operation_id=op_id,
                endpoint=endpoint,
                method="GET",
                protocol=ProtocolType.REST,
                fingerprint=_auth_fingerprint("SPT-JWT-001", endpoint, op_id),
                evidence=Evidence(
                    summary=(
                        f"JWT header alg='{decoded.algorithm}', "
                        f"has_signature={decoded.has_signature}."
                    ),
                    details={"alg": decoded.algorithm, "has_signature": decoded.has_signature},
                ),
                remediation=(
                    "Reject alg='none' and empty signatures unconditionally; enforce an explicit "
                    "asymmetric algorithm allowlist (e.g., RS256/ES256/EdDSA)."
                ),
                cwe_id="CWE-347",
            )
        )

    # SPT-JWT-002 / SPT-JWT-003: exp presence and TTL bound
    exp = decoded.payload.get("exp")
    if not isinstance(exp, (int, float)):
        op_id = "auth:jwt:missing-exp"
        raw_findings.append(
            Finding(
                rule_id="SPT-JWT-002",
                title="JWT missing expiration ('exp') claim",
                description=(
                    "Inspected JWT omits a numeric 'exp' claim, risking indefinitely valid "
                    "credentials if leaked."
                ),
                severity=Severity.HIGH,
                confidence=Confidence.CONFIRMED,
                operation_id=op_id,
                endpoint=endpoint,
                method="GET",
                protocol=ProtocolType.REST,
                fingerprint=_auth_fingerprint("SPT-JWT-002", endpoint, op_id),
                evidence=Evidence(
                    summary="JWT payload does not contain a numeric 'exp' claim.",
                    details={"claim_keys": sorted(decoded.payload.keys())},
                ),
                remediation="Always issue short-lived JWTs containing a mandatory 'exp' claim.",
                cwe_id="CWE-613",
            )
        )
    else:
        iat = decoded.payload.get("iat")
        ttl_seconds = float(exp) - (float(iat) if isinstance(iat, (int, float)) else now)
        if ttl_seconds > max_ttl_seconds:
            op_id = "auth:jwt:excessive-ttl"
            raw_findings.append(
                Finding(
                    rule_id="SPT-JWT-003",
                    title=f"JWT lifetime ({int(ttl_seconds)}s) exceeds {max_ttl_seconds}s policy",
                    description=(
                        f"Inspected JWT has a TTL of {int(ttl_seconds)} seconds, exceeding the "
                        f"configured defensive maximum of {max_ttl_seconds} seconds."
                    ),
                    severity=Severity.MEDIUM,
                    confidence=Confidence.CONFIRMED,
                    operation_id=op_id,
                    endpoint=endpoint,
                    method="GET",
                    protocol=ProtocolType.REST,
                    fingerprint=_auth_fingerprint("SPT-JWT-003", endpoint, op_id),
                    evidence=Evidence(
                        summary=f"JWT TTL={int(ttl_seconds)}s > max_ttl={max_ttl_seconds}s.",
                        details={
                            "ttl_seconds": int(ttl_seconds),
                            "max_ttl_seconds": max_ttl_seconds,
                        },
                    ),
                    remediation=(
                        "Shorten access-token lifetimes (e.g., 5–60 minutes) and use rotating "
                        "refresh tokens."
                    ),
                    cwe_id="CWE-613",
                )
            )

    # SPT-JWT-004: Missing aud or iss claims
    missing_claims = [c for c in ("aud", "iss") if not decoded.payload.get(c)]
    if missing_claims:
        op_id = "auth:jwt:missing-aud-iss"
        raw_findings.append(
            Finding(
                rule_id="SPT-JWT-004",
                title=f"JWT missing validation claim(s): {', '.join(missing_claims)}",
                description=(
                    f"Inspected JWT omits {', '.join(missing_claims)}, weakening cross-service "
                    "token scoping and issuer pinning."
                ),
                severity=Severity.LOW,
                confidence=Confidence.CONFIRMED,
                operation_id=op_id,
                endpoint=endpoint,
                method="GET",
                protocol=ProtocolType.REST,
                fingerprint=_auth_fingerprint("SPT-JWT-004", endpoint, op_id),
                evidence=Evidence(
                    summary=f"Missing JWT claim(s): {', '.join(missing_claims)}.",
                    details={"missing_claims": missing_claims},
                ),
                remediation="Include and strictly validate both 'iss' and 'aud' claims.",
                cwe_id="CWE-347",
            )
        )

    # SPT-JWT-005: Sensitive keys or PII values inside unencrypted JWT payload
    sensitive_keys = sorted(
        k for k in decoded.payload if k.strip().lower() in _SENSITIVE_CLAIM_KEYS
    )
    pii_keys: list[str] = []
    for key, val in decoded.payload.items():
        if isinstance(val, str) and val:
            redaction_result = active_redactor.redact_text(val)
            if redaction_result.matches:
                pii_keys.append(key)

    flagged_keys = sorted(set(sensitive_keys) | set(pii_keys))
    if flagged_keys:
        op_id = "auth:jwt:sensitive-claims"
        raw_findings.append(
            Finding(
                rule_id="SPT-JWT-005",
                title="Sensitive or PII data stored in unencrypted JWT payload",
                description=(
                    "JWT payloads are only base64url-encoded (not encrypted). Flagged claim(s): "
                    f"{', '.join(flagged_keys)}."
                ),
                severity=Severity.HIGH,
                confidence=Confidence.CONFIRMED,
                operation_id=op_id,
                endpoint=endpoint,
                method="GET",
                protocol=ProtocolType.REST,
                fingerprint=_auth_fingerprint("SPT-JWT-005", endpoint, op_id),
                evidence=Evidence(
                    summary=f"Sensitive/PII JWT claim keys detected: {', '.join(flagged_keys)}.",
                    details={"flagged_claim_keys": flagged_keys},
                ),
                remediation=(
                    "Remove secrets and PII from JWT payloads; use opaque references or JWE "
                    "encryption when sensitive attributes are required."
                ),
                cwe_id="CWE-200",
            )
        )

    # SPT-JWT-006: Risky JWT header parameters (jku/x5u/jwk or path-like kid)
    risky_headers: list[str] = [k for k in ("jku", "x5u", "jwk") if k in decoded.header]
    kid = decoded.header.get("kid")
    if isinstance(kid, str) and (".." in kid or "/" in kid or "\\" in kid):
        risky_headers.append("kid (path characters)")
    if risky_headers:
        op_id = "auth:jwt:risky-headers"
        raw_findings.append(
            Finding(
                rule_id="SPT-JWT-006",
                title=f"JWT contains high-risk key header(s): {', '.join(risky_headers)}",
                description=(
                    "JWT headers embedding or referencing untrusted keys (`jku`, `x5u`, `jwk`) "
                    "or path characters in `kid` increase key-confusion and SSRF risk."
                ),
                severity=Severity.HIGH,
                confidence=Confidence.CONFIRMED,
                operation_id=op_id,
                endpoint=endpoint,
                method="GET",
                protocol=ProtocolType.REST,
                fingerprint=_auth_fingerprint("SPT-JWT-006", endpoint, op_id),
                evidence=Evidence(
                    summary=f"Risky JWT header parameters: {', '.join(risky_headers)}.",
                    details={"risky_headers": risky_headers},
                ),
                remediation=(
                    "Ignore caller-supplied `jku`/`x5u`/`jwk` headers; look up keys solely from "
                    "a pinned local JWKS store using validated opaque `kid` IDs."
                ),
                cwe_id="CWE-347",
            )
        )

    enriched: list[Finding] = []
    for finding in raw_findings:
        redacted = active_redactor.redact_finding(finding)
        enriched.append(mapper.enrich_finding(redacted))
    return enriched


def audit_jwt_tokens(
    tokens: Sequence[str],
    *,
    base_url: str = "https://offline.auth.local",
    max_ttl_seconds: int = 86_400,
) -> ScanResult:
    """Passively audit a sequence of JWT strings and return a canonical ScanResult."""
    started_at = datetime.now(UTC)
    findings_by_fp: dict[str, Finding] = {}
    for token in tokens:
        for finding in audit_jwt_token(token, max_ttl_seconds=max_ttl_seconds):
            findings_by_fp.setdefault(finding.fingerprint, finding)
    return ScanResult(
        target_base_url=base_url.rstrip("/"),
        safety_profile=SafetyProfile.PASSIVE,
        started_at=started_at,
        completed_at=datetime.now(UTC),
        operations_scanned=len(tokens),
        findings=list(findings_by_fp.values()),
    )


def audit_oidc_configuration(
    config: dict[str, Any],
    *,
    base_url: str | None = None,
    source: str = "oidc",
) -> ScanResult:
    """Passively audit an OIDC / RFC 8414 discovery metadata JSON document."""
    if not isinstance(config, dict):
        raise AuthError("OIDC discovery configuration must be a JSON object.")

    started_at = datetime.now(UTC)
    inferred_base = base_url or str(config.get("issuer") or "https://offline.oidc.local")
    split = urlsplit(inferred_base)
    origin = (
        f"{split.scheme.lower()}://{split.netloc}"
        if split.scheme.lower() in {"http", "https"} and split.netloc
        else "https://offline.oidc.local"
    )
    endpoint = "/.well-known/openid-configuration"
    mapper = ControlReferenceMapper()
    raw_findings: list[Finding] = []

    # SPT-OAUTH-001: Cleartext non-loopback HTTP endpoints
    http_endpoints: list[str] = []
    for key in _OIDC_URL_KEYS:
        val = config.get(key)
        if isinstance(val, str) and val.strip().lower().startswith("http://"):
            parsed = urlsplit(val.strip())
            if not _is_loopback_host(parsed.hostname):
                http_endpoints.append(f"{key}={val.strip()}")

    if http_endpoints:
        op_id = "auth:oidc:cleartext-endpoints"
        raw_findings.append(
            Finding(
                rule_id="SPT-OAUTH-001",
                title="OIDC/OAuth2 discovery exposes cleartext HTTP endpoints",
                description=(
                    f"Discovery document declares non-loopback HTTP endpoints: "
                    f"{', '.join(http_endpoints)}."
                ),
                severity=Severity.HIGH,
                confidence=Confidence.CONFIRMED,
                operation_id=op_id,
                endpoint=endpoint,
                method="GET",
                protocol=ProtocolType.REST,
                fingerprint=_auth_fingerprint("SPT-OAUTH-001", endpoint, op_id),
                evidence=Evidence(
                    summary=f"Cleartext OIDC URLs: {', '.join(http_endpoints)}.",
                    details={"http_endpoints": http_endpoints, "source": source},
                ),
                remediation="Enforce HTTPS across all OIDC/OAuth2 discovery endpoints.",
                cwe_id="CWE-319",
            )
        )

    # SPT-OAUTH-002: Implicit flow or ROPC password grant enabled
    resp_types = {
        str(item).strip().lower()
        for item in (config.get("response_types_supported") or [])
        if isinstance(item, str)
    }
    grant_types = {
        str(item).strip().lower()
        for item in (config.get("grant_types_supported") or [])
        if isinstance(item, str)
    }
    legacy_flows: list[str] = []
    if any("token" in rt.split() for rt in resp_types):
        legacy_flows.append("implicit response_type")
    if "password" in grant_types:
        legacy_flows.append("password grant")

    if legacy_flows:
        op_id = "auth:oidc:legacy-grants"
        raw_findings.append(
            Finding(
                rule_id="SPT-OAUTH-002",
                title=f"Deprecated OAuth2 flow(s) enabled: {', '.join(legacy_flows)}",
                description=(
                    "OIDC metadata advertises deprecated OAuth2 flows "
                    f"({', '.join(legacy_flows)}), discouraged under OAuth 2.1."
                ),
                severity=Severity.MEDIUM,
                confidence=Confidence.CONFIRMED,
                operation_id=op_id,
                endpoint=endpoint,
                method="GET",
                protocol=ProtocolType.REST,
                fingerprint=_auth_fingerprint("SPT-OAUTH-002", endpoint, op_id),
                evidence=Evidence(
                    summary=f"Deprecated OAuth2 grants advertised: {', '.join(legacy_flows)}.",
                    details={"legacy_flows": legacy_flows},
                ),
                remediation=(
                    "Disable implicit and password grants; use Authorization Code flow with PKCE."
                ),
                cwe_id="CWE-287",
            )
        )

    # SPT-OAUTH-003: Missing PKCE S256 or insecure 'plain' enabled
    pkce_methods = [
        str(item).strip()
        for item in (config.get("code_challenge_methods_supported") or [])
        if isinstance(item, str)
    ]
    pkce_issues: list[str] = []
    if "S256" not in pkce_methods:
        pkce_issues.append("S256 not advertised")
    if any(m.lower() == "plain" for m in pkce_methods):
        pkce_issues.append("insecure 'plain' enabled")

    if pkce_issues:
        op_id = "auth:oidc:pkce-policy"
        raw_findings.append(
            Finding(
                rule_id="SPT-OAUTH-003",
                title=f"Weak or missing PKCE configuration ({', '.join(pkce_issues)})",
                description=(
                    "Authorization Code flow should advertise `S256` and disable `plain` in "
                    "`code_challenge_methods_supported`."
                ),
                severity=Severity.MEDIUM,
                confidence=Confidence.CONFIRMED,
                operation_id=op_id,
                endpoint=endpoint,
                method="GET",
                protocol=ProtocolType.REST,
                fingerprint=_auth_fingerprint("SPT-OAUTH-003", endpoint, op_id),
                evidence=Evidence(
                    summary=f"PKCE issues: {', '.join(pkce_issues)}.",
                    details={"code_challenge_methods_supported": pkce_methods},
                ),
                remediation="Require PKCE `S256` and remove `plain` from supported methods.",
                cwe_id="CWE-287",
            )
        )

    # SPT-OAUTH-004: Missing jwks_uri or 'none' signing alg advertised
    signing_algs = [
        str(item).strip()
        for item in (config.get("id_token_signing_alg_values_supported") or [])
        if isinstance(item, str)
    ]
    signing_issues: list[str] = []
    if not config.get("jwks_uri"):
        signing_issues.append("missing jwks_uri")
    if any(alg.lower() == "none" for alg in signing_algs):
        signing_issues.append("'none' signing algorithm advertised")

    if signing_issues:
        op_id = "auth:oidc:signing-config"
        raw_findings.append(
            Finding(
                rule_id="SPT-OAUTH-004",
                title=f"Weak OIDC token signing metadata ({', '.join(signing_issues)})",
                description=(
                    "OIDC metadata omits `jwks_uri` or advertises unsigned `none` ID tokens."
                ),
                severity=Severity.MEDIUM,
                confidence=Confidence.CONFIRMED,
                operation_id=op_id,
                endpoint=endpoint,
                method="GET",
                protocol=ProtocolType.REST,
                fingerprint=_auth_fingerprint("SPT-OAUTH-004", endpoint, op_id),
                evidence=Evidence(
                    summary=f"OIDC signing metadata issues: {', '.join(signing_issues)}.",
                    details={
                        "jwks_uri_present": bool(config.get("jwks_uri")),
                        "id_token_signing_alg_values_supported": signing_algs,
                    },
                ),
                remediation=(
                    "Publish a valid HTTPS `jwks_uri` and advertise only strong signing "
                    "algorithms (e.g., RS256, ES256, EdDSA)."
                ),
                cwe_id="CWE-347",
            )
        )

    findings = [mapper.enrich_finding(f) for f in raw_findings]
    return ScanResult(
        target_base_url=origin,
        safety_profile=SafetyProfile.PASSIVE,
        started_at=started_at,
        completed_at=datetime.now(UTC),
        operations_scanned=1,
        findings=findings,
    )


def audit_oidc_file(path: Path, *, base_url: str | None = None) -> ScanResult:
    """Load and passively audit a local OIDC / RFC 8414 discovery JSON file."""
    if not path.is_file():
        raise AuthError(f"OIDC discovery file not found: {path}")
    if path.stat().st_size > MAX_OIDC_CONFIG_BYTES:
        raise AuthError(
            f"OIDC discovery file {path} exceeds maximum allowed size "
            f"({MAX_OIDC_CONFIG_BYTES} bytes)."
        )
    try:
        loaded = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise AuthError(f"Failed to parse OIDC discovery file {path}: {exc}") from exc

    return audit_oidc_configuration(loaded, base_url=base_url, source=str(path))
