"""Offline static OpenAPI 2.0/3.0/3.1 security linter (`spt lint`)."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from septone.compliance import ControlReferenceMapper
from septone.core.config import SafetyProfile
from septone.discovery.openapi import (
    MAX_SPEC_BYTES,
    _decode_spec_bytes,
    parse_openapi_spec,
)
from septone.discovery.schema import OpenAPILoadError, SafeRefResolver, extract_primary_type
from septone.models.finding import Confidence, Evidence, Finding, Severity
from septone.models.operation import OperationGraph, ParameterLocation, ProtocolType
from septone.models.scan import ScanResult

_MUTATING_METHODS: frozenset[str] = frozenset({"POST", "PUT", "PATCH", "DELETE"})
_BODY_MUTATING_METHODS: frozenset[str] = frozenset({"POST", "PUT", "PATCH"})
_BOOTSTRAP_PATH_TOKENS: frozenset[str] = frozenset(
    {
        "login",
        "signin",
        "register",
        "signup",
        "token",
        "oauth",
        "health",
        "ping",
        "ready",
        "live",
        "forgot-password",
        "reset-password",
    }
)
_CREDENTIAL_QUERY_NAMES: frozenset[str] = frozenset(
    {
        "api_key",
        "apikey",
        "token",
        "access_token",
        "secret",
        "password",
        "jwt",
        "auth_token",
    }
)
_PAGINATION_PARAM_NAMES: frozenset[str] = frozenset(
    {"limit", "page_size", "per_page", "size", "count", "max_results"}
)
_SENSITIVE_RESPONSE_FIELDS: frozenset[str] = frozenset(
    {
        "password",
        "password_hash",
        "secret",
        "secret_key",
        "private_key",
        "ssn",
        "aadhaar",
        "credit_card",
        "cvv",
    }
)


def _is_loopback_host(host: str | None) -> bool:
    if not host:
        return False
    lowered = host.strip().lower().strip("[]")
    return lowered in {"localhost", "127.0.0.1", "::1"} or lowered.endswith(".local")


def _is_bootstrap_path(path: str) -> bool:
    segments = [seg.lower() for seg in path.split("/") if seg]
    return any(seg in _BOOTSTRAP_PATH_TOKENS for seg in segments)


def _find_non_loopback_http_urls(spec: dict[str, Any]) -> list[str]:
    cleartext_urls: list[str] = []

    servers = spec.get("servers")
    if isinstance(servers, list):
        for srv in servers:
            if not isinstance(srv, dict):
                continue
            raw_url = str(srv.get("url", "")).strip()
            if raw_url.lower().startswith("http://"):
                parsed = urlsplit(raw_url)
                if not _is_loopback_host(parsed.hostname):
                    cleartext_urls.append(raw_url)

    schemes = spec.get("schemes")
    host = str(spec.get("host", "")).strip()
    if isinstance(schemes, list):
        has_http = any(str(s).strip().lower() == "http" for s in schemes)
        if has_http:
            parsed_host = host.split(":", maxsplit=1)[0] if host else ""
            if not _is_loopback_host(parsed_host):
                cleartext_urls.append(f"http://{host or '<unspecified-host>'}")

    return cleartext_urls


def _extract_security_schemes(spec: dict[str, Any]) -> dict[str, dict[str, Any]]:
    components = spec.get("components")
    if isinstance(components, dict):
        schemes = components.get("securitySchemes")
        if isinstance(schemes, dict):
            return {
                str(k): v for k, v in schemes.items() if isinstance(v, dict)
            }
    swagger_defs = spec.get("securityDefinitions")
    if isinstance(swagger_defs, dict):
        return {
            str(k): v for k, v in swagger_defs.items() if isinstance(v, dict)
        }
    return {}


def _resolve_raw_operation(spec: dict[str, Any], method: str, path: str) -> dict[str, Any]:
    paths = spec.get("paths")
    if not isinstance(paths, dict):
        return {}
    path_item = paths.get(path) or paths.get(path.lstrip("/"))
    if not isinstance(path_item, dict):
        return {}
    raw_op = path_item.get(method.lower()) or path_item.get(method.upper())
    return raw_op if isinstance(raw_op, dict) else {}


def _find_sensitive_fields_in_schema(
    schema: dict[str, Any],
    resolver: SafeRefResolver,
    *,
    seen_refs: frozenset[str] = frozenset(),
    depth: int = 0,
) -> set[str]:
    if depth > 8:
        return set()

    working = schema
    next_seen = seen_refs
    if isinstance(schema.get("$ref"), str):
        ref_str = schema["$ref"]
        if ref_str in seen_refs:
            return set()
        resolved, _, _ = resolver.resolve_ref(ref_str)
        working = resolved
        next_seen = seen_refs | {ref_str}

    hits: set[str] = set()
    props = working.get("properties")
    if isinstance(props, dict):
        for prop_name, prop_schema in props.items():
            if str(prop_name).lower() in _SENSITIVE_RESPONSE_FIELDS:
                hits.add(str(prop_name))
            if isinstance(prop_schema, dict):
                hits.update(
                    _find_sensitive_fields_in_schema(
                        prop_schema,
                        resolver,
                        seen_refs=next_seen,
                        depth=depth + 1,
                    )
                )

    items = working.get("items")
    if isinstance(items, dict):
        hits.update(
            _find_sensitive_fields_in_schema(
                items,
                resolver,
                seen_refs=next_seen,
                depth=depth + 1,
            )
        )

    for comb_key in ("allOf", "oneOf", "anyOf", "prefixItems"):
        branches = working.get(comb_key)
        if isinstance(branches, list):
            for branch in branches:
                if isinstance(branch, dict):
                    hits.update(
                        _find_sensitive_fields_in_schema(
                            branch,
                            resolver,
                            seen_refs=next_seen,
                            depth=depth + 1,
                        )
                    )
    return hits


def lint_openapi_spec(
    spec: dict[str, Any],
    *,
    base_url: str | None = None,
    source: str = "openapi",
) -> ScanResult:
    """Run static offline security checks on an OpenAPI 2.0/3.0/3.1 spec dictionary."""
    started_at = datetime.now(UTC)
    try:
        graph: OperationGraph = parse_openapi_spec(
            spec,
            base_url=base_url,
            allow_remote_refs=False,
            source=source,
        )
    except OpenAPILoadError as exc:
        if "Unable to determine target base URL" not in str(exc):
            raise
        graph = parse_openapi_spec(
            spec,
            base_url="https://offline.spec.local",
            allow_remote_refs=False,
            source=source,
        )

    resolver = SafeRefResolver(spec, allow_remote_refs=False)
    mapper = ControlReferenceMapper()
    raw_findings: list[Finding] = []

    cleartext_http_urls = _find_non_loopback_http_urls(spec)
    if cleartext_http_urls:
        raw_findings.append(
            Finding(
                rule_id="SPT-SPEC-001",
                title="Cleartext HTTP server URL declared in OpenAPI specification",
                description=(
                    "The API specification declares non-loopback HTTP transport "
                    f"({', '.join(cleartext_http_urls)}), exposing credentials and data in transit."
                ),
                severity=Severity.HIGH,
                confidence=Confidence.CONFIRMED,
                operation_id="spec:servers",
                endpoint="/",
                method="SPEC",
                protocol=ProtocolType.REST,
                evidence=Evidence(
                    summary=f"Cleartext server URLs configured: {', '.join(cleartext_http_urls)}",
                    details={"cleartext_urls": cleartext_http_urls},
                ),
                remediation="Enforce HTTPS (`https://`) across all non-local server URLs.",
                cwe_id="CWE-319",
            )
        )

    security_schemes = _extract_security_schemes(spec)
    for scheme_name, scheme_def in security_schemes.items():
        scheme_type = str(scheme_def.get("type", "")).lower()
        scheme_in = str(scheme_def.get("in", "")).lower()
        http_scheme = str(scheme_def.get("scheme", "")).lower()
        if scheme_type == "apikey" and scheme_in == "query":
            raw_findings.append(
                Finding(
                    rule_id="SPT-SPEC-003",
                    title=f"API key security scheme '{scheme_name}' passed in URL query string",
                    description=(
                        f"Security scheme '{scheme_name}' transmits credentials via URL query "
                        "parameters, exposing secrets in proxy, CDN, and browser access logs."
                    ),
                    severity=Severity.HIGH,
                    confidence=Confidence.CONFIRMED,
                    operation_id=f"spec:securityScheme:{scheme_name}",
                    endpoint="/",
                    method="SPEC",
                    protocol=ProtocolType.REST,
                    evidence=Evidence(
                        summary=(
                            f"securityScheme '{scheme_name}' uses type=apiKey with in=query"
                        ),
                        details={"scheme_name": scheme_name, "in": scheme_in},
                    ),
                    remediation="Pass API keys and bearer tokens in Authorization/custom headers.",
                    cwe_id="CWE-522",
                )
            )
        if ((scheme_type == "http" and http_scheme == "basic") or scheme_type == "basic") and (
            cleartext_http_urls
        ):
            raw_findings.append(
                Finding(
                    rule_id="SPT-SPEC-004",
                    title=f"HTTP Basic authentication '{scheme_name}' paired with cleartext HTTP",
                    description=(
                        f"Security scheme '{scheme_name}' uses base64-encoded Basic credentials "
                        "on a specification that permits cleartext HTTP transport."
                    ),
                    severity=Severity.MEDIUM,
                    confidence=Confidence.CONFIRMED,
                    operation_id=f"spec:basicOverHttp:{scheme_name}",
                    endpoint="/",
                    method="SPEC",
                    protocol=ProtocolType.REST,
                    evidence=Evidence(
                        summary=(
                            f"Basic auth '{scheme_name}' declared alongside cleartext URLs: "
                            f"{', '.join(cleartext_http_urls)}"
                        ),
                        details={
                            "scheme_name": scheme_name,
                            "cleartext_urls": cleartext_http_urls,
                        },
                    ),
                    remediation=(
                        "Require HTTPS exclusively and migrate to short-lived bearer tokens."
                    ),
                    cwe_id="CWE-287",
                )
            )

    if graph.operations and not security_schemes:
        raw_findings.append(
            Finding(
                rule_id="SPT-SPEC-004",
                title="OpenAPI specification defines operations without any securitySchemes",
                description=(
                    "No authentication mechanisms are declared under `components.securitySchemes` "
                    "or `securityDefinitions`, preventing consistent auth verification."
                ),
                severity=Severity.MEDIUM,
                confidence=Confidence.CONFIRMED,
                operation_id="spec:missingSecuritySchemes",
                endpoint="/",
                method="SPEC",
                protocol=ProtocolType.REST,
                evidence=Evidence(
                    summary=(
                        f"Spec declares {len(graph.operations)} operations with 0 securitySchemes."
                    ),
                    details={"operations_count": len(graph.operations)},
                ),
                remediation=(
                    "Define explicit `securitySchemes` and enforce `security` requirements "
                    "on all non-public operations."
                ),
                cwe_id="CWE-287",
            )
        )

    for op in graph.operations:
        method = op.method.upper()

        if method in _MUTATING_METHODS and not op.requires_auth and not _is_bootstrap_path(op.path):
            raw_findings.append(
                Finding(
                    rule_id="SPT-SPEC-002",
                    title=f"Unauthenticated state-changing operation {method} {op.path}",
                    description=(
                        f"Mutating operation '{op.operation_id}' ({method} {op.path}) has no "
                        "active authentication requirement in the OpenAPI contract."
                    ),
                    severity=Severity.HIGH,
                    confidence=Confidence.CONFIRMED,
                    operation_id=op.operation_id,
                    endpoint=op.path,
                    method=method,
                    protocol=op.protocol,
                    evidence=Evidence(
                        summary=(
                            f"State-changing endpoint {method} {op.path} does not require auth."
                        ),
                        details={"operation_id": op.operation_id},
                    ),
                    remediation="Apply global or operation-level authentication requirements.",
                    cwe_id="CWE-306",
                )
            )

        for param in op.parameters:
            lower_name = param.name.lower()
            if param.location is ParameterLocation.QUERY and lower_name in _CREDENTIAL_QUERY_NAMES:
                raw_findings.append(
                    Finding(
                        rule_id="SPT-SPEC-003",
                        title=f"Credential parameter '{param.name}' passed in URL query string",
                        description=(
                            f"Operation '{op.operation_id}' accepts sensitive parameter "
                            f"'{param.name}' in query parameters."
                        ),
                        severity=Severity.HIGH,
                        confidence=Confidence.CONFIRMED,
                        operation_id=op.operation_id,
                        endpoint=op.path,
                        method=method,
                        protocol=op.protocol,
                        evidence=Evidence(
                            summary=(
                                f"Sensitive query parameter '{param.name}' on {method} {op.path}"
                            ),
                            details={"parameter": param.name},
                        ),
                        remediation=(
                            "Move secret parameters into HTTP request headers or request body."
                        ),
                        cwe_id="CWE-522",
                    )
                )

        if method in _BODY_MUTATING_METHODS and op.request_body_schema is not None:
            rb_type, _ = extract_primary_type(op.request_body_schema)
            has_props = bool(op.request_body_schema.get("properties"))
            if (
                rb_type == "object"
                and has_props
                and op.request_body_schema.get("additionalProperties") is not False
            ):
                raw_findings.append(
                    Finding(
                        rule_id="SPT-SPEC-005",
                        title=f"Request schema allows unknown properties on {method} {op.path}",
                        description=(
                            f"Mutating JSON request body on '{op.operation_id}' defines object "
                            "properties without `additionalProperties: false`, increasing mass "
                            "assignment risk."
                        ),
                        severity=Severity.MEDIUM,
                        confidence=Confidence.CONFIRMED,
                        operation_id=op.operation_id,
                        endpoint=op.path,
                        method=method,
                        protocol=op.protocol,
                        evidence=Evidence(
                            summary=(
                                f"Request body schema on {method} {op.path} omits "
                                "`additionalProperties: false`."
                            ),
                            details={
                                "additionalProperties": op.request_body_schema.get(
                                    "additionalProperties"
                                )
                            },
                        ),
                        remediation=(
                            "Set `additionalProperties: false` in the schema and enforce strict "
                            "field allowlists server-side."
                        ),
                        cwe_id="CWE-915",
                    )
                )

        raw_op = _resolve_raw_operation(spec, method, op.path)
        if method == "GET":
            raw_params = raw_op.get("parameters")
            if isinstance(raw_params, list):
                for item in raw_params:
                    if not isinstance(item, dict):
                        continue
                    param_obj = item
                    if isinstance(param_obj.get("$ref"), str):
                        param_obj, _, _ = resolver.resolve_ref(param_obj["$ref"])
                    p_name = str(param_obj.get("name", "")).strip()
                    p_in = str(param_obj.get("in", "")).strip().lower()
                    if p_in != "query" or p_name.lower() not in _PAGINATION_PARAM_NAMES:
                        continue
                    p_schema = param_obj.get("schema")
                    if isinstance(p_schema, dict) and isinstance(p_schema.get("$ref"), str):
                        p_schema, _, _ = resolver.resolve_ref(p_schema["$ref"])
                    target_obj = p_schema if isinstance(p_schema, dict) else param_obj
                    p_type, _ = extract_primary_type(target_obj)
                    if p_type in {"integer", "number"} and "maximum" not in target_obj:
                        raw_findings.append(
                            Finding(
                                rule_id="SPT-SPEC-006",
                                title=(
                                    f"Unbounded pagination parameter '{p_name}' on GET {op.path}"
                                ),
                                description=(
                                    f"Integer query parameter '{p_name}' lacks an upper `maximum` "
                                    "bound in the OpenAPI schema."
                                ),
                                severity=Severity.MEDIUM,
                                confidence=Confidence.CONFIRMED,
                                operation_id=op.operation_id,
                                endpoint=op.path,
                                method=method,
                                protocol=op.protocol,
                                evidence=Evidence(
                                    summary=(
                                        f"Query parameter '{p_name}' missing `maximum` cap."
                                    ),
                                    details={"parameter": p_name},
                                ),
                                remediation=(
                                    "Declare a strict `maximum` schema constraint and enforce it "
                                    "in server validation."
                                ),
                                cwe_id="CWE-400",
                            )
                        )

        if op.deprecated:
            raw_findings.append(
                Finding(
                    rule_id="SPT-SPEC-007",
                    title=f"Deprecated operation still active in spec: {method} {op.path}",
                    description=(
                        f"Operation '{op.operation_id}' is marked `deprecated: true` yet remains "
                        "exposed in the active API specification."
                    ),
                    severity=Severity.LOW,
                    confidence=Confidence.CONFIRMED,
                    operation_id=op.operation_id,
                    endpoint=op.path,
                    method=method,
                    protocol=op.protocol,
                    evidence=Evidence(
                        summary=f"Operation {method} {op.path} is marked deprecated: true.",
                        details={"deprecated": True},
                    ),
                    remediation=(
                        "Retire deprecated endpoints on a tracked sunset schedule to prevent "
                        "zombie API exposure."
                    ),
                    cwe_id="CWE-1059",
                )
            )

        responses = raw_op.get("responses")
        if isinstance(responses, dict):
            sensitive_hits: set[str] = set()
            for status_code, resp_obj in responses.items():
                if not str(status_code).startswith("2") or not isinstance(resp_obj, dict):
                    continue
                target_resp = resp_obj
                if isinstance(target_resp.get("$ref"), str):
                    target_resp, _, _ = resolver.resolve_ref(target_resp["$ref"])
                if isinstance(target_resp.get("schema"), dict):
                    sensitive_hits.update(
                        _find_sensitive_fields_in_schema(target_resp["schema"], resolver)
                    )
                content = target_resp.get("content")
                if isinstance(content, dict):
                    for media_obj in content.values():
                        if isinstance(media_obj, dict) and isinstance(
                            media_obj.get("schema"), dict
                        ):
                            sensitive_hits.update(
                                _find_sensitive_fields_in_schema(media_obj["schema"], resolver)
                            )
            if sensitive_hits:
                sorted_hits = sorted(sensitive_hits)
                raw_findings.append(
                    Finding(
                        rule_id="SPT-SPEC-008",
                        title=f"Response schema exposes sensitive fields on {method} {op.path}",
                        description=(
                            f"2xx response schema on '{op.operation_id}' models sensitive "
                            f"properties ({', '.join(sorted_hits)})."
                        ),
                        severity=Severity.MEDIUM,
                        confidence=Confidence.CONFIRMED,
                        operation_id=op.operation_id,
                        endpoint=op.path,
                        method=method,
                        protocol=op.protocol,
                        evidence=Evidence(
                            summary=(
                                f"Sensitive fields in 2xx response schema: {', '.join(sorted_hits)}"
                            ),
                            details={"sensitive_fields": sorted_hits},
                        ),
                        remediation=(
                            "Exclude credential, secret, and high-risk PII attributes from API "
                            "response DTOs."
                        ),
                        cwe_id="CWE-200",
                    )
                )

    findings_by_fp: dict[str, Finding] = {}
    for finding in raw_findings:
        enriched = mapper.enrich_finding(finding)
        findings_by_fp.setdefault(enriched.fingerprint, enriched)

    return ScanResult(
        target_base_url=graph.base_url,
        safety_profile=SafetyProfile.PASSIVE,
        started_at=started_at,
        completed_at=datetime.now(UTC),
        operations_scanned=len(graph.operations),
        findings=list(findings_by_fp.values()),
    )


def lint_openapi_file(
    path: Path,
    *,
    base_url: str | None = None,
) -> ScanResult:
    """Load a local OpenAPI file safely and execute offline static security linting."""
    if not path.is_file():
        raise OpenAPILoadError(f"OpenAPI file not found: {path}")
    file_size = path.stat().st_size
    if file_size > MAX_SPEC_BYTES:
        raise OpenAPILoadError(
            f"OpenAPI file {path} exceeds maximum allowed size ({MAX_SPEC_BYTES} bytes)."
        )
    spec = _decode_spec_bytes(path.read_bytes(), path.name)
    return lint_openapi_spec(spec, base_url=base_url, source=str(path))
