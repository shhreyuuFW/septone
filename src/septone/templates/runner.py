"""Execution engine for Nuclei-compatible HTTP YAML templates."""

from __future__ import annotations

import logging
import time
from collections.abc import Sequence
from typing import Any, Literal
from urllib.parse import urlsplit

import httpx
import regex

from septone.core.config import SafetyProfile
from septone.models.finding import (
    Confidence,
    Evidence,
    Finding,
    HttpTransaction,
)
from septone.models.operation import OperationNode, ProtocolType
from septone.plugins.base import SAFETY_PROFILE_RANK
from septone.templates.models import (
    NucleiTemplate,
    TemplateExtractor,
    TemplateMatcher,
)

logger = logging.getLogger(__name__)

_SAFE_ACTIVE_METHODS: frozenset[str] = frozenset({"GET", "HEAD", "OPTIONS"})


def template_uses_operation_url(template: NucleiTemplate) -> bool:
    """Return True if any request in `template` targets `{{OperationURL}}`."""
    return any("{{OperationURL}}" in raw_path for req in template.http for raw_path in req.path)


def _response_headers_text(response: httpx.Response) -> str:
    return "\n".join(f"{k}: {v}" for k, v in response.headers.items())


def _select_response_part(
    part: Literal["body", "header", "all"],
    response: httpx.Response,
) -> str:
    if part == "header":
        return _response_headers_text(response)
    if part == "all":
        headers_text = _response_headers_text(response)
        body_text = response.text or ""
        return f"{headers_text}\n\n{body_text}"
    return response.text or ""


def _interpolate_vars(text: str, mapping: dict[str, str]) -> str:
    result = text
    for placeholder, value in mapping.items():
        if placeholder in result:
            result = result.replace(placeholder, value)
    return result


class NucleiTemplateRunner:
    """Evaluates Nuclei-compatible HTTP templates with ReDoS-bounded regex matching."""

    def __init__(self, *, regex_timeout: float = 0.5) -> None:
        self._regex_timeout = regex_timeout

    def evaluate_matcher(self, matcher: TemplateMatcher, response: httpx.Response) -> bool:
        """Evaluate a single status, word, or regex matcher against an HTTP response."""
        matched = False

        if matcher.type == "status":
            matched = response.status_code in matcher.status
        elif matcher.type == "word":
            haystack = _select_response_part(matcher.part, response)
            if matcher.case_insensitive:
                haystack = haystack.lower()
                needles = [w.lower() for w in matcher.words]
            else:
                needles = list(matcher.words)
            if not needles:
                matched = False
            elif matcher.condition == "and":
                matched = all(w in haystack for w in needles)
            else:
                matched = any(w in haystack for w in needles)
        elif matcher.type == "regex":
            haystack = _select_response_part(matcher.part, response)
            flags = regex.IGNORECASE if matcher.case_insensitive else 0
            if not matcher.regex:
                matched = False
            else:
                results: list[bool] = []
                for pattern in matcher.regex:
                    try:
                        hit = (
                            regex.search(
                                pattern,
                                haystack,
                                flags=flags,
                                timeout=self._regex_timeout,
                            )
                            is not None
                        )
                    except TimeoutError:
                        logger.warning(
                            "Template regex matcher timed out after %.2fs: %r",
                            self._regex_timeout,
                            pattern,
                        )
                        hit = False
                    results.append(hit)
                matched = all(results) if matcher.condition == "and" else any(results)

        return (not matched) if matcher.negative else matched

    def evaluate_matchers(
        self,
        matchers: Sequence[TemplateMatcher],
        condition: Literal["and", "or"],
        response: httpx.Response,
    ) -> bool:
        """Evaluate a collection of matchers combined via `and` or `or`."""
        if not matchers:
            return False
        outcomes = [self.evaluate_matcher(m, response) for m in matchers]
        return all(outcomes) if condition == "and" else any(outcomes)

    def evaluate_extractors(
        self,
        extractors: Sequence[TemplateExtractor],
        response: httpx.Response,
    ) -> dict[str, list[str]]:
        """Run regex and header `kval` extractors against a matched response."""
        extracted: dict[str, list[str]] = {}
        if not extractors:
            return extracted

        norm_headers: dict[str, list[str]] = {}
        for k, v in response.headers.multi_items():
            norm_key = k.strip().lower().replace("-", "_")
            norm_headers.setdefault(norm_key, []).append(v)

        for idx, extractor in enumerate(extractors):
            out_name = extractor.name or f"{extractor.type}_{idx}"
            values: list[str] = []

            if extractor.type == "kval":
                for key in extractor.kval:
                    norm_key = key.strip().lower().replace("-", "_")
                    values.extend(norm_headers.get(norm_key, []))
            elif extractor.type == "regex":
                haystack = _select_response_part(extractor.part, response)
                for pattern in extractor.regex:
                    try:
                        for match in regex.finditer(
                            pattern,
                            haystack,
                            timeout=self._regex_timeout,
                        ):
                            if extractor.group <= (match.lastindex or 0):
                                grp_val = match.group(extractor.group)
                                if grp_val is not None:
                                    values.append(str(grp_val))
                    except TimeoutError:
                        logger.warning(
                            "Template regex extractor timed out after %.2fs: %r",
                            self._regex_timeout,
                            pattern,
                        )

            if values:
                extracted[out_name] = values

        return extracted

    async def execute_template(
        self,
        template: NucleiTemplate,
        *,
        base_url: str,
        client: httpx.AsyncClient,
        safety_profile: SafetyProfile,
        operation: OperationNode | None = None,
    ) -> list[Finding]:
        """Execute a Nuclei-compatible template against `base_url` or an `OperationNode`."""
        if safety_profile is SafetyProfile.PASSIVE:
            return []
        if SAFETY_PROFILE_RANK[template.min_safety_profile] > SAFETY_PROFILE_RANK[safety_profile]:
            return []

        cleaned_base = base_url.rstrip("/")
        parsed_base = urlsplit(cleaned_base)
        root_url = (
            f"{parsed_base.scheme}://{parsed_base.netloc}"
            if parsed_base.scheme and parsed_base.netloc
            else cleaned_base
        )
        hostname = parsed_base.netloc or cleaned_base

        op_url = cleaned_base
        if operation is not None:
            op_url = f"{operation.base_url.rstrip('/')}{operation.resolved_path()}"

        var_map = {
            "{{BaseURL}}": cleaned_base,
            "{{RootURL}}": root_url,
            "{{Hostname}}": hostname,
            "{{OperationURL}}": op_url,
        }

        findings: list[Finding] = []
        classification = template.info.classification
        cwe_id = (
            classification.cwe_id[0]
            if classification is not None and classification.cwe_id
            else "CWE-16"
        )
        cvss_vector = classification.cvss_metrics if classification is not None else None
        cvss_score = classification.cvss_score if classification is not None else None

        for req in template.http:
            if safety_profile is SafetyProfile.SAFE_ACTIVE and req.method not in (
                _SAFE_ACTIVE_METHODS
            ):
                continue

            req_headers = {
                str(k): _interpolate_vars(str(v), var_map) for k, v in req.headers.items()
            }
            req_body = _interpolate_vars(req.body, var_map) if req.body is not None else None

            for raw_path in req.path:
                target_url = _interpolate_vars(raw_path, var_map)
                start = time.perf_counter()
                response = await client.request(
                    method=req.method,
                    url=target_url,
                    headers=req_headers,
                    content=req_body.encode("utf-8") if req_body is not None else None,
                    follow_redirects=req.redirects,
                )
                elapsed_ms = round((time.perf_counter() - start) * 1000.0, 2)

                if not self.evaluate_matchers(req.matchers, req.matchers_condition, response):
                    continue

                extracted = self.evaluate_extractors(req.extractors, response)
                parsed_target = urlsplit(target_url)
                endpoint = operation.path if operation is not None else (parsed_target.path or "/")
                operation_id = (
                    operation.operation_id
                    if operation is not None
                    else f"template:{template.id}:{endpoint}"
                )
                protocol = operation.protocol if operation is not None else ProtocolType.REST

                transaction = HttpTransaction(
                    method=req.method,
                    url=target_url,
                    request_headers=req_headers,
                    request_body_preview=(req_body[:500] if req_body is not None else ""),
                    status_code=response.status_code,
                    response_headers={k.lower(): v for k, v in response.headers.items()},
                    response_body_preview=(response.text or "")[:1000],
                    elapsed_ms=elapsed_ms,
                )

                details: dict[str, Any] = {
                    "template_id": template.id,
                    "tags": list(template.info.tags),
                    "status_code": response.status_code,
                }
                if extracted:
                    details["extracted"] = extracted

                extracted_note = ""
                if extracted:
                    first_k, first_vals = next(iter(extracted.items()))
                    if first_vals:
                        extracted_note = f" (extracted {first_k}: {first_vals[0]})"

                findings.append(
                    Finding(
                        rule_id=template.id,
                        title=template.info.name,
                        description=template.info.description or template.info.name,
                        severity=template.info.severity,
                        confidence=Confidence.FIRM,
                        operation_id=operation_id,
                        endpoint=endpoint,
                        method=req.method,
                        protocol=protocol,
                        evidence=Evidence(
                            summary=(
                                f"Template '{template.id}' matched {req.method} {target_url} "
                                f"(HTTP {response.status_code}){extracted_note}."
                            ),
                            transactions=(transaction,),
                            details=details,
                        ),
                        remediation=(
                            template.info.remediation
                            or "Review and harden server/API configuration for this finding."
                        ),
                        cwe_id=cwe_id,
                        cvss_vector=cvss_vector,
                        cvss_score=cvss_score,
                    )
                )

        return findings
