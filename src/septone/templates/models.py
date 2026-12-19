"""Pydantic models for the Nuclei-compatible HTTP YAML template subset."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import AliasChoices, BaseModel, ConfigDict, Field, field_validator

from septone.core.config import SafetyProfile
from septone.models.finding import Severity


class TemplateError(ValueError):
    """Raised when a YAML template cannot be loaded, validated, or compiled."""


class TemplateClassification(BaseModel):
    """Classification metadata (CWE, CVSS) on a Nuclei-compatible template."""

    model_config = ConfigDict(frozen=True, populate_by_name=True)

    cwe_id: list[str] = Field(default_factory=list, alias="cwe-id")
    cvss_metrics: str | None = Field(default=None, alias="cvss-metrics")
    cvss_score: float | None = Field(default=None, alias="cvss-score")

    @field_validator("cwe_id", mode="before")
    @classmethod
    def _coerce_cwe_list(cls, value: Any) -> list[str]:
        if value is None:
            return []
        if isinstance(value, str):
            cleaned = value.strip().upper()
            return [cleaned] if cleaned else []
        if isinstance(value, list):
            return [str(item).strip().upper() for item in value if str(item).strip()]
        raise ValueError("cwe-id must be a string or list of strings")


class TemplateInfo(BaseModel):
    """Human-readable metadata describing a security template."""

    model_config = ConfigDict(frozen=True)

    name: str
    author: str = "septone"
    severity: Severity
    description: str = ""
    remediation: str = ""
    tags: tuple[str, ...] = ()
    classification: TemplateClassification | None = None

    @field_validator("severity", mode="before")
    @classmethod
    def _coerce_severity(cls, value: Any) -> Severity:
        if isinstance(value, Severity):
            return value
        if isinstance(value, str):
            return Severity(value.strip().lower())
        raise ValueError(f"Invalid template severity: {value!r}")

    @field_validator("tags", mode="before")
    @classmethod
    def _coerce_tags(cls, value: Any) -> tuple[str, ...]:
        if value is None:
            return ()
        if isinstance(value, str):
            return tuple(part.strip() for part in value.split(",") if part.strip())
        if isinstance(value, (list, tuple)):
            return tuple(str(item).strip() for item in value if str(item).strip())
        raise ValueError("tags must be a comma-separated string or list of strings")


class TemplateMatcher(BaseModel):
    """Response matcher supporting status, word, and ReDoS-bounded regex checks."""

    model_config = ConfigDict(frozen=True, populate_by_name=True)

    type: Literal["status", "word", "regex"]
    part: Literal["body", "header", "all"] = "body"
    status: tuple[int, ...] = ()
    words: tuple[str, ...] = ()
    regex: tuple[str, ...] = ()
    condition: Literal["and", "or"] = "or"
    negative: bool = False
    case_insensitive: bool = Field(default=False, alias="case-insensitive")


class TemplateExtractor(BaseModel):
    """Response extractor supporting bounded regex groups and header key/value lookups."""

    model_config = ConfigDict(frozen=True)

    type: Literal["regex", "kval"]
    name: str = ""
    part: Literal["body", "header", "all"] = "body"
    regex: tuple[str, ...] = ()
    group: int = Field(default=0, ge=0)
    kval: tuple[str, ...] = ()


class HttpTemplateRequest(BaseModel):
    """Single HTTP request step inside a Nuclei-compatible template."""

    model_config = ConfigDict(frozen=True, populate_by_name=True)

    method: str = "GET"
    path: tuple[str, ...] = Field(min_length=1)
    headers: dict[str, str] = Field(default_factory=dict)
    body: str | None = None
    redirects: bool = False
    matchers_condition: Literal["and", "or"] = Field(
        default="and",
        alias="matchers-condition",
    )
    matchers: tuple[TemplateMatcher, ...] = ()
    extractors: tuple[TemplateExtractor, ...] = ()

    @field_validator("method")
    @classmethod
    def _normalize_method(cls, value: str) -> str:
        cleaned = value.strip().upper()
        if not cleaned:
            raise ValueError("HTTP method cannot be empty")
        return cleaned


class NucleiTemplate(BaseModel):
    """Validated Nuclei-compatible HTTP template definition."""

    model_config = ConfigDict(frozen=True, populate_by_name=True)

    id: str = Field(min_length=1)
    info: TemplateInfo
    http: tuple[HttpTemplateRequest, ...] = Field(
        min_length=1,
        validation_alias=AliasChoices("http", "requests"),
    )
    min_safety_profile: SafetyProfile = SafetyProfile.SAFE_ACTIVE
