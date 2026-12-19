"""Canonical vulnerability finding, evidence, and triage models."""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, model_validator

from septone.models.operation import ProtocolType


class Severity(StrEnum):
    """Normalized finding severity."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


SEVERITY_RANK: dict[Severity, int] = {
    Severity.CRITICAL: 4,
    Severity.HIGH: 3,
    Severity.MEDIUM: 2,
    Severity.LOW: 1,
    Severity.INFO: 0,
}


class Confidence(StrEnum):
    """Evidence-backed detection confidence tier."""

    CONFIRMED = "CONFIRMED"
    FIRM = "FIRM"
    TENTATIVE = "TENTATIVE"


CONFIDENCE_RANK: dict[Confidence, int] = {
    Confidence.CONFIRMED: 2,
    Confidence.FIRM: 1,
    Confidence.TENTATIVE: 0,
}


class TriageState(StrEnum):
    """Lifecycle triage status of a finding."""

    OPEN = "OPEN"
    CONFIRMED = "CONFIRMED"
    FALSE_POSITIVE = "FALSE_POSITIVE"
    ACCEPTED_RISK = "ACCEPTED_RISK"
    FIXED = "FIXED"


class HttpTransaction(BaseModel):
    """Single HTTP request/response pair captured as reproducible evidence."""

    model_config = ConfigDict(frozen=True)

    method: str
    url: str
    request_headers: dict[str, str] = Field(default_factory=dict)
    request_body_preview: str = ""
    status_code: int
    response_headers: dict[str, str] = Field(default_factory=dict)
    response_body_preview: str = ""
    elapsed_ms: float = 0.0


class Evidence(BaseModel):
    """Structured proof supporting a finding."""

    model_config = ConfigDict(frozen=True)

    summary: str
    transactions: tuple[HttpTransaction, ...] = ()
    details: dict[str, Any] = Field(default_factory=dict)


class ControlReference(BaseModel):
    """Mapping to a security standard or regulatory control reference."""

    model_config = ConfigDict(frozen=True)

    framework: str
    control_id: str
    title: str


class Finding(BaseModel):
    """Canonical Septone security finding."""

    model_config = ConfigDict(frozen=True)

    rule_id: str
    title: str
    description: str
    severity: Severity
    confidence: Confidence
    operation_id: str
    endpoint: str
    method: str
    protocol: ProtocolType = ProtocolType.REST
    evidence: Evidence
    remediation: str
    cwe_id: str
    control_references: tuple[ControlReference, ...] = ()
    cvss_vector: str | None = None
    cvss_score: float | None = None
    triage_state: TriageState = TriageState.OPEN
    fingerprint: str = ""
    detected_at: datetime = Field(default_factory=lambda: datetime.now(UTC))

    @model_validator(mode="after")
    def _ensure_fingerprint(self) -> Finding:
        if not self.fingerprint:
            raw = f"{self.rule_id}|{self.protocol.value}|{self.method.upper()}|{self.endpoint}"
            digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]
            object.__setattr__(self, "fingerprint", digest)
        return self
