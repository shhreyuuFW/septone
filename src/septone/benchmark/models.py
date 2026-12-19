"""Models for Septone ground-truth benchmark manifests and precision/recall scores."""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field

from septone.core.config import SafetyProfile


class ExpectedFindingSpec(BaseModel):
    """Single expected vulnerability in a labeled benchmark target."""

    model_config = ConfigDict(frozen=True)

    id: str
    rule_id: str
    method: str
    endpoint: str
    cwe_id: str | None = None
    introduced_in_phase: str = "0.2"
    description: str = ""


class ForbiddenFalsePositiveSpec(BaseModel):
    """Endpoint/rule combination that must never be flagged as a finding."""

    model_config = ConfigDict(frozen=True)

    id: str
    rule_id: str | None = None
    method: str
    endpoint: str
    reason: str


class BenchmarkTargetSpec(BaseModel):
    """Benchmark configuration and expectations for a single target application."""

    model_config = ConfigDict(frozen=True)

    name: str
    base_url: str
    openapi_url: str | None = None
    safety_profile: SafetyProfile = SafetyProfile.SAFE_ACTIVE
    expected_findings: tuple[ExpectedFindingSpec, ...] = ()
    forbidden_false_positives: tuple[ForbiddenFalsePositiveSpec, ...] = ()


class BenchmarkManifest(BaseModel):
    """Root benchmark manifest containing labeled targets."""

    version: str = "1.0"
    targets: dict[str, BenchmarkTargetSpec] = Field(default_factory=dict)


class TargetBenchmarkScore(BaseModel):
    """Computed recall, precision, and F1 scorecard for a target scan."""

    target_name: str
    phase_filter: str | None = None
    total_reported: int
    true_positives: int
    expected_total: int
    false_negatives: int
    false_positives: int
    forbidden_fp_hits: list[str] = Field(default_factory=list)
    matched_expected_ids: list[str] = Field(default_factory=list)
    missed_expected_ids: list[str] = Field(default_factory=list)
    unexpected_findings: list[str] = Field(default_factory=list)
    recall: float
    precision: float
    f1_score: float
