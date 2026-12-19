"""Scan execution result model."""

from __future__ import annotations

import uuid
from datetime import datetime

from pydantic import BaseModel, Field

from septone.core.config import SafetyProfile
from septone.models.finding import (
    CONFIDENCE_RANK,
    SEVERITY_RANK,
    Confidence,
    Finding,
    Severity,
)


class ScanResult(BaseModel):
    """Aggregated outcome of executing Septone checks against an OperationGraph."""

    scan_id: str = Field(default_factory=lambda: uuid.uuid4().hex)
    target_base_url: str
    safety_profile: SafetyProfile
    started_at: datetime
    completed_at: datetime
    operations_scanned: int
    findings: list[Finding] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)

    def severity_counts(self) -> dict[str, int]:
        """Return finding counts keyed by severity value."""
        counts: dict[str, int] = {sev.value: 0 for sev in Severity}
        for finding in self.findings:
            counts[finding.severity.value] += 1
        return counts

    def has_blocking_findings(
        self,
        min_severity: Severity,
        min_confidence: Confidence = Confidence.FIRM,
    ) -> bool:
        """Return True if any finding meets both severity and confidence thresholds."""
        min_sev_rank = SEVERITY_RANK[min_severity]
        min_conf_rank = CONFIDENCE_RANK[min_confidence]
        return any(
            SEVERITY_RANK[f.severity] >= min_sev_rank
            and CONFIDENCE_RANK[f.confidence] >= min_conf_rank
            for f in self.findings
        )
