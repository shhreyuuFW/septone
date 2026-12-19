"""Formula-injection-safe CSV findings exporter for Septone scan results."""

from __future__ import annotations

import csv
import io
from pathlib import Path

from septone.compliance.mapper import ControlReferenceMapper
from septone.models.finding import CONFIDENCE_RANK, SEVERITY_RANK
from septone.models.scan import ScanResult
from septone.security.redactor import PIIRedactor

CSV_COLUMNS: tuple[str, ...] = (
    "severity",
    "confidence",
    "triage_state",
    "rule_id",
    "title",
    "protocol",
    "method",
    "endpoint",
    "operation_id",
    "cwe_id",
    "cvss_score",
    "cvss_vector",
    "control_references",
    "evidence_summary",
    "remediation",
    "fingerprint",
    "detected_at",
)

_FORMULA_PREFIXES: tuple[str, ...] = ("=", "+", "-", "@", "\t", "\r")
_FORMULA_CHARS: tuple[str, ...] = ("=", "+", "-", "@")


def _sanitize_csv_cell(value: str) -> str:
    """Neutralize spreadsheet formula injection by prefixing risky cells with a single quote."""
    if not value:
        return value
    if value[0] in _FORMULA_PREFIXES:
        return f"'{value}"
    stripped = value.lstrip(" ")
    if stripped and stripped[0] in _FORMULA_CHARS:
        return f"'{value}"
    return value


def export_csv_report(
    result: ScanResult,
    *,
    redactor: PIIRedactor | None = None,
) -> str:
    """Serialize a ScanResult into a UTF-8 CSV string safe for spreadsheet viewers."""
    active_redactor = redactor or PIIRedactor()
    mapper = ControlReferenceMapper()

    processed_findings = [
        active_redactor.redact_finding(mapper.enrich_finding(finding))
        for finding in result.findings
    ]
    processed_findings.sort(
        key=lambda f: (
            -SEVERITY_RANK[f.severity],
            -CONFIDENCE_RANK[f.confidence],
            f.rule_id,
            f.endpoint,
        )
    )

    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(CSV_COLUMNS)

    for finding in processed_findings:
        refs_text = "; ".join(
            f"{ref.framework}:{ref.control_id}" for ref in finding.control_references
        )
        row = (
            finding.severity.value,
            finding.confidence.value,
            finding.triage_state.value,
            finding.rule_id,
            finding.title,
            finding.protocol.value,
            finding.method,
            finding.endpoint,
            finding.operation_id,
            finding.cwe_id,
            f"{finding.cvss_score:.1f}" if finding.cvss_score is not None else "",
            finding.cvss_vector or "",
            refs_text,
            finding.evidence.summary,
            finding.remediation,
            finding.fingerprint,
            finding.detected_at.isoformat(),
        )
        writer.writerow([_sanitize_csv_cell(cell) for cell in row])

    return buffer.getvalue()


def write_csv_report(
    result: ScanResult,
    output_path: Path,
    *,
    redactor: PIIRedactor | None = None,
) -> Path:
    """Write a formula-safe CSV findings report to disk as UTF-8."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(export_csv_report(result, redactor=redactor), encoding="utf-8")
    return output_path
