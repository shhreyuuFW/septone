"""OASIS SARIF v2.1.0 exporter for Septone scan results."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from septone import __version__
from septone.models.finding import Finding, Severity
from septone.models.scan import ScanResult

SARIF_SCHEMA_URI = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"

_SEVERITY_TO_SARIF_LEVEL: dict[Severity, str] = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}

_SEVERITY_TO_SECURITY_SCORE: dict[Severity, str] = {
    Severity.CRITICAL: "9.0",
    Severity.HIGH: "7.5",
    Severity.MEDIUM: "5.0",
    Severity.LOW: "3.0",
    Severity.INFO: "0.0",
}


def _build_rule_entry(finding: Finding) -> dict[str, Any]:
    tags = [finding.cwe_id]
    tags.extend(ref.control_id for ref in finding.control_references)
    unique_tags = list(dict.fromkeys(tags))
    security_severity = (
        f"{finding.cvss_score:.1f}"
        if finding.cvss_score is not None
        else _SEVERITY_TO_SECURITY_SCORE[finding.severity]
    )

    return {
        "id": finding.rule_id,
        "name": finding.title,
        "shortDescription": {"text": finding.title},
        "fullDescription": {"text": finding.description},
        "help": {"text": finding.remediation},
        "properties": {
            "tags": unique_tags,
            "security-severity": security_severity,
        },
    }


def _build_result_entry(finding: Finding) -> dict[str, Any]:
    endpoint_uri = finding.endpoint.lstrip("/") or "/"
    properties: dict[str, Any] = {
        "severity": finding.severity.value,
        "confidence": finding.confidence.value,
        "cwe": finding.cwe_id,
        "method": finding.method,
        "endpoint": finding.endpoint,
        "controlReferences": [
            {
                "framework": ref.framework,
                "controlId": ref.control_id,
                "title": ref.title,
            }
            for ref in finding.control_references
        ],
        "evidenceSummary": finding.evidence.summary,
    }
    if finding.cvss_vector is not None:
        properties["cvssVector"] = finding.cvss_vector
    if finding.cvss_score is not None:
        properties["cvssScore"] = finding.cvss_score

    return {
        "ruleId": finding.rule_id,
        "level": _SEVERITY_TO_SARIF_LEVEL[finding.severity],
        "message": {
            "text": f"{finding.title} ({finding.confidence.value}): {finding.evidence.summary}",
        },
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {
                        "uri": endpoint_uri,
                    },
                },
                "logicalLocations": [
                    {
                        "fullyQualifiedName": finding.operation_id,
                        "kind": "endpoint",
                    }
                ],
            }
        ],
        "partialFingerprints": {
            "septone/v1": finding.fingerprint,
        },
        "properties": properties,
    }


def export_sarif(result: ScanResult) -> dict[str, Any]:
    """Convert a ScanResult into an OASIS SARIF v2.1.0 JSON-serializable dict."""
    rules_by_id: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for finding in result.findings:
        if finding.rule_id not in rules_by_id:
            rules_by_id[finding.rule_id] = _build_rule_entry(finding)
        results.append(_build_result_entry(finding))

    return {
        "$schema": SARIF_SCHEMA_URI,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Septone",
                        "version": __version__,
                        "informationUri": "https://github.com/septone/septone",
                        "rules": list(rules_by_id.values()),
                    }
                },
                "results": results,
                "invocations": [
                    {
                        "executionSuccessful": len(result.errors) == 0,
                        "startTimeUtc": result.started_at.isoformat(),
                        "endTimeUtc": result.completed_at.isoformat(),
                    }
                ],
            }
        ],
    }


def write_sarif(result: ScanResult, output_path: Path) -> Path:
    """Write a ScanResult as formatted UTF-8 SARIF v2.1.0 JSON."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    sarif_doc = export_sarif(result)
    output_path.write_text(json.dumps(sarif_doc, indent=2), encoding="utf-8")
    return output_path
