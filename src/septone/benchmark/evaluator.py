"""Ground-truth benchmark loader and precision/recall evaluator."""

from __future__ import annotations

import json
from pathlib import Path

import yaml
from pydantic import ValidationError

from septone.benchmark.models import (
    BenchmarkManifest,
    BenchmarkTargetSpec,
    ExpectedFindingSpec,
    TargetBenchmarkScore,
)
from septone.models.finding import Finding
from septone.models.scan import ScanResult


class BenchmarkError(ValueError):
    """Raised when a benchmark manifest or evaluation input is invalid."""


def _parse_phase_tuple(phase: str) -> tuple[int, ...]:
    """Parse dotted integer phase string (e.g. '0.2') into a comparable tuple."""
    stripped = phase.strip()
    if not stripped:
        raise BenchmarkError("Phase string cannot be empty.")
    parts = stripped.split(".")
    parsed: list[int] = []
    for part in parts:
        if not part.isdigit():
            raise BenchmarkError(f"Invalid phase format: '{phase}'. Expected dotted integers.")
        parsed.append(int(part))
    return tuple(parsed)


def _normalize_endpoint(endpoint: str) -> str:
    """Normalize an API endpoint path for deterministic comparison."""
    cleaned = endpoint.strip()
    if not cleaned.startswith("/"):
        cleaned = f"/{cleaned}"
    if len(cleaned) > 1:
        cleaned = cleaned.rstrip("/")
    return cleaned


def load_benchmark_manifest(path: Path) -> BenchmarkManifest:
    """Load and validate a YAML benchmark manifest file."""
    if not path.is_file():
        raise BenchmarkError(f"Benchmark manifest not found: {path}")
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise BenchmarkError(f"Failed to read benchmark manifest {path}: {exc}") from exc

    if not isinstance(raw, dict):
        raise BenchmarkError("Benchmark manifest root must be a YAML mapping.")

    try:
        return BenchmarkManifest.model_validate(raw)
    except ValidationError as exc:
        raise BenchmarkError(f"Invalid benchmark manifest schema: {exc}") from exc


def _finding_matches_expected(finding: Finding, expected: ExpectedFindingSpec) -> bool:
    if finding.rule_id != expected.rule_id:
        return False
    if finding.method.upper() != expected.method.upper():
        return False
    if _normalize_endpoint(finding.endpoint) != _normalize_endpoint(expected.endpoint):
        return False
    if expected.cwe_id is not None and finding.cwe_id != expected.cwe_id:
        return False
    return True


def evaluate_scan_result(
    target: BenchmarkTargetSpec,
    result: ScanResult,
    *,
    max_phase: str | None = None,
) -> TargetBenchmarkScore:
    """Evaluate a ScanResult against a target's expected findings and FP traps."""
    max_phase_tuple = _parse_phase_tuple(max_phase) if max_phase is not None else None

    active_expectations: list[ExpectedFindingSpec] = []
    for exp in target.expected_findings:
        exp_phase = _parse_phase_tuple(exp.introduced_in_phase)
        if max_phase_tuple is None or exp_phase <= max_phase_tuple:
            active_expectations.append(exp)

    matched_expected_ids: list[str] = []
    matched_set: set[str] = set()
    unexpected_findings: list[str] = []
    forbidden_fp_hits: list[str] = []

    for finding in result.findings:
        finding_method = finding.method.upper()
        finding_endpoint = _normalize_endpoint(finding.endpoint)

        for fp_trap in target.forbidden_false_positives:
            trap_rule_ok = fp_trap.rule_id is None or fp_trap.rule_id == finding.rule_id
            if (
                trap_rule_ok
                and fp_trap.method.upper() == finding_method
                and _normalize_endpoint(fp_trap.endpoint) == finding_endpoint
            ):
                forbidden_fp_hits.append(fp_trap.id)

        matched_exp: ExpectedFindingSpec | None = None
        for exp in active_expectations:
            if exp.id not in matched_set and _finding_matches_expected(finding, exp):
                matched_exp = exp
                break

        if matched_exp is not None:
            matched_set.add(matched_exp.id)
            matched_expected_ids.append(matched_exp.id)
        else:
            unexpected_findings.append(f"{finding.rule_id} {finding_method} {finding_endpoint}")

    missed_expected_ids = [exp.id for exp in active_expectations if exp.id not in matched_set]

    true_positives = len(matched_expected_ids)
    expected_total = len(active_expectations)
    total_reported = len(result.findings)
    false_negatives = len(missed_expected_ids)
    false_positives = len(unexpected_findings)

    recall = round(true_positives / expected_total, 4) if expected_total > 0 else 1.0
    precision = round(true_positives / total_reported, 4) if total_reported > 0 else 1.0
    f1_score = (
        round((2.0 * precision * recall) / (precision + recall), 4)
        if (precision + recall) > 0.0
        else 0.0
    )

    return TargetBenchmarkScore(
        target_name=target.name,
        phase_filter=max_phase,
        total_reported=total_reported,
        true_positives=true_positives,
        expected_total=expected_total,
        false_negatives=false_negatives,
        false_positives=false_positives,
        forbidden_fp_hits=forbidden_fp_hits,
        matched_expected_ids=matched_expected_ids,
        missed_expected_ids=missed_expected_ids,
        unexpected_findings=unexpected_findings,
        recall=recall,
        precision=precision,
        f1_score=f1_score,
    )


def write_benchmark_report(scores: list[TargetBenchmarkScore], output_path: Path) -> Path:
    """Write benchmark scorecards as formatted UTF-8 JSON."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "scores": [score.model_dump(mode="json") for score in scores],
    }
    output_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return output_path
