"""Unit tests for the Septone benchmark manifest, evaluator, and CLI."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
import respx
from typer.testing import CliRunner

from septone.benchmark.evaluator import (
    evaluate_scan_result,
    load_benchmark_manifest,
    write_benchmark_report,
)
from septone.cli.main import app
from septone.core.config import SafetyProfile
from septone.models.finding import Confidence, Evidence, Finding, Severity
from septone.models.scan import ScanResult


def _make_finding(
    *,
    rule_id: str = "SPT-AUTH-001",
    method: str = "GET",
    endpoint: str = "/users/v1/_debug",
    cwe_id: str = "CWE-306",
) -> Finding:
    return Finding(
        rule_id=rule_id,
        title=f"Finding on {method} {endpoint}",
        description="Test finding",
        severity=Severity.HIGH,
        confidence=Confidence.CONFIRMED,
        operation_id=f"{method}:{endpoint}",
        endpoint=endpoint,
        method=method,
        evidence=Evidence(summary="Mocked proof"),
        remediation="Fix auth",
        cwe_id=cwe_id,
    )


def _make_scan_result(findings: list[Finding]) -> ScanResult:
    now = datetime.now(UTC)
    return ScanResult(
        target_base_url="http://localhost:5002",
        safety_profile=SafetyProfile.SAFE_ACTIVE,
        started_at=now,
        completed_at=now,
        operations_scanned=4,
        findings=findings,
    )


def test_load_repo_benchmark_manifest() -> None:
    manifest = load_benchmark_manifest(Path("benchmarks/expected_findings.yaml"))
    assert set(manifest.targets.keys()) == {"vampi", "dvga", "genuni", "crapi"}
    assert manifest.targets["vampi"].openapi_url == "http://localhost:5002/openapi.json"


def test_evaluate_scan_result_perfect_and_phase_filtered() -> None:
    manifest = load_benchmark_manifest(Path("benchmarks/expected_findings.yaml"))
    vampi = manifest.targets["vampi"]
    result = _make_scan_result([_make_finding()])

    score_02 = evaluate_scan_result(vampi, result, max_phase="0.2")
    assert score_02.true_positives == 1
    assert score_02.expected_total == 1
    assert score_02.false_positives == 0
    assert score_02.false_negatives == 0
    assert score_02.forbidden_fp_hits == []
    assert score_02.recall == 1.0
    assert score_02.precision == 1.0
    assert score_02.f1_score == 1.0

    # Without phase filter, future 3.2/4.2 expectations count as missed
    score_all = evaluate_scan_result(vampi, result)
    assert score_all.expected_total == 3
    assert score_all.false_negatives == 2
    assert len(score_all.missed_expected_ids) == 2


def test_evaluate_scan_result_catches_unexpected_and_forbidden_fps(tmp_path: Path) -> None:
    manifest = load_benchmark_manifest(Path("benchmarks/expected_findings.yaml"))
    vampi = manifest.targets["vampi"]
    result = _make_scan_result(
        [
            _make_finding(),
            _make_finding(method="GET", endpoint="/"),
        ]
    )

    score = evaluate_scan_result(vampi, result, max_phase="0.2")
    assert score.true_positives == 1
    assert score.false_positives == 1
    assert score.forbidden_fp_hits == ["vampi-fp-root"]
    assert score.unexpected_findings == ["SPT-AUTH-001 GET /"]
    assert score.recall == 1.0
    assert score.precision == 0.5

    out_path = tmp_path / "scorecard.json"
    write_benchmark_report([score], out_path)
    loaded = json.loads(out_path.read_text(encoding="utf-8"))
    assert loaded["scores"][0]["target_name"] == "VAmPI (REST)"


def test_cli_benchmark_offline_results_json(tmp_path: Path) -> None:
    runner = CliRunner()

    clean_json = tmp_path / "clean.json"
    clean_json.write_text(_make_scan_result([_make_finding()]).model_dump_json(), encoding="utf-8")
    out_file = tmp_path / "bench.json"

    res_ok = runner.invoke(
        app,
        [
            "benchmark",
            "--target",
            "vampi",
            "--results-json",
            str(clean_json),
            "--phase",
            "0.2",
            "--min-recall",
            "1.0",
            "--max-fp",
            "0",
            "--out",
            str(out_file),
        ],
    )
    assert res_ok.exit_code == 0
    assert out_file.is_file()

    noisy_json = tmp_path / "noisy.json"
    noisy_json.write_text(
        _make_scan_result([_make_finding(), _make_finding(endpoint="/createdb")]).model_dump_json(),
        encoding="utf-8",
    )
    res_fail = runner.invoke(
        app,
        [
            "benchmark",
            "--target",
            "vampi",
            "--results-json",
            str(noisy_json),
            "--phase",
            "0.2",
            "--max-fp",
            "0",
        ],
    )
    assert res_fail.exit_code == 1


def test_cli_benchmark_live_mocked_vampi() -> None:
    spec: dict[str, Any] = {
        "openapi": "3.0.3",
        "info": {"title": "VAmPI", "version": "1.0.0"},
        "servers": [{"url": "http://localhost:5002"}],
        "security": [{"bearerAuth": []}],
        "paths": {
            "/users/v1/_debug": {
                "get": {"operationId": "debugUsers", "responses": {"200": {"description": "OK"}}}
            },
            "/": {
                "get": {
                    "operationId": "root",
                    "security": [],
                    "responses": {"200": {"description": "OK"}},
                }
            },
        },
    }

    runner = CliRunner()
    with respx.mock(assert_all_called=True) as mock:
        mock.get("http://localhost:5002/openapi.json").mock(
            return_value=httpx.Response(200, json=spec)
        )
        mock.get("http://localhost:5002/users/v1/_debug").mock(
            return_value=httpx.Response(200, json=[{"username": "admin"}])
        )
        res = runner.invoke(
            app,
            [
                "benchmark",
                "--target",
                "vampi",
                "--phase",
                "0.2",
                "--min-recall",
                "1.0",
                "--max-fp",
                "0",
            ],
        )

    assert res.exit_code == 0
    assert "1.0000" in res.stdout
