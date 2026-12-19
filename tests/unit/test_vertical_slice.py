"""End-to-end mocked unit tests for the Stage 0.2 vertical slice."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx
import respx
from typer.testing import CliRunner

from septone.cli.main import app
from septone.core.config import SafetyProfile, SeptoneSettings
from septone.discovery.openapi import parse_openapi_spec
from septone.engine.runner import ScanRunner
from septone.models.finding import Confidence, Severity
from septone.models.operation import OperationGraph, OperationNode
from septone.plugins.auth_bypass import UnauthenticatedProtectedEndpointCheck
from septone.reporting.sarif import SARIF_VERSION, export_sarif, write_sarif


def _protected_op(method: str = "GET", path: str = "/users/v1/private") -> OperationNode:
    return OperationNode(
        operation_id=f"{method}:{path}",
        method=method,
        path=path,
        base_url="http://target.local",
        requires_auth=True,
        security_schemes=("bearerAuth",),
    )


async def test_auth_bypass_check_confirmed_on_200_json() -> None:
    check = UnauthenticatedProtectedEndpointCheck()
    op = _protected_op()
    with respx.mock(assert_all_called=True) as mock:
        mock.get("http://target.local/users/v1/private").mock(
            return_value=httpx.Response(200, json={"users": [{"username": "alice"}]})
        )
        async with httpx.AsyncClient() as client:
            findings = await check.execute(op, client, SafetyProfile.SAFE_ACTIVE)

    assert len(findings) == 1
    finding = findings[0]
    assert finding.rule_id == "SPT-AUTH-001"
    assert finding.severity is Severity.HIGH
    assert finding.confidence is Confidence.CONFIRMED
    assert finding.cwe_id == "CWE-306"
    assert len(finding.fingerprint) == 16


async def test_auth_bypass_check_suppresses_protected_and_false_positives() -> None:
    check = UnauthenticatedProtectedEndpointCheck()
    op = _protected_op()

    with respx.mock() as mock:
        mock.get("http://target.local/users/v1/private").mock(
            side_effect=[
                httpx.Response(401, json={"error": "Unauthorized"}),
                httpx.Response(
                    200,
                    text="<html><form>Login</form></html>",
                    headers={"content-type": "text/html"},
                ),
                httpx.Response(200, json={"error": "Invalid or missing token"}),
            ]
        )
        async with httpx.AsyncClient() as client:
            assert await check.execute(op, client, SafetyProfile.SAFE_ACTIVE) == []
            assert await check.execute(op, client, SafetyProfile.SAFE_ACTIVE) == []
            assert await check.execute(op, client, SafetyProfile.SAFE_ACTIVE) == []


async def test_auth_bypass_check_respects_safety_profiles_and_public_ops() -> None:
    check = UnauthenticatedProtectedEndpointCheck()
    public_op = OperationNode(
        operation_id="public",
        method="GET",
        path="/health",
        base_url="http://target.local",
        requires_auth=False,
    )
    delete_op = _protected_op(method="DELETE", path="/users/v1/1")

    async with httpx.AsyncClient() as client:
        assert await check.execute(public_op, client, SafetyProfile.SAFE_ACTIVE) == []
        assert await check.execute(delete_op, client, SafetyProfile.SAFE_ACTIVE) == []
        assert await check.execute(_protected_op(), client, SafetyProfile.PASSIVE) == []


async def test_scan_runner_deduplicates_and_sarif_export(tmp_path: Path) -> None:
    op1 = _protected_op("GET", "/v1/secret")
    op2 = _protected_op("GET", "/v1/secret")
    graph = OperationGraph(base_url="http://target.local", operations=[op1, op2])
    settings = SeptoneSettings(_env_file=None, safety_profile=SafetyProfile.SAFE_ACTIVE)
    runner = ScanRunner(settings=settings)

    with respx.mock() as mock:
        mock.get("http://target.local/v1/secret").mock(
            return_value=httpx.Response(200, json={"secret": "exposed"})
        )
        result = await runner.run(graph)

    assert result.operations_scanned == 2
    assert len(result.findings) == 1

    sarif_doc = export_sarif(result)
    assert sarif_doc["version"] == SARIF_VERSION
    assert len(sarif_doc["runs"]) == 1
    run = sarif_doc["runs"][0]
    assert run["tool"]["driver"]["name"] == "Septone"
    assert len(run["tool"]["driver"]["rules"]) == 1
    assert len(run["results"]) == 1
    assert run["results"][0]["level"] == "error"
    assert run["results"][0]["partialFingerprints"]["septone/v1"] == result.findings[0].fingerprint

    out_path = tmp_path / "nested" / "out.sarif"
    write_sarif(result, out_path)
    loaded = json.loads(out_path.read_text(encoding="utf-8"))
    assert loaded["version"] == "2.1.0"


def test_cli_scan_end_to_end_fail_on_and_pass(tmp_path: Path) -> None:
    spec: dict[str, Any] = {
        "openapi": "3.0.3",
        "info": {"title": "VAmPI Mock", "version": "1.0.0"},
        "servers": [{"url": "http://vampi.mock:5002"}],
        "security": [{"bearerAuth": []}],
        "paths": {
            "/users/v1/_debug": {
                "get": {"operationId": "debugUsers", "responses": {"200": {"description": "OK"}}}
            },
            "/public": {
                "get": {
                    "operationId": "publicInfo",
                    "security": [],
                    "responses": {"200": {"description": "OK"}},
                }
            },
        },
    }
    # Sanity-check spec parses cleanly before CLI test
    assert len(parse_openapi_spec(spec).operations) == 2

    spec_path = tmp_path / "vampi.json"
    spec_path.write_text(json.dumps(spec), encoding="utf-8")
    sarif_path = tmp_path / "vampi.sarif"
    json_path = tmp_path / "vampi-result.json"

    runner = CliRunner()

    # 1. Vulnerable endpoint -> exit code 1 with --fail-on high, writes SARIF & JSON
    with respx.mock(assert_all_called=True) as mock:
        mock.get("http://vampi.mock:5002/users/v1/_debug").mock(
            return_value=httpx.Response(200, json=[{"username": "admin"}])
        )
        res_fail = runner.invoke(
            app,
            [
                "scan",
                "--openapi",
                str(spec_path),
                "--sarif",
                str(sarif_path),
                "--json-out",
                str(json_path),
                "--fail-on",
                "high",
            ],
        )

    assert res_fail.exit_code == 1
    assert sarif_path.is_file()
    assert json_path.is_file()
    sarif_data = json.loads(sarif_path.read_text(encoding="utf-8"))
    assert len(sarif_data["runs"][0]["results"]) == 1
    result_data = json.loads(json_path.read_text(encoding="utf-8"))
    assert len(result_data["findings"]) == 1

    # 2. Protected endpoint (401) -> exit code 0 even with --fail-on high
    with respx.mock(assert_all_called=True) as mock:
        mock.get("http://vampi.mock:5002/users/v1/_debug").mock(
            return_value=httpx.Response(401, json={"message": "Missing token"})
        )
        res_pass = runner.invoke(
            app,
            [
                "scan",
                "--openapi",
                str(spec_path),
                "--fail-on",
                "high",
            ],
        )

    assert res_pass.exit_code == 0
