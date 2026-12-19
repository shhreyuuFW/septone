"""Unit tests for offline HTML/CSV reports, CLI flags, API endpoints, and GitHub Action."""

from __future__ import annotations

import csv
import io
import json
from datetime import UTC, datetime
from pathlib import Path

import httpx
import pytest
import yaml
from typer.testing import CliRunner

from septone.api.app import create_app
from septone.cli.main import app as cli_app
from septone.core.config import DeploymentMode, SafetyProfile, SeptoneSettings
from septone.models.finding import (
    Confidence,
    Evidence,
    Finding,
    HttpTransaction,
    Severity,
    TriageState,
)
from septone.models.scan import ScanResult
from septone.reporting import (
    CSV_COLUMNS,
    export_csv_report,
    render_html_report,
    write_csv_report,
    write_html_report,
)
from septone.storage.database import DatabaseManager
from septone.storage.repository import ScanRepository

_REPO_ROOT = Path(__file__).resolve().parents[2]


def _make_sample_result() -> ScanResult:
    """Build a representative ScanResult including XSS, formula-injection, and PII test data."""
    # Construct synthetic test bearer value dynamically for redaction verification.
    fake_jwt = ".".join(
        ("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9", "eyJzdWIiOiIxMjM0NTY3ODkwIn0", "abc123def456")
    )
    pii_header = f"Bearer {fake_jwt}"
    findings = [
        Finding(
            rule_id="SPT-XSS-TEST",
            title='Reflected <script>alert(1)</script> " onmouseover="alert(2)"',
            description="Payload =CMD|' /C calc'!A0 with <img src=x onerror=alert(3)>.",
            severity=Severity.HIGH,
            confidence=Confidence.CONFIRMED,
            operation_id="get_search",
            endpoint="/api/search?q=<script>alert(4)</script>",
            method="GET",
            evidence=Evidence(
                summary=f"Reflected token {pii_header} and formula +1+1",
                transactions=(
                    HttpTransaction(
                        method="GET",
                        url="https://api.example.test/api/search?q=<script>alert(4)</script>",
                        request_headers={"Authorization": pii_header},
                        request_body_preview='{"q":"<script>alert(5)</script>"}',
                        status_code=200,
                        response_headers={"Content-Type": "text/html"},
                        response_body_preview="<div><script>alert(6)</script></div>",
                        elapsed_ms=14.2,
                    ),
                ),
            ),
            remediation="-2+3 Neutralize output encoding",
            cwe_id="CWE-79",
            triage_state=TriageState.OPEN,
            fingerprint="fp-xss-001",
        ),
        Finding(
            rule_id="SPT-CSV-FORMULA",
            title="@SUM(A1:A2) Header issue",
            description="Tab-prefixed formula test",
            severity=Severity.MEDIUM,
            confidence=Confidence.FIRM,
            operation_id="get_health",
            endpoint="/api/health",
            method="GET",
            evidence=Evidence(summary="\t=1+2"),
            remediation="  =HYPERLINK(\"https://evil.example\")",
            cwe_id="CWE-200",
            triage_state=TriageState.CONFIRMED,
            fingerprint="fp-csv-002",
        ),
    ]
    now = datetime.now(UTC)
    return ScanResult(
        scan_id="scan-report-test-01",
        target_base_url="https://api.example.test",
        safety_profile=SafetyProfile.PASSIVE,
        started_at=now,
        completed_at=now,
        operations_scanned=2,
        findings=findings,
        errors=["Minor warning: <script>alert('err')</script>"],
    )


def test_html_report_escapes_xss_is_offline_and_redacts_pii(tmp_path: Path) -> None:
    result = _make_sample_result()
    html_doc = render_html_report(result)

    # No raw unescaped XSS payloads anywhere in rendered HTML.
    assert "<script>alert(1)</script>" not in html_doc
    assert "<script>alert(4)</script>" not in html_doc
    assert "<script>alert(5)</script>" not in html_doc
    assert "<script>alert(6)</script>" not in html_doc
    assert "<script>alert('err')</script>" not in html_doc
    assert "<img src=x onerror=alert(3)>" not in html_doc
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_doc
    assert "&quot; onmouseover=&quot;alert(2)&quot;" in html_doc

    # Strictly offline: zero external script/link CDN references.
    lowered = html_doc.lower()
    assert '<script src="http' not in lowered
    assert "<script src='http" not in lowered
    assert '<link rel="stylesheet"' not in lowered
    assert "http-equiv=\"content-security-policy\"" in lowered

    # Print-to-PDF support and honest compliance framing.
    assert "@media print" in html_doc
    assert "Control Reference Mapping" in html_doc
    assert "do not constitute automated regulatory certification" in html_doc

    # Raw JWT token must be redacted before appearing in output.
    assert "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9" not in html_doc

    # Disk writer creates parent directories.
    out_file = tmp_path / "nested" / "report.html"
    written = write_html_report(result, out_file)
    assert written == out_file
    assert out_file.is_file()
    assert "Septone Security Assessment Report" in out_file.read_text(encoding="utf-8")


def test_csv_report_neutralizes_formula_injection_and_redacts_pii(tmp_path: Path) -> None:
    result = _make_sample_result()
    csv_text = export_csv_report(result)

    reader = csv.DictReader(io.StringIO(csv_text))
    assert tuple(reader.fieldnames or ()) == CSV_COLUMNS
    rows = list(reader)
    assert len(rows) == 2

    # First row is HIGH severity (sorted descending).
    high_row = rows[0]
    assert high_row["severity"] == "high"
    assert high_row["rule_id"] == "SPT-XSS-TEST"
    assert high_row["remediation"].startswith("'-2+3")
    assert "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9" not in high_row["evidence_summary"]

    # Second row is MEDIUM severity with leading formula characters.
    med_row = rows[1]
    assert med_row["severity"] == "medium"
    assert med_row["title"].startswith("'@SUM(A1:A2)")
    assert med_row["evidence_summary"].startswith("'\t=1+2")
    assert med_row["remediation"].startswith("'  =HYPERLINK")

    out_file = tmp_path / "nested" / "report.csv"
    written = write_csv_report(result, out_file)
    assert written == out_file
    assert out_file.is_file()
    assert "SPT-XSS-TEST" in out_file.read_text(encoding="utf-8")


def test_cli_lint_exports_html_csv_and_sarif(tmp_path: Path) -> None:
    spec_path = tmp_path / "openapi.json"
    spec_path.write_text(
        json.dumps(
            {
                "openapi": "3.0.3",
                "info": {"title": "Sample API", "version": "1.0.0"},
                "servers": [{"url": "http://api.example.test"}],
                "paths": {
                    "/users/{id}": {
                        "get": {
                            "operationId": "getUser",
                            "parameters": [
                                {
                                    "name": "id",
                                    "in": "path",
                                    "required": True,
                                    "schema": {"type": "string"},
                                }
                            ],
                            "responses": {"200": {"description": "OK"}},
                        }
                    }
                },
            }
        ),
        encoding="utf-8",
    )

    html_out = tmp_path / "out.html"
    csv_out = tmp_path / "out.csv"
    sarif_out = tmp_path / "out.sarif"

    runner = CliRunner()
    cli_result = runner.invoke(
        cli_app,
        [
            "lint",
            "--openapi",
            str(spec_path),
            "--html-out",
            str(html_out),
            "--csv-out",
            str(csv_out),
            "--sarif",
            str(sarif_out),
        ],
    )
    assert cli_result.exit_code == 0, cli_result.output
    assert html_out.is_file() and html_out.stat().st_size > 0
    assert csv_out.is_file() and csv_out.stat().st_size > 0
    assert sarif_out.is_file() and sarif_out.stat().st_size > 0
    assert "Control Reference Mapping" in html_out.read_text(encoding="utf-8")


@pytest.mark.asyncio
async def test_api_report_html_and_csv_endpoints(tmp_path: Path) -> None:
    db_path = tmp_path / "platform.db"
    settings = SeptoneSettings(
        deployment_mode=DeploymentMode.TEAM_PLATFORM,
        database_url=f"sqlite+aiosqlite:///{db_path.as_posix()}",
        cookie_secure=False,
    )
    db = DatabaseManager(settings.database_url)
    try:
        await db.create_all()
        sample = _make_sample_result()
        async with db.session() as session:
            repo = ScanRepository(session)
            await repo.save_scan_result(sample)

        fastapi_app = create_app(settings=settings, db_manager=db, start_worker=False)
        transport = httpx.ASGITransport(app=fastapi_app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            boot_resp = await client.post(
                "/api/v1/auth/bootstrap",
                json={"email": "admin@example.test", "password": "StrongPassword!123"},
            )
            assert boot_resp.status_code == 201

            login_resp = await client.post(
                "/api/v1/auth/login",
                json={"email": "admin@example.test", "password": "StrongPassword!123"},
            )
            assert login_resp.status_code == 200

            session_resp = await client.get("/api/v1/auth/session")
            assert session_resp.status_code == 200
            session_data = session_resp.json()
            assert session_data["user"]["email"] == "admin@example.test"
            assert session_data["csrf_token"]

            html_resp = await client.get(f"/api/v1/scans/{sample.scan_id}/report.html")
            assert html_resp.status_code == 200
            assert "text/html" in html_resp.headers["content-type"]
            assert f'filename="septone-{sample.scan_id}.html"' in html_resp.headers[
                "content-disposition"
            ]
            assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_resp.text

            csv_resp = await client.get(f"/api/v1/scans/{sample.scan_id}/report.csv")
            assert csv_resp.status_code == 200
            assert "text/csv" in csv_resp.headers["content-type"]
            assert f'filename="septone-{sample.scan_id}.csv"' in csv_resp.headers[
                "content-disposition"
            ]
            parsed = list(csv.DictReader(io.StringIO(csv_resp.text)))
            assert len(parsed) == 2

            missing_html = await client.get("/api/v1/scans/does-not-exist/report.html")
            assert missing_html.status_code == 404
            missing_csv = await client.get("/api/v1/scans/does-not-exist/report.csv")
            assert missing_csv.status_code == 404
    finally:
        await db.dispose()


def test_github_action_yaml_schema() -> None:
    action_path = _REPO_ROOT / "action.yml"
    assert action_path.is_file()
    data = yaml.safe_load(action_path.read_text(encoding="utf-8"))
    assert isinstance(data, dict)
    assert data["runs"]["using"] == "composite"

    inputs = data["inputs"]
    for required_input in (
        "mode",
        "openapi",
        "graphql-sdl",
        "fail-on",
        "sarif-output",
        "html-output",
        "upload-sarif",
    ):
        assert required_input in inputs

    steps = data["runs"]["steps"]
    uses_list = [step.get("uses", "") for step in steps if isinstance(step, dict)]
    assert "github/codeql-action/upload-sarif@v3" in uses_list
