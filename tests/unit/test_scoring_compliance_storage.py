"""Unit tests for CVSS scoring, compliance mapping, SARIF CVSS export, and async storage."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import pytest
from sqlalchemy import text

from septone.compliance import ControlReferenceMapper
from septone.core.config import SafetyProfile, SeptoneSettings
from septone.engine.runner import ScanRunner
from septone.models.finding import (
    Confidence,
    ControlReference,
    Evidence,
    Finding,
    HttpTransaction,
    Severity,
    TriageState,
)
from septone.models.operation import OperationGraph, OperationNode, ProtocolType
from septone.models.scan import ScanResult
from septone.reporting.sarif import export_sarif
from septone.scoring import (
    RULE_DEFAULT_CVSS,
    CvssError,
    calculate_cvss31,
    calculate_cvss40,
    score_cvss,
    severity_from_cvss,
)
from septone.storage import DatabaseManager, ScanRepository


def _sample_finding(
    *,
    rule_id: str = "SPT-AUTH-001",
    cwe_id: str = "CWE-306",
    fingerprint: str = "fp-auth-001",
    cvss_vector: str | None = None,
    cvss_score: float | None = None,
    evidence_summary: str = "Unauthenticated GET /api/v1/users/profile returned HTTP 200",
) -> Finding:
    return Finding(
        rule_id=rule_id,
        title="Unauthenticated access to protected endpoint",
        description=(
            "Endpoint declares bearer authentication but responded 200 without credentials."
        ),
        severity=Severity.HIGH,
        confidence=Confidence.FIRM,
        operation_id="getProfile",
        endpoint="/api/v1/users/profile",
        method="GET",
        protocol=ProtocolType.REST,
        evidence=Evidence(
            summary=evidence_summary,
            transactions=(
                HttpTransaction(
                    method="GET",
                    url="https://api.example.com/api/v1/users/profile",
                    status_code=200,
                    response_body_preview='{"id": 1}',
                ),
            ),
        ),
        remediation="Require a verified bearer token on all protected routes.",
        cwe_id=cwe_id,
        control_references=(),
        cvss_vector=cvss_vector,
        cvss_score=cvss_score,
        triage_state=TriageState.OPEN,
        fingerprint=fingerprint,
    )


def test_cvss31_standard_vectors_and_roundup() -> None:
    crit = calculate_cvss31("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
    assert crit.version == "3.1"
    assert crit.base_score == 9.8
    assert crit.severity == Severity.CRITICAL

    high = score_cvss(RULE_DEFAULT_CVSS["SPT-AUTH-001"])
    assert high.base_score == 7.5
    assert high.severity == Severity.HIGH

    med = calculate_cvss31("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N")
    assert med.base_score == 5.4
    assert med.severity == Severity.MEDIUM

    changed_scope = calculate_cvss31("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H")
    assert changed_scope.base_score == 10.0
    assert changed_scope.severity == Severity.CRITICAL

    none_impact = calculate_cvss31("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N")
    assert none_impact.base_score == 0.0
    assert none_impact.severity == Severity.INFO


def test_cvss40_bounds_and_monotonicity() -> None:
    max_score = score_cvss("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H")
    assert max_score.version == "4.0"
    assert max_score.base_score == 10.0
    assert max_score.severity == Severity.CRITICAL

    zero_score = calculate_cvss40(
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N"
    )
    assert zero_score.base_score == 0.0
    assert zero_score.severity == Severity.INFO

    network_vc_high = calculate_cvss40(
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N"
    )
    local_vc_high = calculate_cvss40(
        "CVSS:4.0/AV:L/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N"
    )
    local_vc_low = calculate_cvss40(
        "CVSS:4.0/AV:L/AC:L/AT:N/PR:N/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N"
    )
    assert network_vc_high.base_score > local_vc_high.base_score > local_vc_low.base_score > 0.0


@pytest.mark.parametrize(
    "bad_vector",
    [
        "",
        "CVSS:2.0/AV:N/AC:L/Au:N/C:P/I:P/A:P",
        "CVSS:3.1/",
        "CVSS:3.1/AV:N/AC:L/PR:N",
        "CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "CVSS:3.1/AV:N/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "CVSS:3.1/AV/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N",
        "CVSS:4.0/AV:Z/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N",
    ],
)
def test_cvss_invalid_vectors_raise(bad_vector: str) -> None:
    with pytest.raises(CvssError):
        score_cvss(bad_vector)


def test_severity_from_cvss_bounds() -> None:
    assert severity_from_cvss(0.0) == Severity.INFO
    assert severity_from_cvss(3.9) == Severity.LOW
    assert severity_from_cvss(4.0) == Severity.MEDIUM
    assert severity_from_cvss(7.0) == Severity.HIGH
    assert severity_from_cvss(9.0) == Severity.CRITICAL
    with pytest.raises(CvssError):
        severity_from_cvss(-0.1)
    with pytest.raises(CvssError):
        severity_from_cvss(10.1)


def test_control_reference_mapper_mappings_enrichment_and_summary() -> None:
    mapper = ControlReferenceMapper()

    expected_owasp = {
        "CWE-639": "API1:2023",
        "CWE-306": "API2:2023",
        "CWE-287": "API2:2023",
        "CWE-347": "API2:2023",
        "CWE-213": "API3:2023",
        "CWE-915": "API3:2023",
        "CWE-200": "API3:2023",
        "CWE-400": "API4:2023",
        "CWE-770": "API4:2023",
        "CWE-285": "API5:2023",
        "CWE-362": "API6:2023",
        "CWE-918": "API7:2023",
        "CWE-89": "API8:2023",
        "CWE-79": "API8:2023",
        "CWE-78": "API8:2023",
        "CWE-1336": "API8:2023",
    }
    for cwe, owasp_id in expected_owasp.items():
        refs = mapper.map_cwe(cwe)
        owasp_refs = [r for r in refs if r.framework == "OWASP API Top 10 (2023)"]
        assert [r.control_id for r in owasp_refs] == [owasp_id]

    assert mapper.map_cwe("639") == mapper.map_cwe("cwe-639")
    assert mapper.map_cwe("CWE-99999") == ()

    pre_existing = ControlReference(
        framework="OWASP API Top 10 (2023)",
        control_id="API2:2023",
        title="Broken Authentication",
    )
    finding = _sample_finding().model_copy(update={"control_references": (pre_existing,)})
    enriched = mapper.enrich_finding(finding)

    assert enriched.cvss_vector == RULE_DEFAULT_CVSS["SPT-AUTH-001"]
    assert enriched.cvss_score == 7.5
    frameworks = {ref.framework for ref in enriched.control_references}
    assert {
        "OWASP API Top 10 (2023)",
        "OWASP ASVS v4.0.3",
        "PCI-DSS v4.0",
        "GDPR",
        "India DPDP Act 2023",
        "ISO/IEC 27001:2022",
    }.issubset(frameworks)
    assert (
        sum(
            1
            for ref in enriched.control_references
            if ref.framework == "OWASP API Top 10 (2023)" and ref.control_id == "API2:2023"
        )
        == 1
    )

    sqli = mapper.enrich_finding(
        _sample_finding(rule_id="SPT-SQLI-001", cwe_id="CWE-89", fingerprint="fp2")
    )
    summary = mapper.summarize_by_framework([enriched, sqli])
    assert summary["OWASP API Top 10 (2023)"]["API2:2023"] == 1
    assert summary["OWASP API Top 10 (2023)"]["API8:2023"] == 1
    assert summary["GDPR"]["Art. 32"] == 2


def test_sarif_exporter_includes_cvss_metadata() -> None:
    mapper = ControlReferenceMapper()
    finding = mapper.enrich_finding(_sample_finding())
    result = ScanResult(
        scan_id="scan-sarif-1",
        target_base_url="https://api.example.com",
        safety_profile=SafetyProfile.SAFE_ACTIVE,
        started_at=datetime.now(UTC),
        completed_at=datetime.now(UTC),
        operations_scanned=1,
        findings=[finding],
    )

    sarif = export_sarif(result)
    run = sarif["runs"][0]
    rule = run["tool"]["driver"]["rules"][0]
    sarif_result = run["results"][0]

    assert rule["properties"]["security-severity"] == "7.5"
    assert sarif_result["properties"]["cvssVector"] == RULE_DEFAULT_CVSS["SPT-AUTH-001"]
    assert sarif_result["properties"]["cvssScore"] == 7.5


async def test_scan_runner_enriches_findings_with_controls_and_cvss() -> None:
    def _handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"user": "alice"})

    transport = httpx.MockTransport(_handler)
    graph = OperationGraph(
        base_url="https://api.example.com",
        operations=[
            OperationNode(
                operation_id="getSecret",
                protocol=ProtocolType.REST,
                method="GET",
                path="/api/secret",
                base_url="https://api.example.com",
                requires_auth=True,
                security_schemes=("bearerAuth",),
            )
        ],
    )
    settings = SeptoneSettings(safety_profile=SafetyProfile.SAFE_ACTIVE)
    runner = ScanRunner(settings)

    async with httpx.AsyncClient(base_url="https://api.example.com", transport=transport) as client:
        scan_result = await runner.run(graph, client=client)

    assert len(scan_result.findings) == 1
    finding = scan_result.findings[0]
    assert finding.cvss_score == 7.5
    assert finding.cvss_vector == RULE_DEFAULT_CVSS["SPT-AUTH-001"]
    assert any(ref.control_id == "API2:2023" for ref in finding.control_references)
    assert any(ref.framework == "India DPDP Act 2023" for ref in finding.control_references)


async def test_sqlite_wal_storage_roundtrip_and_persistent_triage(tmp_path: Path) -> None:
    db_path = tmp_path / "septone_test.db"
    db = DatabaseManager(f"sqlite+aiosqlite:///{db_path}")

    try:
        await db.create_all()

        async with db.session() as session:
            journal_mode = await session.scalar(text("PRAGMA journal_mode"))
            busy_timeout = await session.scalar(text("PRAGMA busy_timeout"))
            assert isinstance(journal_mode, str)
            assert journal_mode.lower() == "wal"
            assert busy_timeout == 5000

        mapper = ControlReferenceMapper()
        finding_with_pii = mapper.enrich_finding(
            _sample_finding(
                fingerprint="fp-persist-1",
                evidence_summary="Leaked email security-audit@example.com in response",
            )
        )
        t0 = datetime(2026, 12, 18, 10, 0, tzinfo=UTC)
        scan1 = ScanResult(
            scan_id="scan-001",
            target_base_url="https://api.example.com",
            safety_profile=SafetyProfile.SAFE_ACTIVE,
            started_at=t0,
            completed_at=t0 + timedelta(seconds=5),
            operations_scanned=4,
            findings=[finding_with_pii],
            errors=[],
        )

        async with db.session() as session:
            repo = ScanRepository(session)
            await repo.save_scan_result(scan1)

        async with db.session() as session:
            repo = ScanRepository(session)
            loaded1 = await repo.get_scan_result("scan-001")
            assert loaded1 is not None
            assert loaded1.scan_id == "scan-001"
            assert len(loaded1.findings) == 1
            reloaded_finding = loaded1.findings[0]
            assert reloaded_finding.cvss_score == 7.5
            assert reloaded_finding.cvss_vector == RULE_DEFAULT_CVSS["SPT-AUTH-001"]
            assert "security-audit@example.com" not in reloaded_finding.evidence.summary
            assert len(reloaded_finding.control_references) == len(
                finding_with_pii.control_references
            )

            await repo.set_triage_state(
                "fp-persist-1",
                TriageState.FALSE_POSITIVE,
                reason="Publicly documented health endpoint",
                updated_by="analyst@example.org",
            )

        # Save a newer scan whose raw finding has OPEN triage_state;
        # reloading must automatically overlay FALSE_POSITIVE from TriageRecord.
        scan2 = ScanResult(
            scan_id="scan-002",
            target_base_url="https://api.example.com",
            safety_profile=SafetyProfile.SAFE_ACTIVE,
            started_at=t0 + timedelta(hours=1),
            completed_at=t0 + timedelta(hours=1, seconds=3),
            operations_scanned=4,
            findings=[finding_with_pii],
            errors=["minor timeout"],
        )

        async with db.session() as session:
            repo = ScanRepository(session)
            await repo.save_scan_result(scan2)

        async with db.session() as session:
            repo = ScanRepository(session)
            loaded2 = await repo.get_scan_result("scan-002")
            assert loaded2 is not None
            assert loaded2.findings[0].triage_state == TriageState.FALSE_POSITIVE
            assert loaded2.errors == ["minor timeout"]

            summaries = await repo.list_scans()
            assert [s.scan_id for s in summaries] == ["scan-002", "scan-001"]
            assert summaries[0].finding_count == 1

            assert await repo.delete_scan("scan-001") is True
            assert await repo.delete_scan("does-not-exist") is False
            assert await repo.get_scan_result("scan-001") is None

            triage_map = await repo.get_triage_map(["fp-persist-1"])
            assert triage_map == {"fp-persist-1": TriageState.FALSE_POSITIVE}
    finally:
        await db.dispose()
