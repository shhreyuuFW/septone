"""Unit tests for Nuclei-compatible YAML templates and ScanOrchestrator."""

from __future__ import annotations

import asyncio
import json
import time
from pathlib import Path
from typing import Any

import httpx
import pytest
from typer.testing import CliRunner

from septone.cli.main import app
from septone.core.config import SafetyProfile, SeptoneSettings
from septone.engine import AsyncTokenBucket, ScanOrchestrator, ScanProgressEvent
from septone.models.finding import Confidence, Evidence, Finding, Severity
from septone.models.operation import OperationGraph, OperationNode, ProtocolType
from septone.plugins.base import CheckPlugin
from septone.templates import (
    NucleiTemplateRunner,
    TemplateError,
    TemplateExtractor,
    TemplateMatcher,
    load_builtin_templates,
    load_template_from_yaml,
)


def test_builtin_templates_load_all_twenty_with_unique_ids() -> None:
    templates = load_builtin_templates()
    assert len(templates) == 20
    ids = [t.id for t in templates]
    assert len(set(ids)) == 20
    assert all(t.http[0].method in {"GET", "HEAD"} for t in templates)


def test_template_loader_supports_requests_alias_and_rejects_bad_regex() -> None:
    valid_yaml = """
id: legacy-requests-tpl
info:
  name: Legacy Alias Test
  severity: HIGH
  tags: test,cors
  classification:
    cwe-id: CWE-942
requests:
  - method: GET
    path:
      - "{{BaseURL}}/ping"
    matchers:
      - type: status
        status: [200]
"""
    tpl = load_template_from_yaml(valid_yaml)
    assert tpl.info.severity is Severity.HIGH
    assert tpl.info.tags == ("test", "cors")
    assert tpl.info.classification is not None
    assert tpl.info.classification.cwe_id == ["CWE-942"]

    bad_regex_yaml = """
id: bad-regex
info:
  name: Bad Regex
  severity: low
http:
  - method: GET
    path: ["{{BaseURL}}/"]
    matchers:
      - type: regex
        regex: ["[unclosed"]
"""
    with pytest.raises(TemplateError, match="Invalid matcher regex"):
        load_template_from_yaml(bad_regex_yaml)


def test_matchers_extractors_and_redos_timeout() -> None:
    runner = NucleiTemplateRunner(regex_timeout=0.05)
    resp = httpx.Response(
        200,
        headers={
            "Server": "nginx/1.24.0",
            "X-Powered-By": "Express",
            "Content-Type": "text/plain",
        },
        text="Hello API version=3.1.4!",
    )

    assert runner.evaluate_matcher(
        TemplateMatcher(type="status", status=(200, 201)),
        resp,
    )
    assert runner.evaluate_matcher(
        TemplateMatcher(
            type="word",
            words=("hello", "3.1.4"),
            condition="and",
            case_insensitive=True,
        ),
        resp,
    )
    assert not runner.evaluate_matcher(
        TemplateMatcher(type="word", words=("missing",), negative=False),
        resp,
    )
    assert runner.evaluate_matcher(
        TemplateMatcher(type="word", words=("missing",), negative=True),
        resp,
    )

    # ReDoS catastrophic backtracking must safely time out and return False
    redos_matcher = TemplateMatcher(type="regex", regex=("(a+)+$",))
    evil_resp = httpx.Response(200, text="a" * 32 + "!")
    assert runner.evaluate_matcher(redos_matcher, evil_resp) is False

    extracted = runner.evaluate_extractors(
        (
            TemplateExtractor(type="kval", name="server", kval=("server", "x_powered_by")),
            TemplateExtractor(
                type="regex",
                name="ver",
                regex=(r"version=(\d+\.\d+\.\d+)",),
                group=1,
            ),
        ),
        resp,
    )
    assert extracted["server"] == ["nginx/1.24.0", "Express"]
    assert extracted["ver"] == ["3.1.4"]


async def test_template_runner_safety_profiles() -> None:
    tpl = load_template_from_yaml(
        """
id: post-check
info:
  name: Post Check
  severity: medium
http:
  - method: POST
    path: ["{{BaseURL}}/mutate"]
    matchers:
      - type: status
        status: [200]
"""
    )
    calls = 0

    def _handler(_req: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(200, text="ok")

    runner = NucleiTemplateRunner()
    async with httpx.AsyncClient(transport=httpx.MockTransport(_handler)) as client:
        assert (
            await runner.execute_template(
                tpl,
                base_url="https://api.example.test",
                client=client,
                safety_profile=SafetyProfile.PASSIVE,
            )
            == []
        )
        assert (
            await runner.execute_template(
                tpl,
                base_url="https://api.example.test",
                client=client,
                safety_profile=SafetyProfile.SAFE_ACTIVE,
            )
            == []
        )
        assert calls == 0

        findings = await runner.execute_template(
            tpl,
            base_url="https://api.example.test",
            client=client,
            safety_profile=SafetyProfile.AGGRESSIVE,
        )
        assert len(findings) == 1
        assert calls == 1


async def test_builtin_templates_fire_on_weak_and_stay_quiet_on_hardened() -> None:
    by_id = {t.id: t for t in load_builtin_templates()}
    runner = NucleiTemplateRunner()

    def _weak_handler(req: httpx.Request) -> httpx.Response:
        origin = req.headers.get("origin", "")
        headers = {
            "Server": "Apache/2.4.52",
            "Set-Cookie": "sid=abc123; Path=/",
            "Access-Control-Allow-Credentials": "true",
        }
        if origin:
            headers["Access-Control-Allow-Origin"] = origin
        return httpx.Response(
            200,
            headers=headers,
            text="Traceback (most recent call last):\n  File 'app.py', line 12",
        )

    def _hardened_handler(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={
                "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
                "X-Content-Type-Options": "nosniff",
                "Content-Security-Policy": "default-src 'none'",
                "X-Frame-Options": "DENY",
                "Referrer-Policy": "no-referrer",
                "Permissions-Policy": "geolocation=()",
                "Cross-Origin-Opener-Policy": "same-origin",
                "Cross-Origin-Resource-Policy": "same-origin",
                "Cache-Control": "no-store",
                "Server": "cloudflare",
                "Set-Cookie": "sid=abc123; Path=/; HttpOnly; Secure; SameSite=Strict",
            },
            text='{"ok": true}',
        )

    check_ids = (
        "spt-cors-reflected-origin-credentials",
        "spt-hdr-hsts-missing",
        "spt-hdr-server-version-disclosure",
        "spt-cookie-missing-httponly",
        "spt-misconfig-stacktrace-disclosure",
    )

    async with httpx.AsyncClient(transport=httpx.MockTransport(_weak_handler)) as weak_client:
        for tid in check_ids:
            findings = await runner.execute_template(
                by_id[tid],
                base_url="https://weak.example.test",
                client=weak_client,
                safety_profile=SafetyProfile.SAFE_ACTIVE,
            )
            assert len(findings) == 1, f"Expected {tid} to match weak response"
            if tid == "spt-hdr-server-version-disclosure":
                assert findings[0].evidence.details["extracted"]["server"] == ["Apache/2.4.52"]

    async with httpx.AsyncClient(
        transport=httpx.MockTransport(_hardened_handler)
    ) as hardened_client:
        for tid in check_ids:
            findings = await runner.execute_template(
                by_id[tid],
                base_url="https://hardened.example.test",
                client=hardened_client,
                safety_profile=SafetyProfile.SAFE_ACTIVE,
            )
            assert findings == [], f"Unexpected false positive for {tid}"


async def test_token_bucket_pacing_and_cancellation() -> None:
    bucket = AsyncTokenBucket(rate_per_second=20.0, burst=1)
    assert await bucket.acquire() is True
    t0 = time.monotonic()
    assert await bucket.acquire() is True
    elapsed = time.monotonic() - t0
    assert elapsed >= 0.03

    cancel_ev = asyncio.Event()
    slow_bucket = AsyncTokenBucket(rate_per_second=0.2, burst=1)
    assert await slow_bucket.acquire() is True
    cancel_ev.set()
    t1 = time.monotonic()
    assert await slow_bucket.acquire(cancel_ev) is False
    assert (time.monotonic() - t1) < 0.2


class _SlowEchoPlugin(CheckPlugin):
    rule_id = "SPT-TEST-SLOW"
    name = "Slow Echo Plugin"
    description = "Test plugin emitting PII evidence for redaction verification."
    min_safety_profile = SafetyProfile.SAFE_ACTIVE
    supported_protocols = frozenset({ProtocolType.REST})

    def __init__(self, orchestrator_ref: list[ScanOrchestrator] | None = None) -> None:
        self._orchestrator_ref = orchestrator_ref

    async def execute(
        self,
        operation: OperationNode,
        client: httpx.AsyncClient,
        safety_profile: SafetyProfile,
    ) -> list[Finding]:
        await asyncio.sleep(0.01)
        if self._orchestrator_ref:
            self._orchestrator_ref[0].cancel()
        return [
            Finding(
                rule_id=self.rule_id,
                title="Test leak",
                description="Leak description",
                severity=Severity.MEDIUM,
                confidence=Confidence.FIRM,
                operation_id=operation.operation_id,
                endpoint=operation.path,
                method=operation.method,
                protocol=operation.protocol,
                evidence=Evidence(summary="Leaked email analyst@example.com"),
                remediation="Redact.",
                cwe_id="CWE-200",
            )
        ]


async def test_orchestrator_combined_plugins_templates_redaction_and_cancel() -> None:
    per_op_tpl = load_template_from_yaml(
        """
id: per-op-header
info:
  name: Missing nosniff on operation
  severity: low
  classification:
    cwe-id: CWE-693
http:
  - method: GET
    path: ["{{OperationURL}}"]
    matchers:
      - type: status
        status: [200]
"""
    )
    graph = OperationGraph(
        base_url="https://api.example.test",
        operations=[
            OperationNode(
                operation_id="op1",
                method="GET",
                path="/one",
                base_url="https://api.example.test",
            ),
            OperationNode(
                operation_id="op2",
                method="GET",
                path="/two",
                base_url="https://api.example.test",
            ),
        ],
    )
    events: list[ScanProgressEvent] = []
    settings = SeptoneSettings(max_concurrency=2, rate_limit_rps=50.0)
    orchestrator = ScanOrchestrator(
        settings,
        plugins=[_SlowEchoPlugin()],
        templates=[per_op_tpl],
        on_progress=events.append,
    )

    transport = httpx.MockTransport(lambda _req: httpx.Response(200, text="ok"))
    async with httpx.AsyncClient(transport=transport) as client:
        result = await orchestrator.run(graph, client=client)

    assert result.operations_scanned == 2
    assert len(events) == 4
    assert events[-1].completed_tasks == 4
    assert any("analyst@example.com" not in f.evidence.summary for f in result.findings)
    assert any(
        any(r.control_id == "API8:2023" for r in f.control_references)
        for f in result.findings
        if f.rule_id == "per-op-header"
    )

    # Verify cooperative cancellation halts subsequent tasks cleanly
    holder: list[ScanOrchestrator] = []
    cancel_orch = ScanOrchestrator(
        SeptoneSettings(max_concurrency=1),
        plugins=[_SlowEchoPlugin(holder)],
        templates=[],
    )
    holder.append(cancel_orch)
    async with httpx.AsyncClient(transport=transport) as client:
        cancelled_result = await cancel_orch.run(graph, client=client)
    assert len(cancelled_result.findings) == 1


def test_cli_scan_with_builtin_and_custom_templates(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _mock_client(_settings: Any) -> httpx.AsyncClient:
        return httpx.AsyncClient(
            transport=httpx.MockTransport(lambda _req: httpx.Response(200, text="ok"))
        )

    monkeypatch.setattr("septone.cli.main.build_async_client", _mock_client)
    spec_path = tmp_path / "spec.json"
    spec_path.write_text(
        json.dumps(
            {
                "openapi": "3.0.3",
                "servers": [{"url": "https://api.example.test"}],
                "paths": {"/health": {"get": {"responses": {"200": {"description": "OK"}}}}},
            }
        ),
        encoding="utf-8",
    )

    runner = CliRunner()
    builtin_res = runner.invoke(
        app,
        ["scan", "--openapi", str(spec_path), "--builtin-templates", "--rate-limit", "100"],
    )
    assert builtin_res.exit_code == 0
    assert "spt-hdr-hsts-missing" in builtin_res.output

    bad_tpl = tmp_path / "bad.yaml"
    bad_tpl.write_text("id: broken\ninfo: {}\n", encoding="utf-8")
    err_res = runner.invoke(
        app,
        ["scan", "--openapi", str(spec_path), "--templates", str(bad_tpl)],
    )
    assert err_res.exit_code == 2
