"""Async ScanOrchestrator with concurrency caps, token-bucket rate limiting, and cancel."""

from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import Callable, Coroutine, Sequence
from datetime import UTC, datetime
from typing import Any

import httpx
from pydantic import BaseModel, ConfigDict

from septone.compliance.mapper import ControlReferenceMapper
from septone.core.config import SeptoneSettings
from septone.core.transport import build_async_client
from septone.models.finding import Finding
from septone.models.operation import OperationGraph, OperationNode
from septone.models.scan import ScanResult
from septone.plugins.auth_bypass import UnauthenticatedProtectedEndpointCheck
from septone.plugins.base import SAFETY_PROFILE_RANK, CheckPlugin
from septone.security.redactor import PIIRedactor
from septone.templates.models import NucleiTemplate
from septone.templates.runner import NucleiTemplateRunner, template_uses_operation_url

logger = logging.getLogger(__name__)


class ScanProgressEvent(BaseModel):
    """Telemetry snapshot emitted by ScanOrchestrator as tasks finish or cancel."""

    model_config = ConfigDict(frozen=True)

    completed_tasks: int
    total_tasks: int
    findings_count: int
    errors_count: int
    cancelled: bool = False
    current_rule_id: str = ""
    current_operation_id: str = ""


class AsyncTokenBucket:
    """Async token-bucket rate limiter supporting immediate cooperative cancellation."""

    def __init__(self, rate_per_second: float, burst: int | None = None) -> None:
        self.rate_per_second = float(rate_per_second)
        if self.rate_per_second <= 0.0:
            self.capacity = 0.0
            self._tokens = 0.0
        else:
            self.capacity = float(burst if burst is not None else max(1, int(self.rate_per_second)))
            self._tokens = self.capacity
        self._last_refill = time.monotonic()
        self._lock = asyncio.Lock()

    async def acquire(self, cancel_event: asyncio.Event | None = None) -> bool:
        """Acquire one request token; return False if cancelled before acquiring."""
        if cancel_event is not None and cancel_event.is_set():
            return False
        if self.rate_per_second <= 0.0:
            return True

        while True:
            async with self._lock:
                now = time.monotonic()
                elapsed = max(0.0, now - self._last_refill)
                self._last_refill = now
                self._tokens = min(self.capacity, self._tokens + elapsed * self.rate_per_second)
                if self._tokens >= 1.0:
                    self._tokens -= 1.0
                    return True
                wait_seconds = (1.0 - self._tokens) / self.rate_per_second

            if cancel_event is None:
                await asyncio.sleep(wait_seconds)
            else:
                try:
                    await asyncio.wait_for(cancel_event.wait(), timeout=wait_seconds)
                    return False
                except TimeoutError:
                    continue


class ScanOrchestrator:
    """Coordinates Python CheckPlugins and Nuclei-compatible YAML templates."""

    def __init__(
        self,
        settings: SeptoneSettings,
        plugins: Sequence[CheckPlugin] | None = None,
        *,
        templates: Sequence[NucleiTemplate] = (),
        redactor: PIIRedactor | None = None,
        compliance_mapper: ControlReferenceMapper | None = None,
        on_progress: Callable[[ScanProgressEvent], None] | None = None,
    ) -> None:
        self.settings = settings
        self.plugins: tuple[CheckPlugin, ...] = (
            tuple(plugins)
            if plugins is not None
            else (UnauthenticatedProtectedEndpointCheck(),)
        )
        self.templates: tuple[NucleiTemplate, ...] = tuple(templates)
        hmac_key = (
            settings.pii_hmac_key.get_secret_value()
            if settings.pii_hmac_key is not None
            else None
        )
        self._redactor = redactor or PIIRedactor(
            hmac_key=hmac_key,
            regex_timeout=settings.regex_timeout_seconds,
        )
        self._compliance_mapper = compliance_mapper or ControlReferenceMapper()
        self._template_runner = NucleiTemplateRunner(
            regex_timeout=settings.regex_timeout_seconds,
        )
        self._on_progress = on_progress
        self._cancel_event = asyncio.Event()

    def cancel(self) -> None:
        """Signal cooperative cancellation for an active or upcoming scan."""
        self._cancel_event.set()

    def _eligible_plugins(self, operation: OperationNode) -> list[CheckPlugin]:
        active_rank = SAFETY_PROFILE_RANK[self.settings.safety_profile]
        return [
            plugin
            for plugin in self.plugins
            if SAFETY_PROFILE_RANK[plugin.min_safety_profile] <= active_rank
            and operation.protocol in plugin.supported_protocols
        ]

    def _eligible_templates(self) -> list[NucleiTemplate]:
        active_rank = SAFETY_PROFILE_RANK[self.settings.safety_profile]
        return [
            tpl
            for tpl in self.templates
            if SAFETY_PROFILE_RANK[tpl.min_safety_profile] <= active_rank
        ]

    def _emit_progress(self, event: ScanProgressEvent) -> None:
        if self._on_progress is not None:
            self._on_progress(event)

    async def run(
        self,
        graph: OperationGraph,
        *,
        client: httpx.AsyncClient | None = None,
        cancel_event: asyncio.Event | None = None,
    ) -> ScanResult:
        """Execute plugins and templates across `graph` with bounded concurrency and rate."""
        started_at = datetime.now(UTC)
        semaphore = asyncio.Semaphore(self.settings.max_concurrency)
        limiter = (
            AsyncTokenBucket(self.settings.rate_limit_rps)
            if self.settings.rate_limit_rps > 0.0
            else None
        )
        findings_by_fp: dict[str, Finding] = {}
        errors: list[str] = []

        owns_client = client is None
        active_client = client if client is not None else build_async_client(self.settings)

        def _is_cancelled() -> bool:
            return self._cancel_event.is_set() or (
                cancel_event is not None and cancel_event.is_set()
            )

        effective_cancel = cancel_event if cancel_event is not None else self._cancel_event

        async def _acquire_slot() -> bool:
            if _is_cancelled():
                return False
            if limiter is not None:
                acquired = await limiter.acquire(effective_cancel)
                if not acquired or _is_cancelled():
                    return False
            return True

        async def _run_plugin(
            plugin: CheckPlugin,
            operation: OperationNode,
        ) -> tuple[str, str, list[Finding]]:
            async with semaphore:
                if not await _acquire_slot():
                    return plugin.rule_id, operation.operation_id, []
                results = await plugin.execute(
                    operation,
                    active_client,
                    self.settings.safety_profile,
                )
                return plugin.rule_id, operation.operation_id, results

        async def _run_template(
            template: NucleiTemplate,
            operation: OperationNode | None,
        ) -> tuple[str, str, list[Finding]]:
            op_id = operation.operation_id if operation is not None else f"base:{graph.base_url}"
            async with semaphore:
                if not await _acquire_slot():
                    return template.id, op_id, []
                results = await self._template_runner.execute_template(
                    template,
                    base_url=graph.base_url,
                    client=active_client,
                    safety_profile=self.settings.safety_profile,
                    operation=operation,
                )
                return template.id, op_id, results

        work_items: list[tuple[str, str, Coroutine[Any, Any, tuple[str, str, list[Finding]]]]] = []
        for operation in graph.operations:
            for plugin in self._eligible_plugins(operation):
                work_items.append(
                    (plugin.rule_id, operation.operation_id, _run_plugin(plugin, operation))
                )

        for template in self._eligible_templates():
            if template_uses_operation_url(template):
                for operation in graph.operations:
                    work_items.append(
                        (
                            template.id,
                            operation.operation_id,
                            _run_template(template, operation),
                        )
                    )
            else:
                work_items.append(
                    (template.id, f"base:{graph.base_url}", _run_template(template, None))
                )

        total_tasks = len(work_items)
        completed_tasks = 0
        was_cancelled = False

        try:
            tasks: list[asyncio.Task[tuple[str, str, list[Finding]]]] = [
                asyncio.create_task(coro) for _, _, coro in work_items
            ]
            task_meta = {task: (rule_id, op_id) for task, (rule_id, op_id, _) in zip(
                tasks, work_items, strict=True
            )}

            for done_coro in asyncio.as_completed(tasks):
                try:
                    rule_id, op_id, findings = await done_coro
                except BaseException as exc:
                    if isinstance(exc, asyncio.CancelledError):
                        was_cancelled = True
                        break
                    msg = f"Task failed during scan: {exc}"
                    logger.warning(msg)
                    errors.append(msg)
                    completed_tasks += 1
                    self._emit_progress(
                        ScanProgressEvent(
                            completed_tasks=completed_tasks,
                            total_tasks=total_tasks,
                            findings_count=len(findings_by_fp),
                            errors_count=len(errors),
                            cancelled=_is_cancelled(),
                        )
                    )
                    continue

                for finding in findings:
                    redacted = self._redactor.redact_finding(finding)
                    enriched = self._compliance_mapper.enrich_finding(redacted)
                    findings_by_fp.setdefault(enriched.fingerprint, enriched)

                completed_tasks += 1
                if _is_cancelled():
                    was_cancelled = True
                self._emit_progress(
                    ScanProgressEvent(
                        completed_tasks=completed_tasks,
                        total_tasks=total_tasks,
                        findings_count=len(findings_by_fp),
                        errors_count=len(errors),
                        cancelled=was_cancelled,
                        current_rule_id=rule_id,
                        current_operation_id=op_id,
                    )
                )

            _ = task_meta
        finally:
            if owns_client:
                await active_client.aclose()

        return ScanResult(
            target_base_url=graph.base_url,
            safety_profile=self.settings.safety_profile,
            started_at=started_at,
            completed_at=datetime.now(UTC),
            operations_scanned=len(graph.operations),
            findings=list(findings_by_fp.values()),
            errors=errors,
        )
