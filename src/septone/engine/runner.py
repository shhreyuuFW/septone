"""Async scan execution engine."""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Coroutine, Sequence
from datetime import UTC, datetime
from typing import Any

import httpx

from septone.compliance.mapper import ControlReferenceMapper
from septone.core.config import SeptoneSettings
from septone.core.transport import build_async_client
from septone.models.finding import Finding
from septone.models.operation import OperationGraph, OperationNode
from septone.models.scan import ScanResult
from septone.plugins.auth_bypass import UnauthenticatedProtectedEndpointCheck
from septone.plugins.base import SAFETY_PROFILE_RANK, CheckPlugin
from septone.security.redactor import PIIRedactor

logger = logging.getLogger(__name__)


class ScanRunner:
    """Runs eligible CheckPlugins concurrently across an OperationGraph."""

    def __init__(
        self,
        settings: SeptoneSettings,
        plugins: Sequence[CheckPlugin] | None = None,
        *,
        redactor: PIIRedactor | None = None,
        compliance_mapper: ControlReferenceMapper | None = None,
    ) -> None:
        self.settings = settings
        self.plugins: tuple[CheckPlugin, ...] = (
            tuple(plugins)
            if plugins is not None
            else (UnauthenticatedProtectedEndpointCheck(),)
        )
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

    def _eligible_plugins(self, operation: OperationNode) -> list[CheckPlugin]:
        active_rank = SAFETY_PROFILE_RANK[self.settings.safety_profile]
        return [
            plugin
            for plugin in self.plugins
            if SAFETY_PROFILE_RANK[plugin.min_safety_profile] <= active_rank
            and operation.protocol in plugin.supported_protocols
        ]

    async def run(
        self,
        graph: OperationGraph,
        *,
        client: httpx.AsyncClient | None = None,
    ) -> ScanResult:
        """Execute eligible plugins across all operations in `graph`."""
        started_at = datetime.now(UTC)
        semaphore = asyncio.Semaphore(self.settings.max_concurrency)
        findings_by_fp: dict[str, Finding] = {}
        errors: list[str] = []

        owns_client = client is None
        active_client = client if client is not None else build_async_client(self.settings)

        async def _run_one(
            plugin: CheckPlugin,
            operation: OperationNode,
        ) -> list[Finding]:
            async with semaphore:
                return await plugin.execute(
                    operation,
                    active_client,
                    self.settings.safety_profile,
                )

        try:
            task_meta: list[tuple[CheckPlugin, OperationNode]] = []
            coroutines: list[Coroutine[Any, Any, list[Finding]]] = []
            for operation in graph.operations:
                for plugin in self._eligible_plugins(operation):
                    task_meta.append((plugin, operation))
                    coroutines.append(_run_one(plugin, operation))

            if coroutines:
                outcomes = await asyncio.gather(*coroutines, return_exceptions=True)
                for (plugin, operation), outcome in zip(task_meta, outcomes, strict=True):
                    if isinstance(outcome, BaseException):
                        msg = f"{plugin.rule_id} failed on {operation.operation_id}: {outcome}"
                        logger.warning(msg)
                        errors.append(msg)
                        continue
                    for finding in outcome:
                        redacted = self._redactor.redact_finding(finding)
                        enriched = self._compliance_mapper.enrich_finding(redacted)
                        findings_by_fp.setdefault(enriched.fingerprint, enriched)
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
