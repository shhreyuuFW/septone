"""DB-backed scan/lint job queue worker (Postgres SKIP LOCKED / SQLite WAL)."""

from __future__ import annotations

import asyncio
import logging
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager, suppress
from datetime import UTC, datetime
from typing import Any

import httpx
from sqlalchemy import select, update

from septone.api.schemas import JobKind, JobStatus
from septone.auth.jwt_auditor import audit_oidc_configuration
from septone.core.config import SafetyProfile, SeptoneSettings
from septone.core.transport import build_async_client
from septone.discovery.graphql_adapter import load_graphql_schema_from_sdl
from septone.discovery.graphql_linter import lint_graphql_schema
from septone.discovery.linter import lint_openapi_spec
from septone.discovery.openapi import parse_openapi_spec
from septone.engine.orchestrator import ScanOrchestrator, ScanProgressEvent
from septone.models.scan import ScanResult
from septone.storage.database import DatabaseManager
from septone.storage.models import ScanJobRecord
from septone.storage.repository import ScanRepository
from septone.templates import load_builtin_templates

logger = logging.getLogger(__name__)

_TERMINAL_STATUSES: frozenset[str] = frozenset(
    {JobStatus.COMPLETED.value, JobStatus.FAILED.value, JobStatus.CANCELLED.value}
)


class JobEventBroker:
    """In-process pub/sub queue feeding Server-Sent Events for active jobs."""

    def __init__(self) -> None:
        self._subscribers: dict[str, list[asyncio.Queue[dict[str, Any]]]] = {}

    def publish(self, job_id: str, event: dict[str, Any]) -> None:
        """Broadcast a JSON-serializable progress event to all subscribers of `job_id`."""
        queues = self._subscribers.get(job_id)
        if not queues:
            return
        for queue in list(queues):
            with suppress(asyncio.QueueFull):
                queue.put_nowait(event)

    @asynccontextmanager
    async def subscribe(self, job_id: str) -> AsyncIterator[asyncio.Queue[dict[str, Any]]]:
        """Yield a bounded event queue subscribed to updates for `job_id`."""
        queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=256)
        self._subscribers.setdefault(job_id, []).append(queue)
        try:
            yield queue
        finally:
            subs = self._subscribers.get(job_id)
            if subs and queue in subs:
                subs.remove(queue)
                if not subs:
                    self._subscribers.pop(job_id, None)


class JobQueueWorker:
    """Claims queued jobs from SQL storage without Redis/ARQ and executes Septone core."""

    def __init__(
        self,
        db_manager: DatabaseManager,
        settings: SeptoneSettings,
        *,
        event_broker: JobEventBroker | None = None,
        client_factory: Callable[[SeptoneSettings], httpx.AsyncClient] | None = None,
        poll_interval_seconds: float = 0.25,
    ) -> None:
        self._db_manager = db_manager
        self._settings = settings
        self.event_broker = event_broker or JobEventBroker()
        self._client_factory = client_factory or build_async_client
        self._poll_interval = poll_interval_seconds
        self._active_cancels: dict[str, asyncio.Event] = {}
        self._stop_event = asyncio.Event()
        self._loop_task: asyncio.Task[None] | None = None

    def request_cancel(self, job_id: str) -> None:
        """Signal cooperative cancellation for an in-flight job on this worker."""
        cancel_ev = self._active_cancels.get(job_id)
        if cancel_ev is not None:
            cancel_ev.set()

    async def _claim_next_job(self) -> ScanJobRecord | None:
        dialect = self._db_manager.engine.dialect.name
        now = datetime.now(UTC)

        async with self._db_manager.session() as session:
            if dialect == "postgresql":
                stmt = (
                    select(ScanJobRecord)
                    .where(ScanJobRecord.status == JobStatus.QUEUED.value)
                    .order_by(ScanJobRecord.created_at.asc())
                    .limit(1)
                    .with_for_update(skip_locked=True)
                )
                job = await session.scalar(stmt)
                if job is None:
                    return None
                job.status = JobStatus.RUNNING.value
                job.started_at = now
                await session.flush()
                return job

            # SQLite WAL atomic compare-and-set claim
            candidate_id = await session.scalar(
                select(ScanJobRecord.job_id)
                .where(ScanJobRecord.status == JobStatus.QUEUED.value)
                .order_by(ScanJobRecord.created_at.asc())
                .limit(1)
            )
            if candidate_id is None:
                return None

            upd = (
                update(ScanJobRecord)
                .where(
                    ScanJobRecord.job_id == candidate_id,
                    ScanJobRecord.status == JobStatus.QUEUED.value,
                )
                .values(status=JobStatus.RUNNING.value, started_at=now)
            )
            res = await session.execute(upd)
            rowcount = int(getattr(res, "rowcount", 0) or 0)
            if rowcount != 1:
                return None
            await session.flush()
            return await session.get(ScanJobRecord, candidate_id)

    async def _execute_job(
        self,
        job: ScanJobRecord,
        cancel_event: asyncio.Event,
    ) -> ScanResult:
        payload = job.payload_json or {}
        kind = JobKind(job.job_kind)

        if kind is JobKind.LINT_OPENAPI:
            spec = payload.get("openapi_spec")
            if not isinstance(spec, dict):
                raise ValueError("Job payload missing 'openapi_spec' object.")
            return lint_openapi_spec(
                spec,
                base_url=job.target_base_url or None,
                source=f"job:{job.job_id}",
            )

        if kind is JobKind.LINT_GRAPHQL:
            sdl = payload.get("graphql_sdl")
            if not isinstance(sdl, str) or not sdl.strip():
                raise ValueError("Job payload missing 'graphql_sdl' string.")
            env = str(payload.get("environment") or "production")
            schema = load_graphql_schema_from_sdl(sdl)
            return lint_graphql_schema(
                schema,
                base_url=job.target_base_url or "https://offline.graphql.local/graphql",
                environment=env,
                source=f"job:{job.job_id}",
            )

        if kind is JobKind.LINT_OIDC:
            oidc_cfg = payload.get("oidc_config")
            if not isinstance(oidc_cfg, dict):
                raise ValueError("Job payload missing 'oidc_config' object.")
            return audit_oidc_configuration(
                oidc_cfg,
                base_url=job.target_base_url or None,
                source=f"job:{job.job_id}",
            )

        # Active/safe-active scan job backed by ScanOrchestrator
        spec = payload.get("openapi_spec")
        if not isinstance(spec, dict):
            raise ValueError("Scan job payload missing 'openapi_spec' object.")
        graph = parse_openapi_spec(
            spec,
            base_url=job.target_base_url or None,
            allow_remote_refs=False,
            source=f"job:{job.job_id}",
        )
        run_settings = self._settings.model_copy(
            update={"safety_profile": SafetyProfile(job.safety_profile)}
        )
        templates = load_builtin_templates() if payload.get("use_builtin_templates") else []

        def _on_progress(event: ScanProgressEvent) -> None:
            self.event_broker.publish(
                job.job_id,
                {
                    "job_id": job.job_id,
                    "status": JobStatus.CANCELLED.value
                    if event.cancelled
                    else JobStatus.RUNNING.value,
                    "progress_completed": event.completed_tasks,
                    "progress_total": event.total_tasks,
                    "findings_count": event.findings_count,
                    "errors_count": event.errors_count,
                    "current_rule_id": event.current_rule_id,
                    "current_operation_id": event.current_operation_id,
                },
            )

        orchestrator = ScanOrchestrator(
            run_settings,
            templates=templates,
            on_progress=_on_progress,
        )
        async with self._client_factory(run_settings) as client:
            return await orchestrator.run(graph, client=client, cancel_event=cancel_event)

    async def process_next_job(self) -> bool:
        """Claim and execute a single queued job. Returns True if a job was processed."""
        job = await self._claim_next_job()
        if job is None:
            return False

        cancel_event = asyncio.Event()
        if job.cancel_requested:
            cancel_event.set()
        self._active_cancels[job.job_id] = cancel_event
        self.event_broker.publish(
            job.job_id,
            {
                "job_id": job.job_id,
                "status": JobStatus.RUNNING.value,
                "progress_completed": 0,
                "progress_total": 0,
                "findings_count": 0,
            },
        )

        try:
            scan_result = await self._execute_job(job, cancel_event)
        except Exception as exc:
            logger.exception("Job %s failed: %s", job.job_id, exc)
            finished_at = datetime.now(UTC)
            async with self._db_manager.session() as session:
                db_job = await session.get(ScanJobRecord, job.job_id)
                if db_job is not None:
                    db_job.status = JobStatus.FAILED.value
                    db_job.error_message = str(exc)
                    db_job.completed_at = finished_at
            self.event_broker.publish(
                job.job_id,
                {
                    "job_id": job.job_id,
                    "status": JobStatus.FAILED.value,
                    "error_message": str(exc),
                },
            )
            self._active_cancels.pop(job.job_id, None)
            return True

        finished_at = datetime.now(UTC)
        terminal_status = (
            JobStatus.CANCELLED.value if cancel_event.is_set() else JobStatus.COMPLETED.value
        )
        async with self._db_manager.session() as session:
            repo = ScanRepository(session)
            await repo.save_scan_result(scan_result)
            db_job = await session.get(ScanJobRecord, job.job_id)
            if db_job is not None:
                if db_job.cancel_requested:
                    terminal_status = JobStatus.CANCELLED.value
                db_job.status = terminal_status
                db_job.scan_id = scan_result.scan_id
                db_job.findings_count = len(scan_result.findings)
                db_job.completed_at = finished_at

        self.event_broker.publish(
            job.job_id,
            {
                "job_id": job.job_id,
                "status": terminal_status,
                "scan_id": scan_result.scan_id,
                "findings_count": len(scan_result.findings),
            },
        )
        self._active_cancels.pop(job.job_id, None)
        return True

    async def _run_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                worked = await self.process_next_job()
            except Exception as exc:
                logger.exception("Worker loop error: %s", exc)
                worked = False
            if not worked:
                with suppress(TimeoutError):
                    await asyncio.wait_for(self._stop_event.wait(), timeout=self._poll_interval)

    def start(self) -> None:
        """Start the background worker polling task."""
        if self._loop_task is None or self._loop_task.done():
            self._stop_event.clear()
            self._loop_task = asyncio.create_task(self._run_loop())

    async def stop(self) -> None:
        """Stop the background worker cleanly."""
        self._stop_event.set()
        for cancel_ev in self._active_cancels.values():
            cancel_ev.set()
        if self._loop_task is not None:
            self._loop_task.cancel()
            with suppress(asyncio.CancelledError):
                await self._loop_task
            self._loop_task = None


def is_terminal_job_status(status: str) -> bool:
    """Return True when a job status requires no further SSE updates."""
    return status in _TERMINAL_STATUSES
