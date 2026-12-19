"""FastAPI control plane for Septone v3.0 Team Platform mode."""

import asyncio
import json
import re
import uuid
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Annotated, Any

import httpx
from fastapi import Depends, FastAPI, HTTPException, Request, Response, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import (
    FileResponse,
    HTMLResponse,
    JSONResponse,
    PlainTextResponse,
    StreamingResponse,
)
from fastapi.staticfiles import StaticFiles
from sqlalchemy import func, select

from septone import APP_NAME, __version__
from septone.api.schemas import (
    ROLE_RANK,
    ApiKeyResponse,
    AuthSessionResponse,
    BootstrapRequest,
    CreateApiKeyRequest,
    CreatedApiKeyResponse,
    CreateJobRequest,
    CreateUserRequest,
    JobKind,
    JobResponse,
    JobStatus,
    LoginRequest,
    PlatformRole,
    TriageResponse,
    UpdateTriageRequest,
    UserResponse,
)
from septone.api.security import (
    API_KEY_PREFIX,
    CSRF_HEADER_NAME,
    SESSION_COOKIE_NAME,
    AuthenticatedPrincipal,
    SecurityHeadersMiddleware,
    generate_api_key,
    generate_csrf_token,
    generate_session_token,
    hash_password,
    hash_token,
    verify_csrf_token,
    verify_password,
)
from septone.api.worker import JobEventBroker, JobQueueWorker, is_terminal_job_status
from septone.core.config import SafetyProfile, SeptoneSettings
from septone.models.scan import ScanResult
from septone.reporting import export_csv_report, export_sarif, render_html_report
from septone.security.ssrf import TargetPolicyGuard, TargetPolicyViolation
from septone.storage.database import DatabaseManager
from septone.storage.models import ApiKeyRecord, ScanJobRecord, SessionRecord, UserRecord
from septone.storage.repository import ScanRepository, ScanSummary

_STATE_CHANGING_METHODS: frozenset[str] = frozenset({"POST", "PUT", "PATCH", "DELETE"})
_SAFE_FILENAME_RE = re.compile(r"[^A-Za-z0-9_-]+")
_WEB_DIST_DIR = Path(__file__).resolve().parents[3] / "web" / "dist"


def _safe_report_filename(scan_id: str, ext: str) -> str:
    cleaned = _SAFE_FILENAME_RE.sub("", scan_id) or "scan"
    return f"septone-{cleaned}.{ext}"


def _ensure_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def _user_to_response(user: UserRecord) -> UserResponse:
    return UserResponse(
        id=user.id,
        email=user.email,
        role=PlatformRole(user.role),
        is_active=user.is_active,
        created_at=_ensure_utc(user.created_at),
    )


def _job_to_response(job: ScanJobRecord) -> JobResponse:
    return JobResponse(
        job_id=job.job_id,
        status=JobStatus(job.status),
        job_kind=JobKind(job.job_kind),
        target_base_url=job.target_base_url,
        safety_profile=SafetyProfile(job.safety_profile),
        scan_id=job.scan_id,
        cancel_requested=job.cancel_requested,
        progress_completed=job.progress_completed,
        progress_total=job.progress_total,
        findings_count=job.findings_count,
        error_message=job.error_message,
        created_at=_ensure_utc(job.created_at),
        started_at=_ensure_utc(job.started_at) if job.started_at is not None else None,
        completed_at=_ensure_utc(job.completed_at) if job.completed_at is not None else None,
    )


def _extract_raw_api_key(request: Request) -> str | None:
    x_key = request.headers.get("X-API-Key")
    if x_key and x_key.strip().startswith(API_KEY_PREFIX):
        return x_key.strip()
    auth_header = request.headers.get("Authorization")
    if auth_header and auth_header.lower().startswith("bearer "):
        candidate = auth_header[7:].strip()
        if candidate.startswith(API_KEY_PREFIX):
            return candidate
    return None


def create_app(
    settings: SeptoneSettings | None = None,
    *,
    db_manager: DatabaseManager | None = None,
    client_factory: Callable[[SeptoneSettings], httpx.AsyncClient] | None = None,
    start_worker: bool = True,
) -> FastAPI:
    """Create the configured FastAPI control-plane application."""
    active_settings = settings or SeptoneSettings()
    owns_db = db_manager is None
    active_db = db_manager or DatabaseManager(active_settings.database_url)
    event_broker = JobEventBroker()
    worker = JobQueueWorker(
        active_db,
        active_settings,
        event_broker=event_broker,
        client_factory=client_factory,
    )

    @asynccontextmanager
    async def _lifespan(_app: FastAPI) -> AsyncIterator[None]:
        await active_db.create_all()
        if start_worker:
            worker.start()
        try:
            yield
        finally:
            await worker.stop()
            if owns_db:
                await active_db.dispose()

    app = FastAPI(
        title=f"{APP_NAME} Control Plane",
        version=__version__,
        lifespan=_lifespan,
    )
    app.state.settings = active_settings
    app.state.db_manager = active_db
    app.state.event_broker = event_broker
    app.state.worker = worker

    app.add_middleware(SecurityHeadersMiddleware)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=list(active_settings.cors_origins),
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "X-API-Key", CSRF_HEADER_NAME],
    )

    async def get_current_principal(request: Request) -> AuthenticatedPrincipal:
        raw_api_key = _extract_raw_api_key(request)
        if raw_api_key is not None:
            key_hash = hash_token(raw_api_key)
            async with active_db.session() as session:
                key_rec = await session.scalar(
                    select(ApiKeyRecord).where(ApiKeyRecord.key_hash == key_hash)
                )
                if key_rec is None or key_rec.revoked:
                    raise HTTPException(
                        status_code=status.HTTP_401_UNAUTHORIZED,
                        detail="Invalid or revoked API key.",
                    )
                user = await session.get(UserRecord, key_rec.user_id)
                if user is None or not user.is_active:
                    raise HTTPException(
                        status_code=status.HTTP_401_UNAUTHORIZED,
                        detail="API key owner is inactive.",
                    )
                key_rec.last_used_at = datetime.now(UTC)
                return AuthenticatedPrincipal(
                    user_id=user.id,
                    email=user.email,
                    role=PlatformRole(key_rec.role),
                    auth_method="api_key",
                )

        raw_session = request.cookies.get(SESSION_COOKIE_NAME)
        if not raw_session:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Authentication required.",
            )

        tok_hash = hash_token(raw_session)
        async with active_db.session() as session:
            sess_rec = await session.get(SessionRecord, tok_hash)
            if sess_rec is None:
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Invalid or expired session.",
                )
            if _ensure_utc(sess_rec.expires_at) <= datetime.now(UTC):
                await session.delete(sess_rec)
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Session expired.",
                )
            user = await session.get(UserRecord, sess_rec.user_id)
            if user is None or not user.is_active:
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="User account is inactive.",
                )
            if request.method.upper() in _STATE_CHANGING_METHODS:
                provided_csrf = request.headers.get(CSRF_HEADER_NAME)
                if not verify_csrf_token(sess_rec.csrf_token, provided_csrf):
                    raise HTTPException(
                        status_code=status.HTTP_403_FORBIDDEN,
                        detail="Invalid or missing CSRF token.",
                    )
            return AuthenticatedPrincipal(
                user_id=user.id,
                email=user.email,
                role=PlatformRole(user.role),
                auth_method="session",
                csrf_token=sess_rec.csrf_token,
            )

    def require_role(
        min_role: PlatformRole,
    ) -> Callable[[AuthenticatedPrincipal], AuthenticatedPrincipal]:
        def _checker(
            principal: Annotated[AuthenticatedPrincipal, Depends(get_current_principal)],
        ) -> AuthenticatedPrincipal:
            if ROLE_RANK[principal.role] < ROLE_RANK[min_role]:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail=f"Role '{min_role.value}' or higher is required.",
                )
            return principal

        return _checker

    ViewerDep = Annotated[AuthenticatedPrincipal, Depends(require_role(PlatformRole.VIEWER))]
    AnalystDep = Annotated[AuthenticatedPrincipal, Depends(require_role(PlatformRole.ANALYST))]
    AdminDep = Annotated[AuthenticatedPrincipal, Depends(require_role(PlatformRole.ADMIN))]

    @app.get("/api/v1/health")
    async def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "service": APP_NAME,
            "version": __version__,
            "deployment_mode": active_settings.deployment_mode.value,
        }

    @app.post(
        "/api/v1/auth/bootstrap",
        response_model=UserResponse,
        status_code=status.HTTP_201_CREATED,
    )
    async def bootstrap_admin(req: BootstrapRequest) -> UserResponse:
        email = req.email.strip().lower()
        async with active_db.session() as session:
            user_count = await session.scalar(select(func.count(UserRecord.id)))
            if int(user_count or 0) > 0:
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail="Initial admin user has already been bootstrapped.",
                )
            user = UserRecord(
                id=uuid.uuid4().hex,
                email=email,
                password_hash=hash_password(req.password),
                role=PlatformRole.ADMIN.value,
                is_active=True,
                created_at=datetime.now(UTC),
            )
            session.add(user)
            await session.flush()
            return _user_to_response(user)

    @app.post("/api/v1/auth/login", response_model=AuthSessionResponse)
    async def login(req: LoginRequest, response: Response) -> AuthSessionResponse:
        email = req.email.strip().lower()
        async with active_db.session() as session:
            user = await session.scalar(select(UserRecord).where(UserRecord.email == email))
            if user is None or not user.is_active or not verify_password(
                req.password,
                user.password_hash,
            ):
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Invalid email or password.",
                )

            raw_token = generate_session_token()
            csrf_token = generate_csrf_token()
            now = datetime.now(UTC)
            expires_at = now + timedelta(seconds=active_settings.session_ttl_seconds)
            session.add(
                SessionRecord(
                    token_hash=hash_token(raw_token),
                    user_id=user.id,
                    csrf_token=csrf_token,
                    created_at=now,
                    expires_at=expires_at,
                )
            )
            await session.flush()
            user_resp = _user_to_response(user)

        response.set_cookie(
            key=SESSION_COOKIE_NAME,
            value=raw_token,
            httponly=True,
            secure=active_settings.cookie_secure,
            samesite="lax",
            max_age=active_settings.session_ttl_seconds,
            path="/",
        )
        return AuthSessionResponse(user=user_resp, csrf_token=csrf_token)

    @app.post("/api/v1/auth/logout", status_code=status.HTTP_204_NO_CONTENT)
    async def logout(
        request: Request,
        response: Response,
        _principal: ViewerDep,
    ) -> None:
        raw_session = request.cookies.get(SESSION_COOKIE_NAME)
        if raw_session:
            tok_hash = hash_token(raw_session)
            async with active_db.session() as session:
                sess_rec = await session.get(SessionRecord, tok_hash)
                if sess_rec is not None:
                    await session.delete(sess_rec)
        response.delete_cookie(key=SESSION_COOKIE_NAME, path="/")

    @app.get("/api/v1/auth/me", response_model=UserResponse)
    async def get_me(principal: ViewerDep) -> UserResponse:
        async with active_db.session() as session:
            user = await session.get(UserRecord, principal.user_id)
            if user is None:
                raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found.")
            return _user_to_response(user)

    @app.get("/api/v1/auth/session", response_model=AuthSessionResponse)
    async def get_session(principal: ViewerDep) -> AuthSessionResponse:
        async with active_db.session() as session:
            user = await session.get(UserRecord, principal.user_id)
            if user is None:
                raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found.")
            return AuthSessionResponse(
                user=_user_to_response(user),
                csrf_token=principal.csrf_token or "",
            )

    @app.post(
        "/api/v1/auth/users",
        response_model=UserResponse,
        status_code=status.HTTP_201_CREATED,
    )
    async def create_user(req: CreateUserRequest, _admin: AdminDep) -> UserResponse:
        email = req.email.strip().lower()
        async with active_db.session() as session:
            existing = await session.scalar(select(UserRecord).where(UserRecord.email == email))
            if existing is not None:
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail="A user with that email already exists.",
                )
            user = UserRecord(
                id=uuid.uuid4().hex,
                email=email,
                password_hash=hash_password(req.password),
                role=req.role.value,
                is_active=True,
                created_at=datetime.now(UTC),
            )
            session.add(user)
            await session.flush()
            return _user_to_response(user)

    @app.post(
        "/api/v1/auth/api-keys",
        response_model=CreatedApiKeyResponse,
        status_code=status.HTTP_201_CREATED,
    )
    async def create_api_key(
        req: CreateApiKeyRequest,
        principal: AnalystDep,
    ) -> CreatedApiKeyResponse:
        if ROLE_RANK[req.role] > ROLE_RANK[principal.role]:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Cannot create an API key with higher privileges than your own role.",
            )
        full_key, prefix, key_hash = generate_api_key()
        now = datetime.now(UTC)
        rec = ApiKeyRecord(
            id=uuid.uuid4().hex,
            user_id=principal.user_id,
            name=req.name.strip(),
            key_prefix=prefix,
            key_hash=key_hash,
            role=req.role.value,
            revoked=False,
            created_at=now,
        )
        async with active_db.session() as session:
            session.add(rec)
            await session.flush()
        return CreatedApiKeyResponse(
            id=rec.id,
            name=rec.name,
            key_prefix=rec.key_prefix,
            role=PlatformRole(rec.role),
            revoked=rec.revoked,
            created_at=_ensure_utc(rec.created_at),
            last_used_at=None,
            api_key=full_key,
        )

    @app.get("/api/v1/auth/api-keys", response_model=list[ApiKeyResponse])
    async def list_api_keys(principal: ViewerDep) -> list[ApiKeyResponse]:
        async with active_db.session() as session:
            stmt = select(ApiKeyRecord).order_by(ApiKeyRecord.created_at.desc())
            if principal.role is not PlatformRole.ADMIN:
                stmt = stmt.where(ApiKeyRecord.user_id == principal.user_id)
            rows = (await session.scalars(stmt)).all()
            return [
                ApiKeyResponse(
                    id=r.id,
                    name=r.name,
                    key_prefix=r.key_prefix,
                    role=PlatformRole(r.role),
                    revoked=r.revoked,
                    created_at=_ensure_utc(r.created_at),
                    last_used_at=_ensure_utc(r.last_used_at)
                    if r.last_used_at is not None
                    else None,
                )
                for r in rows
            ]

    @app.delete("/api/v1/auth/api-keys/{key_id}", status_code=status.HTTP_204_NO_CONTENT)
    async def revoke_api_key(key_id: str, principal: AnalystDep) -> None:
        async with active_db.session() as session:
            rec = await session.get(ApiKeyRecord, key_id)
            if rec is None:
                raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Key not found.")
            if rec.user_id != principal.user_id and principal.role is not PlatformRole.ADMIN:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Not authorized to revoke this API key.",
                )
            rec.revoked = True
            await session.flush()

    @app.post(
        "/api/v1/jobs",
        response_model=JobResponse,
        status_code=status.HTTP_202_ACCEPTED,
    )
    async def create_job(req: CreateJobRequest, principal: AnalystDep) -> JobResponse:
        target_url = (req.target_base_url or "").strip()
        if req.job_kind is JobKind.SCAN:
            if not target_url:
                raise HTTPException(
                    status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                    detail="'target_base_url' is required for scan jobs.",
                )
            guard = TargetPolicyGuard(
                deployment_mode=active_settings.deployment_mode,
                allowed_cidrs=active_settings.allowed_cidrs,
            )
            try:
                guard.validate_url(target_url)
            except TargetPolicyViolation as exc:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail=f"Target blocked by policy: {exc}",
                ) from exc
            if not isinstance(req.openapi_spec, dict):
                raise HTTPException(
                    status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                    detail="'openapi_spec' is required for scan jobs.",
                )
        elif req.job_kind is JobKind.LINT_OPENAPI and not isinstance(req.openapi_spec, dict):
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="'openapi_spec' is required for lint_openapi jobs.",
            )
        elif req.job_kind is JobKind.LINT_GRAPHQL and not (req.graphql_sdl or "").strip():
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="'graphql_sdl' is required for lint_graphql jobs.",
            )
        elif req.job_kind is JobKind.LINT_OIDC and not isinstance(req.oidc_config, dict):
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="'oidc_config' is required for lint_oidc jobs.",
            )

        now = datetime.now(UTC)
        payload: dict[str, Any] = {
            "openapi_spec": req.openapi_spec,
            "graphql_sdl": req.graphql_sdl,
            "oidc_config": req.oidc_config,
            "environment": req.environment,
            "use_builtin_templates": req.use_builtin_templates,
        }
        job = ScanJobRecord(
            job_id=uuid.uuid4().hex,
            created_by_user_id=principal.user_id,
            status=JobStatus.QUEUED.value,
            job_kind=req.job_kind.value,
            target_base_url=target_url or "https://offline.spec.local",
            safety_profile=req.safety_profile.value,
            payload_json=payload,
            cancel_requested=False,
            progress_completed=0,
            progress_total=0,
            findings_count=0,
            created_at=now,
        )
        async with active_db.session() as session:
            session.add(job)
            await session.flush()
            return _job_to_response(job)

    @app.get("/api/v1/jobs", response_model=list[JobResponse])
    async def list_jobs(_viewer: ViewerDep, limit: int = 50, offset: int = 0) -> list[JobResponse]:
        safe_limit = max(1, min(limit, 200))
        safe_offset = max(0, offset)
        async with active_db.session() as session:
            stmt = (
                select(ScanJobRecord)
                .order_by(ScanJobRecord.created_at.desc())
                .limit(safe_limit)
                .offset(safe_offset)
            )
            rows = (await session.scalars(stmt)).all()
            return [_job_to_response(row) for row in rows]

    @app.get("/api/v1/jobs/{job_id}", response_model=JobResponse)
    async def get_job(job_id: str, _viewer: ViewerDep) -> JobResponse:
        async with active_db.session() as session:
            job = await session.get(ScanJobRecord, job_id)
            if job is None:
                raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Job not found.")
            return _job_to_response(job)

    @app.post("/api/v1/jobs/{job_id}/cancel", response_model=JobResponse)
    async def cancel_job(job_id: str, _analyst: AnalystDep) -> JobResponse:
        async with active_db.session() as session:
            job = await session.get(ScanJobRecord, job_id)
            if job is None:
                raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Job not found.")
            job.cancel_requested = True
            if job.status == JobStatus.QUEUED.value:
                job.status = JobStatus.CANCELLED.value
                job.completed_at = datetime.now(UTC)
            await session.flush()
            snapshot = _job_to_response(job)

        worker.request_cancel(job_id)
        if snapshot.status is JobStatus.CANCELLED:
            event_broker.publish(
                job_id,
                {"job_id": job_id, "status": JobStatus.CANCELLED.value},
            )
        return snapshot

    @app.get("/api/v1/jobs/{job_id}/events")
    async def stream_job_events(job_id: str, _viewer: ViewerDep) -> StreamingResponse:
        async with active_db.session() as session:
            job = await session.get(ScanJobRecord, job_id)
            if job is None:
                raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Job not found.")
            initial_snapshot = _job_to_response(job).model_dump(mode="json")

        async def _event_stream() -> AsyncIterator[str]:
            yield f"data: {json.dumps(initial_snapshot)}\n\n"
            if is_terminal_job_status(str(initial_snapshot["status"])):
                return
            async with event_broker.subscribe(job_id) as queue:
                while True:
                    try:
                        event = await asyncio.wait_for(queue.get(), timeout=15.0)
                    except TimeoutError:
                        yield ": keep-alive\n\n"
                        continue
                    yield f"data: {json.dumps(event)}\n\n"
                    if is_terminal_job_status(str(event.get("status", ""))):
                        break

        return StreamingResponse(
            _event_stream(),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
        )

    @app.get("/api/v1/scans", response_model=list[ScanSummary])
    async def list_scans(
        _viewer: ViewerDep,
        limit: int = 50,
        offset: int = 0,
    ) -> list[ScanSummary]:
        safe_limit = max(1, min(limit, 200))
        safe_offset = max(0, offset)
        async with active_db.session() as session:
            repo = ScanRepository(session)
            return await repo.list_scans(limit=safe_limit, offset=safe_offset)

    @app.get("/api/v1/scans/{scan_id}", response_model=ScanResult)
    async def get_scan(scan_id: str, _viewer: ViewerDep) -> ScanResult:
        async with active_db.session() as session:
            repo = ScanRepository(session)
            result = await repo.get_scan_result(scan_id)
            if result is None:
                raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found.")
            return result

    @app.get("/api/v1/scans/{scan_id}/sarif")
    async def get_scan_sarif(scan_id: str, _viewer: ViewerDep) -> JSONResponse:
        async with active_db.session() as session:
            repo = ScanRepository(session)
            result = await repo.get_scan_result(scan_id)
            if result is None:
                raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found.")
            return JSONResponse(content=export_sarif(result))

    @app.get("/api/v1/scans/{scan_id}/report.html", response_class=HTMLResponse)
    async def get_scan_report_html(scan_id: str, _viewer: ViewerDep) -> HTMLResponse:
        async with active_db.session() as session:
            repo = ScanRepository(session)
            result = await repo.get_scan_result(scan_id)
            if result is None:
                raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found.")
            filename = _safe_report_filename(scan_id, "html")
            return HTMLResponse(
                content=render_html_report(result),
                headers={"Content-Disposition": f'attachment; filename="{filename}"'},
            )

    @app.get("/api/v1/scans/{scan_id}/report.csv", response_class=PlainTextResponse)
    async def get_scan_report_csv(scan_id: str, _viewer: ViewerDep) -> PlainTextResponse:
        async with active_db.session() as session:
            repo = ScanRepository(session)
            result = await repo.get_scan_result(scan_id)
            if result is None:
                raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found.")
            filename = _safe_report_filename(scan_id, "csv")
            return PlainTextResponse(
                content=export_csv_report(result),
                media_type="text/csv; charset=utf-8",
                headers={"Content-Disposition": f'attachment; filename="{filename}"'},
            )

    @app.delete("/api/v1/scans/{scan_id}", status_code=status.HTTP_204_NO_CONTENT)
    async def delete_scan(scan_id: str, _admin: AdminDep) -> None:
        async with active_db.session() as session:
            repo = ScanRepository(session)
            deleted = await repo.delete_scan(scan_id)
            if not deleted:
                raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found.")

    @app.put("/api/v1/triage/{fingerprint}", response_model=TriageResponse)
    async def update_triage(
        fingerprint: str,
        req: UpdateTriageRequest,
        principal: AnalystDep,
    ) -> TriageResponse:
        async with active_db.session() as session:
            repo = ScanRepository(session)
            rec = await repo.set_triage_state(
                fingerprint,
                req.triage_state,
                reason=req.reason,
                updated_by=principal.email,
            )
            return TriageResponse(
                fingerprint=rec.fingerprint,
                triage_state=req.triage_state,
                reason=rec.reason,
                updated_by=rec.updated_by,
                updated_at=_ensure_utc(rec.updated_at),
            )

    assets_dir = _WEB_DIST_DIR / "assets"
    index_file = _WEB_DIST_DIR / "index.html"
    if assets_dir.is_dir():
        app.mount("/assets", StaticFiles(directory=assets_dir), name="spa-assets")
    if index_file.is_file():

        @app.get("/", include_in_schema=False)
        async def serve_spa_index() -> FileResponse:
            return FileResponse(index_file)

    return app
