"""Unit tests for the FastAPI control plane, RBAC, CSRF, API keys, and DB job queue."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx

from septone.api import create_app
from septone.core.config import DeploymentMode, SeptoneSettings
from septone.storage import DatabaseManager

_SAMPLE_OPENAPI: dict[str, Any] = {
    "openapi": "3.0.3",
    "info": {"title": "Target API", "version": "1.0.0"},
    "servers": [{"url": "https://api.example.test"}],
    "components": {"securitySchemes": {"BearerAuth": {"type": "http", "scheme": "bearer"}}},
    "security": [{"BearerAuth": []}],
    "paths": {
        "/secret": {
            "get": {
                "operationId": "getSecret",
                "responses": {"200": {"description": "OK"}},
            }
        }
    },
}

_FLAWED_OPENAPI: dict[str, Any] = {
    "openapi": "3.0.3",
    "info": {"title": "Flawed", "version": "1.0.0"},
    "servers": [{"url": "http://api.prod.example.com"}],
    "paths": {"/items": {"post": {"responses": {"201": {"description": "Created"}}}}},
}


def _mock_target_client(_settings: SeptoneSettings) -> httpx.AsyncClient:
    return httpx.AsyncClient(
        transport=httpx.MockTransport(
            lambda _req: httpx.Response(200, json={"leaked": True})
        )
    )


async def test_health_headers_bootstrap_login_csrf_and_logout(tmp_path: Path) -> None:
    db = DatabaseManager(f"sqlite+aiosqlite:///{tmp_path / 'cp_auth.db'}")
    settings = SeptoneSettings(cookie_secure=True, cors_origins=("https://ui.example.test",))
    app = create_app(settings, db_manager=db, start_worker=False)

    try:
        await db.create_all()
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="https://testserver") as client:
            health = await client.get("/api/v1/health")
            assert health.status_code == 200
            assert health.headers["x-content-type-options"] == "nosniff"
            assert health.headers["x-frame-options"] == "DENY"
            assert "default-src 'self'" in health.headers["content-security-policy"]
            assert health.headers["cache-control"] == "no-store"
            assert "strict-transport-security" in health.headers

            # Bootstrap admin once, reject second attempt
            boot1 = await client.post(
                "/api/v1/auth/bootstrap",
                json={"email": "admin@example.test", "password": "StrongAdminPassword!1"},
            )
            assert boot1.status_code == 201
            boot2 = await client.post(
                "/api/v1/auth/bootstrap",
                json={"email": "other@example.test", "password": "StrongOtherPassword!1"},
            )
            assert boot2.status_code == 409

            # Wrong password rejected
            bad_login = await client.post(
                "/api/v1/auth/login",
                json={"email": "admin@example.test", "password": "wrong-password"},
            )
            assert bad_login.status_code == 401

            # Valid login sets HttpOnly, Secure, SameSite=lax cookie
            login_res = await client.post(
                "/api/v1/auth/login",
                json={"email": "admin@example.test", "password": "StrongAdminPassword!1"},
            )
            assert login_res.status_code == 200
            set_cookie = login_res.headers["set-cookie"].lower()
            assert "httponly" in set_cookie
            assert "secure" in set_cookie
            assert "samesite=lax" in set_cookie
            csrf_token = login_res.json()["csrf_token"]

            me = await client.get("/api/v1/auth/me")
            assert me.status_code == 200
            assert me.json()["email"] == "admin@example.test"

            # Missing CSRF on state-changing call rejected with 403
            no_csrf = await client.post(
                "/api/v1/auth/users",
                json={
                    "email": "viewer@example.test",
                    "password": "StrongViewerPassword!1",
                    "role": "viewer",
                },
            )
            assert no_csrf.status_code == 403

            # With CSRF header it succeeds
            with_csrf = await client.post(
                "/api/v1/auth/users",
                headers={"X-CSRF-Token": csrf_token},
                json={
                    "email": "viewer@example.test",
                    "password": "StrongViewerPassword!1",
                    "role": "viewer",
                },
            )
            assert with_csrf.status_code == 201

            # Logout revokes DB session
            logout_res = await client.post(
                "/api/v1/auth/logout",
                headers={"X-CSRF-Token": csrf_token},
            )
            assert logout_res.status_code == 204
            after_logout = await client.get("/api/v1/auth/me")
            assert after_logout.status_code == 401
    finally:
        await db.dispose()


async def test_rbac_anti_idor_api_keys_and_cidr_governance(tmp_path: Path) -> None:
    db = DatabaseManager(f"sqlite+aiosqlite:///{tmp_path / 'cp_rbac.db'}")
    settings = SeptoneSettings(
        deployment_mode=DeploymentMode.TEAM_PLATFORM,
        allowed_cidrs=("10.0.0.0/24",),
        cookie_secure=True,
    )
    app = create_app(
        settings,
        db_manager=db,
        client_factory=_mock_target_client,
        start_worker=False,
    )

    try:
        await db.create_all()
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="https://testserver") as client:
            await client.post(
                "/api/v1/auth/bootstrap",
                json={"email": "admin@example.test", "password": "StrongAdminPassword!1"},
            )
            admin_login = await client.post(
                "/api/v1/auth/login",
                json={"email": "admin@example.test", "password": "StrongAdminPassword!1"},
            )
            admin_csrf = admin_login.json()["csrf_token"]
            admin_headers = {"X-CSRF-Token": admin_csrf}

            # Admin mints an API key and creates viewer + analyst users
            admin_key_res = await client.post(
                "/api/v1/auth/api-keys",
                headers=admin_headers,
                json={"name": "admin-ci", "role": "admin"},
            )
            assert admin_key_res.status_code == 201
            admin_key_id = admin_key_res.json()["id"]
            assert admin_key_res.json()["api_key"].startswith("spt_")

            await client.post(
                "/api/v1/auth/users",
                headers=admin_headers,
                json={
                    "email": "viewer@example.test",
                    "password": "StrongViewerPassword!1",
                    "role": "viewer",
                },
            )
            await client.post(
                "/api/v1/auth/users",
                headers=admin_headers,
                json={
                    "email": "analyst@example.test",
                    "password": "StrongAnalystPassword!1",
                    "role": "analyst",
                },
            )

        # Viewer session: cannot enqueue jobs or create users
        async with httpx.AsyncClient(transport=transport, base_url="https://testserver") as viewer:
            v_login = await viewer.post(
                "/api/v1/auth/login",
                json={"email": "viewer@example.test", "password": "StrongViewerPassword!1"},
            )
            v_csrf = v_login.json()["csrf_token"]
            blocked_job = await viewer.post(
                "/api/v1/jobs",
                headers={"X-CSRF-Token": v_csrf},
                json={"job_kind": "lint_openapi", "openapi_spec": _FLAWED_OPENAPI},
            )
            assert blocked_job.status_code == 403
            blocked_del = await viewer.delete(
                "/api/v1/scans/nonexistent",
                headers={"X-CSRF-Token": v_csrf},
            )
            assert blocked_del.status_code == 403

        # Analyst session: cannot escalate API key role or revoke admin's key (anti-IDOR)
        async with httpx.AsyncClient(transport=transport, base_url="https://testserver") as analyst:
            a_login = await analyst.post(
                "/api/v1/auth/login",
                json={"email": "analyst@example.test", "password": "StrongAnalystPassword!1"},
            )
            a_csrf = a_login.json()["csrf_token"]
            esc = await analyst.post(
                "/api/v1/auth/api-keys",
                headers={"X-CSRF-Token": a_csrf},
                json={"name": "escalated", "role": "admin"},
            )
            assert esc.status_code == 403

            idor_del = await analyst.delete(
                f"/api/v1/auth/api-keys/{admin_key_id}",
                headers={"X-CSRF-Token": a_csrf},
            )
            assert idor_del.status_code == 403

            analyst_key_res = await analyst.post(
                "/api/v1/auth/api-keys",
                headers={"X-CSRF-Token": a_csrf},
                json={"name": "ci-key", "role": "analyst"},
            )
            assert analyst_key_res.status_code == 201
            ci_key = analyst_key_res.json()["api_key"]
            ci_key_id = analyst_key_res.json()["id"]

        # Stateless CI API key bypasses CSRF and enforces Team CIDR governance
        async with httpx.AsyncClient(transport=transport, base_url="https://testserver") as ci:
            ci_headers = {"Authorization": f"Bearer {ci_key}"}

            imds_job = await ci.post(
                "/api/v1/jobs",
                headers=ci_headers,
                json={
                    "job_kind": "scan",
                    "target_base_url": "http://169.254.169.254",
                    "openapi_spec": _SAMPLE_OPENAPI,
                },
            )
            assert imds_job.status_code == 403

            private_blocked = await ci.post(
                "/api/v1/jobs",
                headers=ci_headers,
                json={
                    "job_kind": "scan",
                    "target_base_url": "http://10.0.1.5",
                    "openapi_spec": _SAMPLE_OPENAPI,
                },
            )
            assert private_blocked.status_code == 403

            allowed_job = await ci.post(
                "/api/v1/jobs",
                headers=ci_headers,
                json={
                    "job_kind": "scan",
                    "target_base_url": "http://10.0.0.12",
                    "openapi_spec": _SAMPLE_OPENAPI,
                },
            )
            assert allowed_job.status_code == 202

            # Revoke key and confirm immediate 401
            rev = await ci.delete(f"/api/v1/auth/api-keys/{ci_key_id}", headers=ci_headers)
            assert rev.status_code == 204
            after_rev = await ci.get("/api/v1/auth/me", headers=ci_headers)
            assert after_rev.status_code == 401
    finally:
        await db.dispose()


async def test_db_job_worker_lifecycle_sse_triage_and_sarif(tmp_path: Path) -> None:
    db = DatabaseManager(f"sqlite+aiosqlite:///{tmp_path / 'cp_jobs.db'}")
    settings = SeptoneSettings(cookie_secure=True)
    app = create_app(
        settings,
        db_manager=db,
        client_factory=_mock_target_client,
        start_worker=False,
    )

    try:
        await db.create_all()
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="https://testserver") as client:
            await client.post(
                "/api/v1/auth/bootstrap",
                json={"email": "admin@example.test", "password": "StrongAdminPassword!1"},
            )
            login = await client.post(
                "/api/v1/auth/login",
                json={"email": "admin@example.test", "password": "StrongAdminPassword!1"},
            )
            csrf = login.json()["csrf_token"]
            hdrs = {"X-CSRF-Token": csrf}

            # Enqueue lint_openapi + scan + queued-cancel job
            lint_res = await client.post(
                "/api/v1/jobs",
                headers=hdrs,
                json={"job_kind": "lint_openapi", "openapi_spec": _FLAWED_OPENAPI},
            )
            assert lint_res.status_code == 202
            lint_job_id = lint_res.json()["job_id"]

            scan_res = await client.post(
                "/api/v1/jobs",
                headers=hdrs,
                json={
                    "job_kind": "scan",
                    "target_base_url": "https://api.example.test",
                    "openapi_spec": _SAMPLE_OPENAPI,
                },
            )
            assert scan_res.status_code == 202
            scan_job_id = scan_res.json()["job_id"]

            cancel_target = await client.post(
                "/api/v1/jobs",
                headers=hdrs,
                json={"job_kind": "lint_openapi", "openapi_spec": _FLAWED_OPENAPI},
            )
            cancel_job_id = cancel_target.json()["job_id"]
            cancelled = await client.post(f"/api/v1/jobs/{cancel_job_id}/cancel", headers=hdrs)
            assert cancelled.status_code == 200
            assert cancelled.json()["status"] == "cancelled"

            # Execute queued jobs through worker
            assert await app.state.worker.process_next_job() is True
            assert await app.state.worker.process_next_job() is True
            assert await app.state.worker.process_next_job() is False

            lint_done = await client.get(f"/api/v1/jobs/{lint_job_id}")
            assert lint_done.json()["status"] == "completed"
            assert lint_done.json()["findings_count"] >= 2

            scan_done = await client.get(f"/api/v1/jobs/{scan_job_id}")
            assert scan_done.json()["status"] == "completed"
            scan_id = scan_done.json()["scan_id"]
            assert scan_id is not None

            # Verify SSE stream emits terminal snapshot frame
            sse_res = await client.get(f"/api/v1/jobs/{scan_job_id}/events")
            assert sse_res.status_code == 200
            assert "text/event-stream" in sse_res.headers["content-type"]
            assert sse_res.text.startswith("data: ")
            first_event = json.loads(sse_res.text.splitlines()[0][6:])
            assert first_event["status"] == "completed"

            # Retrieve scan, SARIF, update triage, verify overlay, then delete
            loaded_scan = await client.get(f"/api/v1/scans/{scan_id}")
            assert loaded_scan.status_code == 200
            fp = loaded_scan.json()["findings"][0]["fingerprint"]

            sarif_res = await client.get(f"/api/v1/scans/{scan_id}/sarif")
            assert sarif_res.status_code == 200
            assert sarif_res.json()["version"] == "2.1.0"

            triage_res = await client.put(
                f"/api/v1/triage/{fp}",
                headers=hdrs,
                json={"triage_state": "FALSE_POSITIVE", "reason": "Verified safe"},
            )
            assert triage_res.status_code == 200
            assert triage_res.json()["triage_state"] == "FALSE_POSITIVE"

            reloaded = await client.get(f"/api/v1/scans/{scan_id}")
            assert reloaded.json()["findings"][0]["triage_state"] == "FALSE_POSITIVE"

            del_res = await client.delete(f"/api/v1/scans/{scan_id}", headers=hdrs)
            assert del_res.status_code == 204
            assert (await client.get(f"/api/v1/scans/{scan_id}")).status_code == 404
    finally:
        await db.dispose()
