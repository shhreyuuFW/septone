"""Unit tests validating Stage 6.1 Docker, Compose, CI, env, and docs readiness."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import yaml

_REPO_ROOT = Path(__file__).resolve().parents[2]


def test_dockerfile_multistage_non_root_and_healthcheck() -> None:
    dockerfile = (_REPO_ROOT / "Dockerfile").read_text(encoding="utf-8")
    assert "FROM node:22-alpine AS web-builder" in dockerfile
    assert "FROM python:3.12-slim AS runtime" in dockerfile
    assert "USER septone" in dockerfile
    assert "HEALTHCHECK" in dockerfile
    assert "/api/v1/health" in dockerfile
    assert 'CMD ["spt", "serve", "--host", "0.0.0.0", "--port", "8000"]' in dockerfile


def test_docker_compose_platform_and_labs_without_redis() -> None:
    compose = yaml.safe_load((_REPO_ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
    services = compose["services"]

    assert "redis" not in services
    assert "postgres" in services
    assert services["postgres"]["image"] == "postgres:16-alpine"
    assert "platform" in services["postgres"]["profiles"]

    assert "septone" in services
    assert "platform" in services["septone"]["profiles"]
    assert "SEPTONE_DATABASE_URL" in services["septone"]["environment"]

    for lab_service in ("vampi", "dvga", "genuni"):
        assert lab_service in services
        assert "labs" in services[lab_service]["profiles"]


def test_ci_workflow_covers_python_and_web_console() -> None:
    ci = yaml.safe_load(
        (_REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    )
    jobs = ci["jobs"]
    assert "lint-and-typecheck" in jobs
    assert "test" in jobs
    assert "web-console" in jobs

    lint_steps = "\n".join(str(step.get("run", "")) for step in jobs["lint-and-typecheck"]["steps"])
    assert ".[dev,platform]" in lint_steps

    test_steps = "\n".join(str(step.get("run", "")) for step in jobs["test"]["steps"])
    assert ".[dev,platform]" in test_steps

    web_steps = "\n".join(str(step.get("run", "")) for step in jobs["web-console"]["steps"])
    assert "npm run typecheck" in web_steps
    assert "npm test" in web_steps
    assert "npm run build" in web_steps


def test_env_example_uses_septone_v3_variables() -> None:
    env_example = (_REPO_ROOT / ".env.example").read_text(encoding="utf-8")
    assert "SEPTONE_DEPLOYMENT_MODE=" in env_example
    assert "SEPTONE_DATABASE_URL=" in env_example
    assert "SEPTONE_MASTER_KEY=" in env_example
    assert "SEPTONE_PII_HMAC_KEY=" in env_example
    assert "FLASK_SECRET_KEY" not in env_example
    assert "DASHBOARD_PASSWORD" not in env_example


def test_docs_present_and_updated_for_septone_v3() -> None:
    for doc_name in ("README.md", "SECURITY.md", "CONTRIBUTING.md"):
        doc_path = _REPO_ROOT / doc_name
        assert doc_path.is_file(), f"Missing {doc_name}"
        content = doc_path.read_text(encoding="utf-8")
        assert "Septone" in content


def test_cli_entrypoint_imports_cleanly_in_fresh_process() -> None:
    completed = subprocess.run(  # noqa: S603
        [sys.executable, "-c", "from septone.cli.main import app; assert app is not None"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert completed.returncode == 0, completed.stderr
