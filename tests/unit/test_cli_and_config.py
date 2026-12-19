"""Unit tests for Septone v3 configuration, security primitives, and CLI."""

from __future__ import annotations

import defusedxml.ElementTree as SafeET
import h2.connection
import pytest
import regex
from typer.testing import CliRunner

from septone import __version__
from septone.cli.main import app
from septone.core.config import DeploymentMode, SafetyProfile, SeptoneSettings


def test_settings_defaults() -> None:
    settings = SeptoneSettings(_env_file=None)
    assert settings.deployment_mode is DeploymentMode.LOCAL_CLI
    assert settings.safety_profile is SafetyProfile.SAFE_ACTIVE
    assert settings.allow_remote_refs is False
    assert settings.regex_timeout_seconds == 0.5


def test_settings_env_override(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SEPTONE_DEPLOYMENT_MODE", "team-platform")
    monkeypatch.setenv("SEPTONE_SAFETY_PROFILE", "passive")
    monkeypatch.setenv("SEPTONE_ALLOW_REMOTE_REFS", "true")

    settings = SeptoneSettings(_env_file=None)
    assert settings.deployment_mode is DeploymentMode.TEAM_PLATFORM
    assert settings.safety_profile is SafetyProfile.PASSIVE
    assert settings.allow_remote_refs is True


def test_settings_redacts_database_credentials(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(
        "SEPTONE_DATABASE_URL",
        "postgresql+asyncpg://septone_user:supersecret@db.internal:5432/septone",
    )
    settings = SeptoneSettings(_env_file=None)
    summary = settings.redacted_summary()
    db_summary = str(summary["database_url"])
    assert "supersecret" not in db_summary
    assert "septone_user:***@db.internal:5432/septone" in db_summary


def test_regex_timeout_protection_available() -> None:
    evil_pattern = regex.compile(r"(a|aa)+b")
    with pytest.raises(TimeoutError):
        evil_pattern.match("a" * 60 + "!", timeout=0.01)


def test_security_dependencies_importable() -> None:
    conn = h2.connection.H2Connection()
    assert conn is not None
    parsed = SafeET.fromstring("<root><ok>1</ok></root>")
    assert parsed.findtext("ok") == "1"


def test_cli_version_and_info() -> None:
    runner = CliRunner()

    res_flag = runner.invoke(app, ["--version"])
    assert res_flag.exit_code == 0
    assert __version__ in res_flag.stdout

    res_cmd = runner.invoke(app, ["version"])
    assert res_cmd.exit_code == 0
    assert __version__ in res_cmd.stdout

    res_info = runner.invoke(app, ["info"])
    assert res_info.exit_code == 0
    assert "safe-active" in res_info.stdout
    assert "defusedxml" in res_info.stdout
