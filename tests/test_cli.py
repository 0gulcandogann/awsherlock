"""Basic CLI behavior; no AWS credentials or network access required."""

import json
from unittest.mock import Mock

import pytest
from typer.testing import CliRunner

from awsherlock import __version__
from awsherlock.cli import app
from awsherlock.aws.context import ScanContext
from awsherlock.aws.session import SessionError
from awsherlock.evaluation import Report
from awsherlock.scanner import DEFAULT_SERVICES

runner = CliRunner()


@pytest.fixture(autouse=True)
def context_factory(monkeypatch: pytest.MonkeyPatch) -> Mock:
    factory = Mock(side_effect=AssertionError("Help/version must not create AWS sessions"))
    monkeypatch.setattr("awsherlock.cli.create_scan_context", factory)
    return factory


def test_short_root_help_matches_long_help_on_stdout() -> None:
    options = {"terminal_width": 120, "env": {"COLUMNS": "120"}}
    long_help = runner.invoke(app, ["--help"], **options)
    short_help = runner.invoke(app, ["-h"], **options)

    assert short_help.exit_code == long_help.exit_code == 0
    assert short_help.stdout == long_help.stdout
    assert short_help.stderr == long_help.stderr == ""


def test_bare_command_shows_help_without_aws(context_factory: Mock) -> None:
    result = runner.invoke(app, [])
    assert result.exit_code == 0
    assert "AWSherlock" in result.output
    assert "Everything happens there" in result.output and "/scan" in result.output
    assert "Missing command" not in result.output
    context_factory.assert_not_called()


def test_version() -> None:
    result = runner.invoke(app, ["--version"])

    assert result.exit_code == 0
    assert result.output.strip() == f"AWSherlock {__version__}"


@pytest.mark.parametrize("profile", [None, "production"])
def test_scan_defaults_to_all_services(
    context_factory: Mock, profile: str | None, monkeypatch
) -> None:
    context_factory.side_effect = None
    context_factory.return_value = ScanContext(
        account_id="123456789012",
        caller_arn="arn:aws:iam::123456789012:user/test",
        partition="aws",
        profile=profile,
        region=None,
        session=Mock(),
    )
    args = ["scan"] + (["--profile", profile] if profile else [])
    capture = Mock()
    monkeypatch.setattr("awsherlock.cli.capture_snapshot", capture)
    monkeypatch.setattr(
        "awsherlock.cli.evaluate_snapshot",
        Mock(return_value=Report({"account_id": "123456789012"}, [], [])),
    )
    result = runner.invoke(app, args)

    assert result.exit_code == 0
    context_factory.assert_called_once_with(
        profile=profile,
        role=None,
        role_session_name=None,
        external_id=None,
    )
    assert json.loads(result.stdout)["metadata"] == {"account_id": "123456789012"}
    capture.assert_called_once_with(
        context_factory.return_value, list(DEFAULT_SERVICES), max_workers=8
    )


def test_scan_error(context_factory: Mock) -> None:
    context_factory.side_effect = SessionError("AccessDenied: identity unavailable.")
    result = runner.invoke(app, ["scan"])

    assert result.exit_code == 1
    assert "AccessDenied" in result.stderr
    assert result.stdout == ""
    assert "PASS" not in result.output


def test_scan_role_options(context_factory: Mock, monkeypatch) -> None:
    context_factory.side_effect = None
    context_factory.return_value = ScanContext(
        account_id="999999999999",
        caller_arn="arn:aws:sts::999999999999:assumed-role/Audit/audit-session",
        partition="aws",
        profile="production",
        region="eu-central-1",
        session=Mock(),
    )
    role = "arn:aws:iam::999999999999:role/Audit"
    monkeypatch.setattr("awsherlock.cli.capture_snapshot", Mock())
    monkeypatch.setattr(
        "awsherlock.cli.evaluate_snapshot",
        Mock(return_value=Report({"account_id": "999999999999"}, [], [])),
    )
    result = runner.invoke(
        app,
        [
            "scan",
            "--profile",
            "production",
            "--role",
            role,
            "--role-session-name",
            "audit-session",
            "--external-id",
            "external-marker",
        ],
    )
    assert result.exit_code == 0
    context_factory.assert_called_once_with(
        profile="production",
        role=role,
        role_session_name="audit-session",
        external_id="external-marker",
    )
    assert json.loads(result.stdout)["metadata"] == {"account_id": "999999999999"}
    assert "external-marker" not in result.output
