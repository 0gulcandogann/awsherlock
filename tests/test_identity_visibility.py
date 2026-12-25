"""Identity visibility regressions: synthetic contexts, no real AWS access."""

from dataclasses import replace
from unittest.mock import Mock
import json

import pytest
from botocore.exceptions import (
    SSOTokenLoadError,
    UnauthorizedSSOTokenError,
    EndpointConnectionError,
)
from typer.testing import CliRunner

from awsherlock.aws.context import ScanContext
from awsherlock.aws.session import SessionError, create_scan_context
from awsherlock.aws.profiles import list_profiles
from awsherlock.cli import app
from awsherlock.evaluation import Report
from awsherlock.organization import scan_organization

runner = CliRunner()


@pytest.fixture
def context():
    return ScanContext(
        "123456789012",
        "arn:aws:sts::123456789012:assumed-role/AuditRole/test",
        "aws",
        "production",
        "eu-central-1",
        Mock(),
    )


def test_guard_failure_does_not_show_verified_identity(context, monkeypatch):
    factory = Mock(side_effect=SessionError("AWS account does not match --expect-account."))
    monkeypatch.setattr("awsherlock.cli.create_scan_context", factory)
    collect = Mock()
    monkeypatch.setattr("awsherlock.cli.capture_snapshot", collect)
    result = runner.invoke(app, ["scan"])
    assert result.exit_code == 1 and not result.stdout
    assert "Scanning account" not in result.stderr
    collect.assert_not_called()


def test_account_is_named_before_anything_is_read(context, monkeypatch):
    monkeypatch.setattr("awsherlock.cli.create_scan_context", Mock(return_value=context))
    told = []
    monkeypatch.setattr("awsherlock.cli.note", lambda text, **options: told.append(text))

    def capture(*args, **kwargs):
        assert len(told) == 1 and context.account_id in told[0] and context.caller_arn in told[0]
        return Mock()

    monkeypatch.setattr("awsherlock.cli.capture_snapshot", capture)
    monkeypatch.setattr("awsherlock.cli.evaluate_snapshot", Mock(return_value=Report({}, [], [])))
    result = runner.invoke(app, ["scan", "--services", "s3"])
    assert result.exit_code == 0, result.output
    json.loads(result.stdout)


def test_organization_identity_only_for_authenticated_targets(context, snapshot, monkeypatch):
    context.session.client.return_value.get_paginator.return_value.paginate.return_value = [
        {
            "Accounts": [
                {"Id": "000000000001", "Name": "one", "State": "ACTIVE"},
                {"Id": "000000000002", "Name": "two", "State": "ACTIVE"},
            ]
        }
    ]
    target = replace(
        context,
        account_id="000000000001",
        caller_arn="arn:aws:sts::000000000001:assumed-role/AuditRole/test",
    )
    monkeypatch.setattr(
        "awsherlock.organization.create_scan_context",
        Mock(side_effect=[target, SessionError("AccessDenied")]),
    )
    events = []

    def capture(received, services):
        assert events == [target]
        return replace(
            snapshot,
            metadata=replace(snapshot.metadata, account_id=received.account_id),
            services={"s3": type(snapshot.services["s3"])([], [])},
        )

    monkeypatch.setattr("awsherlock.organization.capture_snapshot", capture)
    report = scan_organization(context, ["s3"], identity_callback=events.append)
    assert events == [target]
    assert report.incomplete


@pytest.mark.parametrize(
    "command",
    [
        ["--help"],
        ["scan", "--help"],
        ["mcp", "--help"],
        ["--doctor"],
    ],
)
def test_help_and_doctor_do_not_authenticate(monkeypatch, command):
    factory = Mock(side_effect=AssertionError("no authentication"))
    monkeypatch.setattr("awsherlock.cli.create_scan_context", factory)
    result = runner.invoke(app, command)
    assert result.exit_code == 0, result.output
    factory.assert_not_called()


def test_profile_metadata_no_provider_resolution(tmp_path, monkeypatch):
    config = tmp_path / "config"
    credentials = tmp_path / "credentials"
    config.write_text(
        "[profile sso]\nregion=eu-west-1\nsso_session=work\n"
        "[profile process]\ncredential_process=DO_NOT_EXECUTE\n"
        "[sso-session work]\nsso_start_url=https://example.invalid\n",
        encoding="utf-8",
    )
    credentials.write_text(
        "[legacy]\naws_access_key_id=SECRET_ID\naws_secret_access_key=SECRET_VALUE\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("AWS_CONFIG_FILE", str(config))
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(credentials))
    forbid = Mock(
        side_effect=AssertionError(
            "profile metadata must not resolve credentials or create clients"
        )
    )
    monkeypatch.setattr("botocore.session.Session.get_credentials", forbid)
    monkeypatch.setattr("botocore.session.Session.create_client", forbid)
    assert [(p.name, p.region) for p in list_profiles()] == [
        ("legacy", None),
        ("process", None),
        ("sso", "eu-west-1"),
    ]
    forbid.assert_not_called()


@pytest.mark.parametrize(
    "contents", [None, "[broken\nsecret-marker", "[profile a]\nregion=x\nregion=y\n"]
)
def test_empty_or_malformed_profile_configuration(tmp_path, monkeypatch, contents):
    path = tmp_path / "config"
    if contents is not None:
        path.write_text(contents, encoding="utf-8")
    monkeypatch.setenv("AWS_CONFIG_FILE", str(path))
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(tmp_path / "missing"))
    if contents is None:
        assert list_profiles() == []
        return
    with pytest.raises(SessionError) as caught:
        list_profiles()
    assert "secret-marker" not in str(caught.value)


@pytest.mark.parametrize(
    "error,recovery",
    [
        (SSOTokenLoadError(error_msg="secret-marker"), "sso"),
        (UnauthorizedSSOTokenError(), "sso"),
        (EndpointConnectionError(endpoint_url="https://secret-marker.invalid"), None),
    ],
)
def test_sdk_errors_classified_without_payloads(context, monkeypatch, error, recovery):
    factory = Mock(return_value=context.session)
    monkeypatch.setattr("awsherlock.aws.session.boto3.Session", factory)
    context.session.client.return_value.get_caller_identity.side_effect = error
    with pytest.raises(SessionError) as caught:
        create_scan_context("production")
    assert caught.value.recovery == recovery
    assert "secret-marker" not in str(caught.value)
    result = runner.invoke(app, ["scan", "--profile", "production"])
    assert result.exit_code == 1 and not result.stdout
    assert ("aws sso login" in result.stderr) == (recovery == "sso")
    assert "secret-marker" not in result.output
