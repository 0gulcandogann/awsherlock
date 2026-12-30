"""Offline discovery and display switches preserve scan data and exit status."""

import json
from unittest.mock import Mock

import pytest
from typer.testing import CliRunner

from awsherlock.catalog import check_catalog, describe_check
from awsherlock.cli import app
from awsherlock.services import SERVICES
from dataclasses import replace


@pytest.fixture
def no_aws(monkeypatch):
    fail = Mock(side_effect=AssertionError("Discovery must not resolve credentials or call AWS"))
    monkeypatch.setattr("awsherlock.cli.create_scan_context", fail)
    monkeypatch.setattr("boto3.Session", fail)
    return fail


def test_doctor_needs_no_aws_and_does_not_leak_environment(no_aws, monkeypatch):
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "test-access-key-marker")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "test-secret-marker")
    monkeypatch.setenv("UNRELATED_PRIVATE_VALUE", "test-private-marker")
    result = CliRunner().invoke(app, ["--doctor"])
    assert result.exit_code == 0 and "marker" not in result.output
    for word in ("Python executable", "Package path", "Stderr terminal"):
        assert word in result.output
    no_aws.assert_not_called()


def test_catalog_ids_are_unique_and_match_supported_check_families():
    catalog = check_catalog()
    ids = {entry[0] for entry in catalog}
    assert len(ids) == len(catalog)
    expected = {
        f"AWSH-{prefix}-{number:03}"
        for prefix, count in (
            ("IAM", 21),
            ("S3", 7),
            ("EC2", 13),
            ("LAMBDA", 6),
            ("SECRET", 3),
            ("CT", 5),
            ("KMS", 2),
            ("RDS", 5),
            ("GD", 1),
            ("DDB", 1),
            ("BEDROCK", 2),
            ("CB", 4),
            ("CP", 2),
            ("CONFIG", 1),
            ("ECR", 3),
            ("ECS", 4),
            ("EKS", 2),
            ("SQS", 3),
            ("SNS", 2),
            ("APIGW", 2),
            ("EFS", 1),
            ("AA", 1),
        )
        for number in range(1, count + 1)
    } | {check.identifier for service in SERVICES for check in service.checks}
    assert ids == expected
    assert all(title for _, _, title in catalog)


@pytest.mark.parametrize(
    "args",
    [
        ["--doctor", "--list-checks"],
        ["--list-services", "--list-checks"],
        ["--update", "--doctor"],
        ["--doctor", "scan"],
        ["--list-services", "scan"],
        ["--list-checks", "snapshot", "--output", "unused.json"],
    ],
)
def test_conflicting_actions_fail_before_work(args, no_aws, monkeypatch):
    updater = Mock(side_effect=AssertionError("Must not update"))
    monkeypatch.setattr("awsherlock.cli.update_installation", updater)
    result = CliRunner().invoke(app, args)
    assert result.exit_code == 2
    no_aws.assert_not_called()
    updater.assert_not_called()


def test_doctor_escapes_untrusted_launcher_path(no_aws, monkeypatch):
    monkeypatch.setattr("awsherlock.diagnostics.shutil.which", lambda name: "launcher\x1b[2J")
    result = CliRunner().invoke(app, ["--doctor"])
    assert result.exit_code == 0
    assert "launcher\\x1b[2J" in result.output
    assert "launcher\x1b[2J" not in result.output


@pytest.mark.parametrize(
    "args",
    [
        ["scan", "--region", "BAD"],
        ["scan", "unused.json", "--region", "eu-west-1"],
    ],
)
def test_region_invalid_or_offline_fails_before_aws(args, no_aws):
    result = CliRunner().invoke(app, args)
    assert result.exit_code == 2
    no_aws.assert_not_called()


def test_region_reaches_scan_context_and_report(s3_context, snapshot, monkeypatch):
    target = replace(s3_context, region="eu-west-1")
    factory = Mock(return_value=target)
    monkeypatch.setattr("awsherlock.cli.create_scan_context", factory)
    selected_snapshot = replace(snapshot, metadata=replace(snapshot.metadata, region=target.region))
    capture = Mock(return_value=selected_snapshot)
    monkeypatch.setattr("awsherlock.cli.capture_snapshot", capture)
    result = CliRunner().invoke(
        app,
        ["scan", "--region", "eu-west-1", "--no-progress", "--output", "json"],
    )
    assert result.exit_code == 1
    assert factory.call_args.kwargs["region"] == "eu-west-1"
    assert json.loads(result.stdout)["metadata"]["region"] == "eu-west-1"
    assert capture.call_args.args[0] is target


@pytest.mark.parametrize(
    "args",
    [
        ["--describe-check", "AWSH-CT-001", "--doctor"],
        ["--describe-check", "AWSH-CT-001", "--update"],
        ["--describe-check", "AWSH-CT-001", "--list-checks"],
        ["--describe-check", "AWSH-CT-001", "--list-services"],
        ["--describe-check", "AWSH-CT-001", "scan"],
        ["--describe-check", "AWSH-UNKNOWN-999"],
        ["--describe-check", ""],
        ["--describe-check", "bad\x1b[2J"],
    ],
)
def test_invalid_descriptions_fail_before_work(args, no_aws, monkeypatch):
    updater = Mock(side_effect=AssertionError("Must not update"))
    monkeypatch.setattr("awsherlock.cli.update_installation", updater)
    result = CliRunner().invoke(app, args)
    assert result.exit_code == 2
    assert "\x1b[2J" not in result.output
    no_aws.assert_not_called()
    updater.assert_not_called()


def test_s3_description_guidance_matches_actual_findings():
    from awsherlock.models import Resource
    from awsherlock.rules.s3 import S3_RULES

    resource = Resource(
        service="s3",
        resource_type="bucket",
        account_id="123456789012",
        region="eu-west-1",
        resource_id="example-bucket",
        resource_arn=None,
        data={
            "public_access_block": None,
            "encryption": None,
            "versioning": None,
            "logging": None,
            "policy_public": True,
            "tls_only": {"policy": False, "enforced": False},
            "public_acl": ["READ"],
        },
    )
    for rule in S3_RULES:
        finding = rule.evaluate(resource)[0]
        details = describe_check(finding.id)
        assert details["Title"] == finding.title
        assert details["Remediation"] == finding.remediation
