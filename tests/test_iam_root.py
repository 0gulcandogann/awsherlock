"""The root user, read from the account summary."""

from threading import Event
from unittest.mock import Mock

import pytest

from awsherlock.aws.context import ScanContext
from awsherlock.collectors.iam import collect_iam
from awsherlock.compliance import Status, benchmark
from awsherlock.evaluation import evaluate_snapshot
from awsherlock.fixes import fix_for
from awsherlock.models import Severity
from awsherlock.snapshot import capture_snapshot, snapshot_from_dict
from iam_answers import PASSWORD_POLICY, SAFE_ROOT as SAFE
from test_s3 import aws_error

ACCOUNT = "123456789012"


def context(summary):
    client = Mock()
    client.get_paginator.return_value.paginate.return_value = [{"RoleDetailList": []}]
    if isinstance(summary, Exception):
        client.get_account_summary.side_effect = summary
    else:
        client.get_account_summary.return_value = {"SummaryMap": summary}
    client.get_account_password_policy.return_value = PASSWORD_POLICY
    session = Mock()
    session.client.return_value = client
    return ScanContext(
        ACCOUNT, f"arn:aws:iam::{ACCOUNT}:user/me", "aws", None, "eu-west-1", session
    )


def scan(summary):
    return evaluate_snapshot(capture_snapshot(context(summary), ["iam"]))


def requirement(number, report):
    return next(r for r in benchmark([report]) if r.requirement.number == number)


@pytest.mark.parametrize(
    "changes, expected",
    [
        ({}, []),
        ({"AccountAccessKeysPresent": 1}, ["AWSH-IAM-013"]),
        ({"AccountMFAEnabled": 0}, ["AWSH-IAM-014"]),
        ({"AccountAccessKeysPresent": 2, "AccountMFAEnabled": 0}, ["AWSH-IAM-013", "AWSH-IAM-014"]),
        # An account of an organization may have no root password. Then nobody can sign in.
        ({"AccountMFAEnabled": 0, "AccountPasswordPresent": 0}, []),
    ],
)
def test_findings(changes, expected):
    report = scan(SAFE | changes)
    assert [finding.id for finding in report.findings] == expected
    assert not report.incomplete
    for finding in report.findings:
        assert finding.severity is Severity.CRITICAL
        assert finding.resource_arn == f"arn:aws:iam::{ACCOUNT}:root"
        fix = fix_for(finding)
        assert fix.steps and not fix.change  # Only the root user can do it, so no command.
    assert requirement("1.3", report).status is (
        Status.FAIL if "AWSH-IAM-013" in expected else Status.PASS
    )
    assert requirement("1.4", report).status is (
        Status.FAIL if "AWSH-IAM-014" in expected else Status.PASS
    )


def test_a_missing_password_field_counts_as_a_password():
    summary = {"AccountAccessKeysPresent": 0, "AccountMFAEnabled": 0}
    assert [finding.id for finding in scan(summary).findings] == ["AWSH-IAM-014"]


@pytest.mark.parametrize(
    "summary", [aws_error("AccessDenied"), {}, {**SAFE, "AccountMFAEnabled": True}, None]
)
def test_what_could_not_be_read_is_a_gap_and_never_passes(summary):
    collected = collect_iam(context(summary))
    assert [issue.operation for issue in collected.issues] == ["GetAccountSummary"]
    report = scan(summary)
    assert report.incomplete and report.findings == []
    assert requirement("1.3", report).status is Status.UNKNOWN
    assert "secret-marker" not in str(report.to_dict())


def test_a_scan_from_before_these_checks_stays_complete_but_does_not_pass():
    data = capture_snapshot(context(SAFE), ["iam"]).to_dict()
    data["services"]["iam"]["resources"] = [
        item
        for item in data["services"]["iam"]["resources"]
        if item["resource_type"] != "root_user"
    ]
    report = evaluate_snapshot(snapshot_from_dict(data))
    assert not any(
        issue["operation"] == "GetAccountSummary" for issue in report.coverage[0]["issues"]
    )
    result = requirement("1.3", report)
    assert result.status is Status.UNKNOWN and "older" in result.why


def test_users_and_the_root_user_do_not_wait_for_the_whole_list():
    """AWS takes seconds for each page of the list, so the rest is asked meanwhile."""
    context = Mock(account_id="123456789012", partition="aws", identity_options=None)
    client, asked = context.client.return_value, {"root": Event(), "user": Event()}
    user = {
        "UserName": "first",
        "Arn": "arn:aws:iam::123456789012:user/first",
        "AttachedManagedPolicies": [],
    }

    def pages():
        yield {"UserDetailList": [user]}
        assert all(event.wait(5) for event in asked.values()), "something waited for page two"
        yield {"UserDetailList": [{**user, "UserName": "second"}]}

    def summary():
        asked["root"].set()
        return {"SummaryMap": {"AccountAccessKeysPresent": 0, "AccountMFAEnabled": 1}}

    def keys(UserName):
        asked["user"].set()
        return [{"AccessKeyMetadata": []}]

    client.get_paginator.side_effect = lambda name: Mock(
        paginate={
            "get_account_authorization_details": lambda Filter: pages(),
            "list_policies": lambda **_: [{"Policies": []}],
        }.get(name, keys)
    )
    client.get_login_profile.return_value = {"LoginProfile": {}}
    client.get_account_summary.side_effect = summary
    client.get_account_password_policy.return_value = PASSWORD_POLICY
    result = collect_iam(context)
    assert [r.resource_id for r in result.resources] == [
        "first",
        "second",
        "root",
        "password-policy",
    ]
