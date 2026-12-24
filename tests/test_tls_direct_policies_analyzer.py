"""TLS for buckets, policies attached to users and the analyzer for access from outside."""

import json

import pytest

from awsherlock.collectors.s3 import collect_s3
from awsherlock.compliance import Status
from awsherlock.evaluation import evaluate_snapshot
from awsherlock.fixes import fix_for
from awsherlock.resource_policy import requires_tls
from awsherlock.snapshot import capture_snapshot, snapshot_from_dict
from test_account_and_platform_services import ADMIN, DENIED, Session, facts, found, gaps, scan
from test_leads_v2 import role
from test_networks_and_files import state
from test_s3 import aws_error
from test_s3 import context as s3_context  # noqa: F401

ARN = "arn:aws:s3:::test-bucket"


def deny(**changes):
    statement = {
        "Effect": "Deny",
        "Principal": "*",
        "Action": "s3:*",
        "Resource": [ARN, f"{ARN}/*"],
        "Condition": {"Bool": {"aws:SecureTransport": "false"}},
    }
    return {key: value for key, value in {**statement, **changes}.items() if value is not None}


def policy(*statements):
    return json.dumps({"Version": "2012-10-17", "Statement": list(statements)})


@pytest.mark.parametrize(
    "changes",
    [
        {},
        {"Principal": {"AWS": "*"}},
        {"Principal": {"AWS": ["*"]}},
        {"Action": ["s3:*"]},
        {"Action": "*"},
        {"Action": "S3:*"},
        {"Resource": "*"},
        {"Resource": f"{ARN}*"},
        {"Condition": {"Bool": {"aws:securetransport": False}}},
        {"Condition": {"Bool": {"aws:SecureTransport": ["false"]}}},
        {"Condition": {"BoolIfExists": {"aws:SecureTransport": "false"}}},
    ],
)
def test_statements_that_refuse_every_plain_request(changes):
    assert requires_tls(policy(deny(**changes)), ARN) is True
    other = {"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": f"{ARN}/*"}
    assert requires_tls(policy(other, deny(**changes)), ARN) is True


@pytest.mark.parametrize(
    "changes",
    [
        {"Effect": "Allow"},
        {"Effect": "Allow", "Condition": {"Bool": {"aws:SecureTransport": "true"}}},
        {"Principal": {"AWS": "arn:aws:iam::123456789012:root"}},
        {"Principal": {"Service": "*"}},
        {"Principal": None, "NotPrincipal": {"AWS": "arn:aws:iam::123456789012:root"}},
        {"Action": "s3:GetObject"},
        {"Action": None, "NotAction": "s3:GetObject"},
        {"Resource": ARN},
        {"Resource": f"{ARN}/*"},
        {"Resource": [ARN, f"{ARN}/private/*"]},
        {"Resource": ["arn:aws:s3:::other", "arn:aws:s3:::other/*"]},
        {"Condition": None},
        {"Condition": {"Bool": {"aws:SecureTransport": "true"}}},
        {"Condition": {"Bool": {"aws:SecureTransport": "false", "aws:ViaAWSService": "false"}}},
        {
            "Condition": {
                "Bool": {"aws:SecureTransport": "false"},
                "StringEquals": {"aws:PrincipalOrgID": "o-1"},
            }
        },
        {"Condition": {"NumericLessThan": {"s3:TlsVersion": "1.2"}}},
    ],
)
def test_statements_that_leave_a_way_without_tls(changes):
    assert requires_tls(policy(deny(**changes)), ARN) is False


def test_the_two_resources_may_be_in_two_statements():
    assert requires_tls(policy(deny(Resource=ARN), deny(Resource=f"{ARN}/*")), ARN) is True


@pytest.mark.parametrize("document", ["{", "[]", "{}", '{"Statement": "x"}', None])
def test_a_policy_that_makes_no_sense_is_not_judged(document):
    with pytest.raises(ValueError):
        requires_tls(document, ARN)


# Buckets


def scan_bucket(context, answer):
    client = context.session.client.return_value
    if isinstance(answer, Exception):
        client.get_bucket_policy.side_effect = answer
    else:
        client.get_bucket_policy.return_value = answer
    snapshot = capture_snapshot(context, ["s3"])
    return snapshot, evaluate_snapshot(snapshot)


def test_only_two_answers_of_the_policy_are_kept(s3_context):  # noqa: F811
    text = policy(deny(Sid="PLANTED-SID"))
    snapshot, report = scan_bucket(s3_context, {"Policy": text})
    assert facts(snapshot, "s3")["test-bucket"]["tls_only"] == {"policy": True, "enforced": True}
    assert found(report) == [] and state("2.1.1", report).status is Status.PASS
    assert "PLANTED" not in json.dumps(snapshot.to_dict())


def test_a_bucket_that_accepts_plain_requests(s3_context):  # noqa: F811
    snapshot, report = scan_bucket(s3_context, {"Policy": policy(deny(Action="s3:GetObject"))})
    (finding,) = report.findings
    assert (finding.id, finding.severity.value) == ("AWSH-S3-006", "LOW")
    fix = fix_for(finding)
    # A new policy replaces the old one, so there is no command to copy.
    assert not fix.change and "replaces" in fix.careful
    assert "aws:SecureTransport" in fix.terraform and "test-bucket" in fix.terraform
    assert state("2.1.1", report).status is Status.FAIL


def test_without_a_policy_nothing_more_is_asked(s3_context):  # noqa: F811
    client = s3_context.session.client.return_value
    client.get_bucket_policy_status.side_effect = aws_error("NoSuchBucketPolicy")
    snapshot, report = scan_bucket(s3_context, {"Policy": "never asked"})
    assert not client.get_bucket_policy.called and not report.incomplete
    assert facts(snapshot, "s3")["test-bucket"]["tls_only"] == {"policy": False, "enforced": False}
    assert found(report) == [("AWSH-S3-006", "test-bucket")]


def test_a_policy_removed_in_between(s3_context):  # noqa: F811
    snapshot, report = scan_bucket(s3_context, aws_error("NoSuchBucketPolicy"))
    assert facts(snapshot, "s3")["test-bucket"]["tls_only"]["policy"] is False
    assert not report.incomplete


@pytest.mark.parametrize("answer", [aws_error("AccessDenied"), {}, {"Policy": "{"}])
def test_an_unreadable_policy_is_a_gap_and_the_rest_stays(s3_context, answer):  # noqa: F811
    snapshot, report = scan_bucket(s3_context, answer)
    assert report.incomplete and found(report) == []
    assert len(facts(snapshot, "s3")["test-bucket"]) == 6
    assert state("2.1.1", report).status is Status.UNKNOWN
    if isinstance(answer, Exception):
        assert any("s3:GetBucketPolicy" in gap.what_to_do for gap in gaps(report))
        assert "secret-marker" not in str(report.to_dict())


def test_an_older_scan_of_buckets_stays_complete(s3_context):  # noqa: F811
    snapshot, new = scan_bucket(s3_context, {"Policy": policy(deny())})
    data = snapshot.to_dict()
    del data["services"]["s3"]["resources"][0]["data"]["tls_only"]
    older = evaluate_snapshot(snapshot_from_dict(data))
    assert not older.incomplete and state("2.1.1", older).status is Status.UNKNOWN
    assert state("2.1.1", new).status is Status.PASS
    # But an unread policy of today is never taken for an older scan.
    data["services"]["s3"]["issues"] = [
        {"resource_id": "test-bucket", "operation": "GetBucketPolicy", "message": "AccessDenied"}
    ]
    assert evaluate_snapshot(snapshot_from_dict(data)).incomplete


def test_the_policy_is_asked_once_for_each_bucket(s3_context):  # noqa: F811
    client = s3_context.session.client.return_value
    client.get_bucket_policy.return_value = {"Policy": policy(deny())}
    collect_s3(s3_context)
    client.get_bucket_policy.assert_called_once_with(
        Bucket="test-bucket", ExpectedBucketOwner="123456789012"
    )


# Users


def person(kind="user", attached=(), statements=0):
    base = role("ann", broad_check="none")
    one = {
        "effect": "Allow",
        "conditional": False,
        "actions": ["s3:GetObject"],
        "resources": ["arn:aws:s3:::example/object"],
        "not_actions": False,
        "not_resources": False,
    }
    return base.__class__(
        service="iam",
        resource_type=kind,
        account_id=base.account_id,
        region=None,
        resource_id="ann",
        resource_arn=f"arn:aws:iam::{base.account_id}:{kind}/ann",
        data={"attached": list(attached), "statements": [one] * statements},
    )


def direct(resource):
    from awsherlock.registry import check_specs

    (spec,) = [spec for spec in check_specs() if spec.identifier == "AWSH-IAM-017"]
    return spec.evaluator.evaluate(resource)


def test_policies_attached_to_a_user():
    (finding,) = direct(person(attached=[ADMIN], statements=2))
    assert finding.evidence == {"attached": [ADMIN], "inline_statements": 2}
    assert finding.severity.value == "LOW"
    fix = fix_for(finding)
    assert not fix.change and fix.steps and len(fix.check) == 2
    assert direct(person(statements=1)) and direct(person(attached=[ADMIN]))
    assert direct(person()) == []
    assert direct(person("role", [ADMIN], 1)) == direct(person("group", [ADMIN], 1)) == []


# Access Analyzer


def analyzers(*entries):
    return Session(
        accessanalyzer={
            "list_analyzers": {
                "analyzers": [
                    {"name": "never-kept", "type": kind, "status": status}
                    for kind, status in entries
                ]
            }
        }
    )


@pytest.mark.parametrize(
    "entries,present",
    [
        ([("ACCOUNT", "ACTIVE")], True),
        ([("ORGANIZATION", "ACTIVE")], True),
        ([("ACCOUNT", "DISABLED"), ("ACCOUNT", "ACTIVE")], True),
        ([], False),
        ([("ACCOUNT", "DISABLED")], False),
        ([("ACCOUNT", "CREATING")], False),
        ([("ACCOUNT_UNUSED_ACCESS", "ACTIVE")], False),
        ([("ORGANIZATION_INTERNAL_ACCESS", "ACTIVE")], False),
    ],
)
def test_only_an_active_analyzer_for_access_from_outside_counts(entries, present):
    snapshot, report = scan(analyzers(*entries), "accessanalyzer")
    (kept,) = facts(snapshot, "accessanalyzer").values()
    assert kept == {"external_analyzer": present}
    assert [name for name, _ in found(report)] == ([] if present else ["AWSH-AA-001"])
    assert state("1.19", report).status is (Status.PASS if present else Status.FAIL)
    assert "never-kept" not in str(snapshot.to_dict())


def test_the_correction_creates_the_free_kind():
    _, report = scan(analyzers(), "accessanalyzer")
    fix = fix_for(report.findings[0])
    (call,) = fix.change
    assert call.params["type"] == "ACCOUNT" and "free" in fix.careful and fix.undo


@pytest.mark.parametrize("answer", [DENIED, {}, {"analyzers": [{"type": "ACCOUNT"}]}])
def test_analyzers_that_cannot_be_read(answer):
    session = Session(accessanalyzer={"list_analyzers": answer})
    snapshot, report = scan(session, "accessanalyzer")
    assert report.incomplete and found(report) == []
    assert state("1.19", report).status is Status.UNKNOWN
    asked = "access-analyzer:ListAnalyzers" in gaps(report)[0].what_to_do
    assert asked == (answer is DENIED)
