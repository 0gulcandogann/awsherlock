"""What a trial account showed: a way over two roles was missed, and two alarms were false."""

import json

import pytest

from awsherlock.escalation import (
    ADMINISTRATOR,
    LIMITS,
    NARROW,
    POSSIBLE_ADMINISTRATOR,
    escalation_paths,
    role_rights,
)
from awsherlock.evaluation import evaluate_snapshot
from awsherlock.models import Severity
from awsherlock.roles import role_stories
from awsherlock.agent.session import Scan
from awsherlock.rules.iam import IAM_RULES
from awsherlock.snapshot import capture_snapshot, read_snapshot, write_snapshot
from test_escalation import ACCOUNT, ADMIN, account, allow, arn, identity

WILDCARD = next(rule for rule in IAM_RULES if getattr(rule, "number", 0) == 3)


def ways(*identities):
    """Who has which way through what, without the three administrators every account has."""
    return {
        (path.identity.resource_id, path.method.method_id): path.targets
        for path in escalation_paths(account(*identities)).found
    }


def enters(kind, who, limit="none"):
    return {"kind": kind, "who": who, "limit": limit, "names": []}


def role(name, *statements, trust=(), boundary=None, attached=()):
    made = identity("role", name, *statements, attached=attached)
    made.data["trust"] = list(trust)
    if boundary:
        made.data["boundary"] = boundary
    return made


ROOT = enters("own_account", ACCOUNT)
ASSUME = allow("sts:AssumeRole")


def test_a_way_over_two_roles_is_followed():
    found = ways(
        role("last", trust=[ROOT], attached=[ADMIN]),
        role("middle", allow("sts:AssumeRole", arn("role", "last")), trust=[ROOT]),
        identity("user", "dev", allow("sts:AssumeRole", arn("role", "middle"))),
    )
    assert found == {
        ("middle", "ENTER-ADMIN-ROLE"): ("last",),
        ("dev", "ENTER-ROLE-ON-THE-WAY"): ("middle",),
    }


def test_a_role_with_another_way_is_one_on_the_way():
    found = ways(
        role("deploy", allow("iam:AttachRolePolicy"), trust=[ROOT]),
        identity("user", "dev", ASSUME),
        identity("user", "own", ASSUME, allow("iam:PutUserPolicy")),
    )
    assert found[("dev", "ENTER-ROLE-ON-THE-WAY")] == ("deploy",)
    assert ("own", "ENTER-ROLE-ON-THE-WAY") not in found  # It has a shorter one.


def test_two_roles_that_let_in_each_other_end():
    first = role("one", ASSUME, trust=[ROOT])
    second = role("two", ASSUME, trust=[ROOT])
    assert ways(first, second) == {}


@pytest.mark.parametrize(
    "entry, statement, open_",
    [
        (ROOT, ASSUME, True),
        (enters("own_account", ACCOUNT, "condition"), ASSUME, False),  # For example MFA.
        (enters("account", "999999999999"), ASSUME, False),
        (enters("service", "lambda.amazonaws.com"), ASSUME, False),
        (ROOT, allow("sts:AssumeRole", conditional=True), False),
        (ROOT, allow("s3:GetObject"), False),
        (enters("anyone", "*"), ASSUME, True),
        # Named itself, an identity of the same account needs no permission of its own.
        (enters("own_account", arn("user", "dev")), allow("s3:GetObject"), True),
        (enters("own_account", arn("user", "dev")), allow("sts:*", effect="Deny"), False),
        (enters("own_account", arn("user", "other")), ASSUME, False),
    ],
)
def test_the_trust_policy_decides(entry, statement, open_):
    found = ways(role("last", trust=[entry], attached=[ADMIN]), identity("user", "dev", statement))
    assert (("dev", "ENTER-ADMIN-ROLE") in found) is open_


LIMIT = arn("policy", "limit")


@pytest.mark.parametrize(
    "limit, open_",
    [
        ((allow("s3:* logs:*"),), False),
        ((allow("*"),), True),
        ((allow("*"), allow("iam:*", effect="Deny")), False),
        # It may attach the policy, but the boundary limits that one too.
        ((allow("s3:* iam:AttachRolePolicy"),), False),
        ((allow("iam:*"),), True),  # It can take the boundary away.
    ],
)
def test_a_boundary_limits_a_way(limit, open_):
    found = ways(
        role("builder", allow("iam:*"), boundary=LIMIT), identity("policy", "limit", *limit)
    )
    assert (("builder", "ATTACH-TO-ITSELF") in found) is open_


def test_a_boundary_limits_an_administrator():
    snapshot = account(
        role("held", attached=[ADMIN], boundary=LIMIT),
        role("free", attached=[ADMIN], boundary=ADMIN),
        role("open", attached=[ADMIN], boundary=arn("policy", "wide")),
        identity("policy", "limit", allow("s3:GetObject")),
        identity("policy", "wide", allow("*")),
    )
    rights = role_rights(snapshot)
    assert rights[arn("role", "held")] == NARROW
    assert rights[arn("role", "free")] == rights[arn("role", "open")] == ADMINISTRATOR


def test_an_unread_boundary_never_calms_anybody():
    snapshot = account(role("builder", allow("iam:AttachRolePolicy"), boundary=LIMIT))
    paths = escalation_paths(snapshot)
    assert [path.identity.resource_id for path in paths.found] == ["builder"]
    assert paths.unread == (LIMIT,)
    assert role_rights(snapshot)[arn("role", "builder")] == POSSIBLE_ADMINISTRATOR
    assert "boundar" not in LIMITS.lower()


@pytest.mark.parametrize(
    "actions, found",
    [
        ("ecr:GetAuthorizationToken", False),
        ("ECR:getauthorizationtoken ec2:DescribeInstances sts:GetCallerIdentity", False),
        ("ecr:GetAuthorizationToken ecr:PutImage", True),
        ("ec2:Describe*", True),  # Some of these accept a resource.
        ("cloudwatch:PutMetricData", True),  # AWS added a resource for it.
        ("s3:GetObject", True),
        ("made:Up", True),
    ],
)
def test_actions_that_accept_no_resource(actions, found):
    assert bool(WILDCARD.evaluate(identity("role", "worker", allow(actions)))) is found


def test_everything_but_such_an_action_is_still_wide():
    assert WILDCARD.evaluate(
        identity("role", "worker", allow("ecr:GetAuthorizationToken", negate=True))
    )


def lambda_policy(serverless_context, *statements):
    client = serverless_context.session.client("lambda")
    client.get_policy.side_effect = None
    client.get_policy.return_value = {"Policy": json.dumps({"Statement": list(statements)})}
    return capture_snapshot(serverless_context, ["lambda"])


def calls(principal, action="lambda:InvokeFunction", **condition):
    statement = {"Sid": "private-marker", "Effect": "Allow", "Principal": principal}
    return {
        **statement,
        "Action": action,
        "Resource": "arn:private-marker",
        **({"Condition": condition} if condition else {}),
    }


@pytest.mark.parametrize(
    "statement, public",
    [
        (calls("*"), True),
        (calls({"AWS": "*"}, "lambda:*"), True),
        (calls({"AWS": "arn:aws:iam::999999999999:root"}), False),
        (calls({"Service": "s3.amazonaws.com"}), False),
        # What AWS writes for the URL of a function. AWSH-LAMBDA-001 is about that.
        (
            calls(
                "*",
                "lambda:InvokeFunctionUrl",
                StringEquals={"lambda:FunctionUrlAuthType": "NONE"},
            ),
            False,
        ),
        (calls("*", Bool={"lambda:InvokedViaFunctionUrl": "true"}), False),
    ],
)
def test_who_may_call_a_function(serverless_context, tmp_path, statement, public):
    snapshot = lambda_policy(serverless_context, statement)
    write_snapshot(snapshot, tmp_path / "scan.json")
    assert "private-marker" not in (tmp_path / "scan.json").read_text("utf-8")
    found = [
        finding
        for finding in evaluate_snapshot(read_snapshot(tmp_path / "scan.json")).findings
        if finding.id == "AWSH-LAMBDA-005"
    ]
    assert bool(found) is public
    assert all(finding.severity is Severity.HIGH for finding in found)


def test_the_page_of_a_role_counts_such_a_function_as_open(serverless_context):
    snapshot = lambda_policy(serverless_context, calls("*"))
    runs_as = snapshot.relationships[0].target
    made = identity("role", "execute")
    from dataclasses import replace
    from awsherlock.collectors.common import CollectionResult

    made = replace(made, account_id=runs_as.account_id, resource_arn=runs_as.resource_arn)
    snapshot.services["iam"] = CollectionResult([made])
    (story,) = role_stories([Scan("scan-1", snapshot, evaluate_snapshot(snapshot))])
    assert any(way.open and "every AWS account" in way.text for way in story.workloads)
