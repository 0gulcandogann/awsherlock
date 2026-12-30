"""What other scanners found and AWSherlock did not, until this version."""

from dataclasses import replace

import pytest

from awsherlock.escalation import _tasks, escalation_paths, sentence, to_dict
from awsherlock.evaluation import evaluate_snapshot
from awsherlock.models import (
    Relationship,
    RelationshipEvidence,
    RelationshipType,
    Resource,
    ResourceRef,
    Severity,
)
from awsherlock.registry import check_specs
from awsherlock.rules.iam import allows_everything
from awsherlock.rules.settings import RISKY_PORTS
from awsherlock.screen import views
from awsherlock.snapshot import capture_snapshot
from test_closed_gaps import enters, role
from test_escalation import ACCOUNT, ADMIN, account, allow, arn, identity
from test_s3 import aws_error

RULES = {spec.identifier: spec.evaluator for spec in check_specs()}


def found(check, resource):
    return RULES[check].evaluate(resource)


@pytest.mark.parametrize(
    "statement, full",
    [
        (allow("*"), True),
        (allow("s3:GetObject *"), True),
        (allow("*:*"), True),
        (allow("*", conditional=True), False),
        (allow("*", effect="Deny"), False),
        (allow("*", arn("role", "x")), False),
        (allow("iam:*"), False),
        (allow("iam:*", negate=True), False),
    ],
)
def test_a_policy_of_ones_own_that_allows_everything(statement, full):
    policy = identity("policy", "mine", statement)
    assert allows_everything(statement) is full
    assert bool(found("AWSH-IAM-021", policy)) is full
    if full:  # One finding says it. Two of MEDIUM about the same statement hid it before.
        assert not found("AWSH-IAM-002", policy) and not found("AWSH-IAM-003", policy)
        assert found("AWSH-IAM-021", policy)[0].severity is Severity.HIGH


def test_whose_policy_it_is_and_whether_somebody_has_it():
    unused = identity("policy", "old", allow("*"))
    unused.data["attachments"] = 0
    of_aws = replace(identity("policy", "x", allow("*")), resource_arn=ADMIN)
    assert not found("AWSH-IAM-021", unused) and not found("AWSH-IAM-021", of_aws)
    unused.data["attachments"] = 1
    assert found("AWSH-IAM-021", unused)
    assert found("AWSH-IAM-021", identity("group", "ops", allow("*")))


ALL = "http://acs.amazonaws.com/groups/global/AllUsers"
MEMBERS = "http://acs.amazonaws.com/groups/global/AuthenticatedUsers"
OWNER = {"Grantee": {"ID": "private-marker", "Type": "CanonicalUser"}, "Permission": "FULL_CONTROL"}


def grant(uri, permission="READ"):
    return {"Grantee": {"URI": uri, "Type": "Group"}, "Permission": permission}


def bucket(context, grants, *, ignored=False):
    client = context.session.client.return_value
    flags = dict.fromkeys(
        ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets"), False
    )
    client.get_public_access_block.return_value = {
        "PublicAccessBlockConfiguration": {**flags, "IgnorePublicAcls": ignored}
    }
    client.get_bucket_acl.return_value = {"Grants": grants}
    snapshot = capture_snapshot(context, ["s3"])
    return client, snapshot, [f for f in evaluate_snapshot(snapshot).findings if "007" in f.id]


@pytest.mark.parametrize(
    "grants, facts",
    [
        ([OWNER], []),
        ([OWNER, grant(ALL)], ["READ"]),
        ([grant(MEMBERS, "WRITE"), grant(ALL)], ["READ", "WRITE"]),
        ([grant("http://acs.amazonaws.com/groups/s3/LogDelivery", "WRITE")], []),
    ],
)
def test_a_bucket_that_its_acl_opens(s3_context, grants, facts):
    _, snapshot, findings = bucket(s3_context, grants)
    assert snapshot.services["s3"].resources[0].data["public_acl"] == facts
    assert bool(findings) is bool(facts)
    assert "private-marker" not in str(snapshot.to_dict())


def test_an_ignored_acl_is_not_even_read(s3_context):
    client, snapshot, findings = bucket(s3_context, [grant(ALL)], ignored=True)
    assert not findings and not client.get_bucket_acl.called


@pytest.mark.parametrize("answer", [{}, {"Grants": [{}]}, {"Grants": [grant(ALL, "SURPRISE")]}])
def test_an_acl_that_cannot_be_read_is_an_open_question(s3_context, answer):
    client, _, _ = bucket(s3_context, [])
    client.get_bucket_acl.return_value = answer
    assert "public_acl" not in capture_snapshot(s3_context, ["s3"]).services["s3"].resources[0].data
    client.get_bucket_acl.side_effect = aws_error("AccessDenied")
    snapshot = capture_snapshot(s3_context, ["s3"])
    assert "GetBucketAcl" in {issue.operation for issue in snapshot.services["s3"].issues}
    assert evaluate_snapshot(snapshot).incomplete


def group(protocol, first, last, cidr="0.0.0.0/0"):
    rule = {"protocol": protocol, "from": first, "to": last, "cidrs": [cidr]}
    return Resource(
        service="ec2",
        resource_type="security-group",
        account_id=ACCOUNT,
        region="eu-west-1",
        resource_id="sg-1",
        resource_arn=None,
        data={"ingress": [rule]},
    )


@pytest.mark.parametrize(
    "rule, services",
    [
        (("tcp", 2375, 2375), ["Docker"]),
        (("tcp", 440, 450, "::/0"), ["SMB"]),
        (("tcp", 20, 23), ["FTP", "Telnet"]),
        (("udp", 2049, 2049), ["NFS"]),
        (("udp", 514, 514), None),  # Syslog, not rsh.
        (("tcp", 443, 443), None),
        (("tcp", 2375, 2375, "10.0.0.0/8"), None),
        (("tcp", 0, 65535), None),  # Three other checks name it already.
        (("-1", None, None), None),
    ],
)
def test_internal_services_open_to_everybody(rule, services):
    findings = found("AWSH-EC2-011", group(*rule))
    assert [f.evidence["ingress"][0]["services"] for f in findings] == (
        [services] if services else []
    )


def test_no_port_has_two_checks():
    named = {22, 3389, *RULES["AWSH-EC2-003"].ports}
    assert not named & set(RISKY_PORTS)
    assert found("AWSH-EC2-003", group("tcp", 11211, 11211))


# ---- ways to become administrator


def ways(*identities, relationships=()):
    found = escalation_paths(account(*identities, relationships=relationships)).found
    return {(path.identity.resource_id, path.method.method_id): path for path in found}


def service(name):
    return enters("service", f"{name}.amazonaws.com")


PASS = "iam:PassRole"


@pytest.mark.parametrize(
    "trusted, actions, method",
    [
        ("batch", "batch:*", None),  # A job runs as a task of ECS.
        ("ecs-tasks", "batch:*", "PASS-ROLE-BATCH"),
        ("tasks.apprunner", "apprunner:CreateService", "PASS-ROLE-APPRUNNER"),
        ("sagemaker", "sagemaker:*", "PASS-ROLE-SAGEMAKER"),
        ("states", "states:*", "PASS-ROLE-STATES"),
        ("states", "states:CreateStateMachine", None),
        ("scheduler", "scheduler:CreateSchedule", "PASS-ROLE-SCHEDULER"),
        ("ssm", "ssm:*", "PASS-ROLE-SSM"),
        ("bedrock-agentcore", "bedrock-agentcore:*", "PASS-ROLE-AGENTCORE"),
        ("ec2", "lambda:*", None),
    ],
)
def test_a_role_is_passed_on_only_to_a_service_it_trusts(trusted, actions, method):
    target = role("power", trust=[service(trusted)], attached=[ADMIN])
    dev = identity("user", "dev", allow(f"{PASS} {actions}", "*"))
    # The three administrators of every account in these tests have no trust policy.
    paths = escalation_paths(account(target, dev)).found
    names = {name for path in paths if path.method.starts for name in path.targets}
    assert ("power" in names) is (method is not None)
    if method:
        assert any(path.method.method_id == method or path.also for path in paths)


def test_ways_that_one_correction_closes_are_one():
    target = role("power", trust=[service("lambda"), service("states")], attached=[ADMIN])
    dev = identity("user", "dev", allow(f"{PASS} lambda:* states:*"))
    (path,) = [path for path in ways(target, dev).values() if path.method.starts]
    assert path.method.method_id == "PASS-ROLE-LAMBDA"
    assert path.also[-1] == "a Step Functions workflow"
    row = next(row for row in to_dict(escalation_paths(account(target, dev)))["paths"])
    assert row["same_with"] == list(path.also)
    from rich.console import Console

    console = Console(width=140, color_system=None)
    with console.capture() as page:
        console.print(views.paths_view([views.PathItem(path)], 1, 0))
        console.print(views.path_view(views.PathItem(path)))
    text = " ".join(page.get().split())
    assert "or 2 other services" in text and "a Step Functions workflow" in text


def ref(service_name, kind, region, name, value):
    return ResourceRef(
        service=service_name,
        resource_type=kind,
        account_id=ACCOUNT,
        region=region,
        resource_id=name,
        resource_arn=value,
    )


def runs_as(service_name, kind, identifier, resource_arn):
    return Relationship(
        source=ref(service_name, kind, "eu-west-1", identifier, resource_arn),
        target=ref("iam", "role", None, "admin-role", arn("role", "admin-role")),
        relationship_type=RelationshipType.RUNS_AS,
        evidence=(RelationshipEvidence(service="iam", fact="test"),),
    )


PLACE = f"eu-west-1:{ACCOUNT}"
EDGES = (
    runs_as("lambda", "function", "job", f"arn:aws:lambda:{PLACE}:function:job"),
    runs_as("ec2", "instance", "i-1", f"arn:aws:ec2:{PLACE}:instance/i-1"),
    runs_as("codebuild", "project", "ci", f"arn:aws:codebuild:{PLACE}:project/ci"),
    runs_as("ecs", "service", "shop/web", f"arn:aws:ecs:{PLACE}:service/shop/web"),
)


@pytest.mark.parametrize(
    "actions, resource, method",
    [
        (
            "lambda:UpdateFunctionConfiguration",
            EDGES[0].source.resource_arn,
            "ADD-LAYER-TO-FUNCTION",
        ),
        ("codebuild:StartBuild", EDGES[2].source.resource_arn, "OWN-COMMANDS-IN-BUILD"),
        ("ecs:ExecuteCommand", f"arn:aws:ecs:{PLACE}:task/shop/*", "COMMAND-IN-CONTAINER"),
        ("ecs:ExecuteCommand", f"arn:aws:ecs:{PLACE}:task/other/*", None),
        (
            "ec2:ModifyInstanceAttribute ec2:StopInstances ec2:StartInstances",
            EDGES[1].source.resource_arn,
            "REPLACE-START-SCRIPT",
        ),
        ("ec2:ModifyInstanceAttribute", "*", None),
        ("ec2-instance-connect:SendSSHPublicKey", "*", "PUSH-SSH-KEY"),
    ],
)
def test_what_already_runs_as_administrator(actions, resource, method):
    dev = identity("user", "dev", allow(actions, resource))
    names = {name for _, name in ways(dev, relationships=EDGES)}
    assert names == ({method} if method else set())


def test_a_first_password_only_where_there_is_none():
    dev = identity("user", "dev", allow("iam:CreateLoginProfile"))
    assert ways(dev) == {}  # The scan does not say whether admin-user has one.
    robot = identity("user", "robot", attached=[ADMIN])
    robot.data["console_mfa"] = {"console": False, "mfa": False}
    assert ways(dev, robot)[("dev", "FIRST-PASSWORD-FOR-ADMIN")].targets == ("robot",)
    robot.data["console_mfa"]["console"] = True
    assert ways(dev, robot) == {}


def test_somebody_who_can_drop_the_boundary():
    limit = identity("policy", "limit", allow("s3:* iam:DeleteRolePermissionsBoundary"))
    held = role("held", attached=[ADMIN], boundary=limit.resource_arn)
    held.data["statements"] = [allow("*")]
    path = ways(held, limit)[("held", "REMOVE-OWN-BOUNDARY")]
    assert path.method.actions == ("iam:DeleteRolePermissionsBoundary",)
    assert sentence(path) == "Role held can take away the boundary that limits it"
    closed = identity("policy", "limit", allow("s3:*"))
    assert ways(held, closed) == {}


def test_old_service_arns_have_no_cluster():
    assert _tasks([(f"arn:aws:ecs:{PLACE}:service/web", "web")]) == []
