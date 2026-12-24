"""Ways to become administrator, read from policies."""

from datetime import datetime, timezone
import json
from pathlib import Path
import re

import pytest
from typer.testing import CliRunner

from awsherlock.agent.session import AgentSession
from awsherlock.agent.tools import build_tools
from awsherlock.cli import app
from awsherlock.collectors.common import CollectionResult
from awsherlock.escalation import conclusion, escalation_paths, sentence, to_dict
from awsherlock.models import (
    Relationship,
    RelationshipEvidence,
    RelationshipType,
    Resource,
    ResourceRef,
    ScanMetadata,
)
from awsherlock.snapshot import Snapshot, read_snapshot

ACCOUNT = "111122223333"
ADMIN = "arn:aws:iam::aws:policy/AdministratorAccess"
DEMO = Path(__file__).resolve().parents[1] / "examples/demo-investigation-snapshot.json"


def arn(kind, name):
    return f"arn:aws:iam::{ACCOUNT}:{kind}/{name}"


def allow(actions, resources="*", *, effect="Allow", conditional=False, negate=False):
    return {
        "effect": effect,
        "conditional": conditional,
        "actions": actions.split(),
        "not_actions": negate,
        "resources": resources.split(),
        "not_resources": False,
    }


def identity(kind, name, *statements, attached=()):
    data = {"statements": list(statements)}
    if kind != "policy":
        data["attached"] = list(attached)
    return Resource(
        service="iam",
        resource_type=kind,
        account_id=ACCOUNT,
        region=None,
        resource_id=name,
        resource_arn=arn(kind, name),
        data=data,
    )


ROOTS = (
    identity("role", "admin-role", attached=[ADMIN]),
    identity("user", "admin-user", allow("*")),
    identity("group", "admins", attached=[ADMIN]),
)


def account(*identities, relationships=(), region="eu-west-1"):
    metadata = ScanMetadata(
        scan_id="scan",
        started_at=datetime(2026, 1, 1, tzinfo=timezone.utc),
        account_id=ACCOUNT,
        region=region,
        version="0",
    )
    services = {"iam": CollectionResult([*ROOTS, *identities], [], [])}
    return Snapshot(metadata, services, tuple(relationships), 2)


def methods(*identities, **options):
    found = escalation_paths(account(*identities, **options)).found
    return [(path.identity.resource_id, path.method.method_id, path.targets) for path in found]


@pytest.mark.parametrize(
    "kind,actions,method,targets",
    [
        ("role", "iam:AttachRolePolicy", "ATTACH-TO-ITSELF", ("me",)),
        ("user", "iam:PutUserPolicy", "WRITE-OWN-INLINE-POLICY", ("me",)),
        ("group", "iam:AttachGroupPolicy", "ATTACH-TO-ITSELF", ("me",)),
        ("user", "iam:AddUserToGroup", "JOIN-ADMIN-GROUP", ("admins",)),
        ("role", "iam:CreateAccessKey", "NEW-KEY-FOR-ADMIN", ("admin-user",)),
        ("role", "iam:UpdateLoginProfile", "NEW-PASSWORD-FOR-ADMIN", ("admin-user",)),
        ("role", "iam:UpdateAssumeRolePolicy", "OPEN-ADMIN-TRUST", ("admin-role",)),
        ("role", "iam:PassRole ec2:RunInstances", "PASS-ROLE-EC2", ("admin-role",)),
        (
            "role",
            "iam:PassRole lambda:CreateFunction lambda:InvokeFunction",
            "PASS-ROLE-LAMBDA",
            ("admin-role",),
        ),
        (
            "role",
            "iam:PassRole cloudformation:CreateStack",
            "PASS-ROLE-CLOUDFORMATION",
            ("admin-role",),
        ),
    ],
)
def test_each_way_is_found(kind, actions, method, targets):
    assert methods(identity(kind, "me", allow(actions))) == [("me", method, targets)]


@pytest.mark.parametrize(
    "statements",
    [
        [allow("iam:PassRole")],  # Passing a role alone starts nothing.
        [allow("ec2:RunInstances")],
        [allow("iam:PassRole", arn("role", "app-*")), allow("ec2:RunInstances")],
        [allow("iam:AttachRolePolicy", arn("role", "other"))],
        [allow("iam:AttachUserPolicy")],  # It is a role, not a user.
        [allow("iam:AttachRolePolicy", conditional=True)],
        [allow("iam:*"), allow("iam:*", effect="Deny")],
        [allow("iam:AttachRolePolicy"), allow("iam:A*", effect="Deny", conditional=True)],
        [allow("iam:Get* iam:List* s3:*")],
        [allow("iam:* organizations:* account:*", negate=True)],  # Like PowerUserAccess.
    ],
)
def test_ordinary_permissions_are_not_a_way(statements):
    assert methods(identity("role", "me", *statements)) == []


def test_wildcards_case_and_names_work_as_in_aws():
    assert methods(identity("role", "me", allow("IAM:attachrole*", arn("role", "m?")))) == [
        ("me", "ATTACH-TO-ITSELF", ("me",))
    ]
    lambdas = f"arn:aws:lambda:*:{ACCOUNT}:function:*"
    scoped = (
        allow("iam:PassRole", arn("role", "admin-role")),
        allow("lambda:CreateFunction lambda:InvokeFunction", lambdas),
    )
    assert methods(identity("role", "me", *scoped))[0][1] == "PASS-ROLE-LAMBDA"


def test_attached_policies_count_and_unread_ones_are_named():
    policy = identity("policy", "tools", allow("iam:CreatePolicyVersion"))
    missing = "arn:aws:iam::aws:policy/ReadOnlyAccess"
    me = identity("role", "me", attached=[arn("policy", "tools"), missing])
    paths = escalation_paths(account(policy, me))
    assert [(p.method.method_id, p.targets) for p in paths.found] == [
        ("OWN-POLICY-VERSION", ("tools",))
    ]
    assert missing in paths.unread and arn("policy", "tools") not in paths.unread
    aws_policy = identity("role", "me", allow("iam:CreatePolicyVersion"), attached=[missing])
    assert methods(aws_policy) == []  # AWS's own policies cannot be rewritten.


def test_administrators_are_listed_and_have_no_path():
    paths = escalation_paths(account(identity("role", "me", allow("*"))))
    assert paths.found == () and paths.administrators == (
        "admin-role",
        "admin-user",
        "admins",
        "me",
    )


def workload(service, kind, name, role):
    def ref(service, kind, region, name, value):
        return ResourceRef(
            service=service,
            resource_type=kind,
            account_id=ACCOUNT,
            region=region,
            resource_id=name,
            resource_arn=value,
        )

    source = (
        f"arn:aws:{service}:eu-west-1:{ACCOUNT}:{kind}{':' if service == 'lambda' else '/'}{name}"
    )
    return Relationship(
        source=ref(service, kind, "eu-west-1", name, source),
        relationship_type=RelationshipType.RUNS_AS,
        target=ref("iam", "role", None, role, arn("role", role)),
        evidence=(RelationshipEvidence(service="iam", fact="identity_bindings"),),
    )


def test_workloads_that_run_as_administrator_are_a_way_in():
    links = [
        workload("lambda", "function", "hook", "admin-role"),
        workload("lambda", "function", "harmless", "other"),
        workload("ec2", "instance", "i-1", "admin-role"),
    ]
    me = identity("role", "me", allow("lambda:UpdateFunctionCode ssm:SendCommand"))
    assert methods(me, identity("role", "other"), relationships=links) == [
        ("me", "REPLACE-FUNCTION-CODE", ("hook",)),
        ("me", "RUN-COMMAND", ("i-1",)),
    ]


def test_long_target_lists_are_cut_and_counted():
    users = [identity("user", f"root-{n}", allow("*")) for n in range(7)]
    paths = escalation_paths(account(*users, identity("role", "me", allow("iam:CreateAccessKey"))))
    assert len(paths.found[0].targets) == 5 and paths.found[0].more == 3
    assert sentence(paths.found[0]).endswith("root-3 and 3 more")


def test_scan_without_iam_has_no_paths():
    snapshot = account()
    snapshot.services = {}
    assert to_dict(escalation_paths(snapshot))["paths"] == []


def test_command_and_agent_tool():
    result = CliRunner().invoke(app, ["paths", str(DEMO)], env={"COLUMNS": "200"})
    assert result.exit_code == 0 and "2 identities are administrators" in result.output
    data = json.loads(CliRunner().invoke(app, ["paths", str(DEMO), "--output", "json"]).output)
    assert data["kind"] == "escalation-paths" and len(data["already_administrators"]) == 2
    assert data["policies_not_in_scan"] == []  # What AdministratorAccess allows is known.
    assert CliRunner().invoke(app, ["paths", "missing.json"]).exit_code == 1
    session = AgentSession(snapshot=read_snapshot(DEMO))
    session.begin_question()
    tools = {tool.__name__: tool for tool in build_tools(session)}
    answer = json.loads(tools["list_paths"]("scan-1"))
    assert answer["total"] == 0 and "not tried" in answer["limits"]
    assert answer["conclusion"] == (
        "No identity was found that could make itself an administrator. "
        "Already administrators, who need no such way: 2."
    )


def test_conclusion_counts_an_identity_with_several_ways_once():
    me = identity("role", "me", allow("iam:AttachRolePolicy iam:PutRolePolicy"))
    paths = escalation_paths(account(me))
    assert len(paths.found) == 2 and "themselves an administrator: 1." in conclusion(paths)


def test_identities_whose_policies_were_not_read_are_named():
    unread = identity("user", "half-read")
    del unread.data["statements"]
    paths = escalation_paths(account(unread, identity("role", "read")))
    assert paths.unread_identities == ("half-read",)
    assert to_dict(paths)["identities_not_read"] == ["half-read"]
    assert conclusion(paths).endswith("Identities whose policies could not be read: 1.")


def test_command_says_that_an_identity_was_not_read(tmp_path):
    data = json.loads(DEMO.read_text(encoding="utf-8"))
    role = next(r for r in data["services"]["iam"]["resources"] if r["resource_type"] == "role")
    del role["data"]["statements"]
    path = tmp_path / "facts.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    result = CliRunner().invoke(app, ["paths", str(path)])
    assert result.exit_code == 0, result.output
    assert "1 identities could not be read" in " ".join(result.output.split())


def test_long_managed_policies_do_not_make_it_slow(monkeypatch):
    """Policies of AWS name thousands of actions; a live account once took five seconds."""
    built = []
    compiled = re.compile
    monkeypatch.setattr(
        "awsherlock.escalation.re.compile", lambda *args: built.append(args) or compiled(*args)
    )
    actions = " ".join(f"service{n}:Action{n}" for n in range(6000)) + " slow:Describe*"
    many = [identity("role", f"role-{n}", attached=(arn("policy", "long"),)) for n in range(20)]
    assert escalation_paths(account(identity("policy", "long", allow(actions)), *many)).found == ()
    assert len(built) < 10
