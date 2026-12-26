"""A role is as powerful as all its policies, whoever wrote them. Leads have to know that."""

from dataclasses import replace

import pytest

from awsherlock.escalation import powerful_roles
from awsherlock.evaluation import evaluate_snapshot
from awsherlock.investigation import build_evidence_pack
from awsherlock.investigation_engine import build_investigations
from awsherlock.models import Resource
from test_leads_v2 import ACCOUNT, function, instance, leads, role, runs_as, snapshot

URL, EC2 = "LAMBDA-URL-BROAD-ROLE", "PUBLIC-EC2-IMDSV1-BROAD-ROLE"
AWS = "arn:aws:iam::aws:policy/"


def statement(actions, resources=("*",), *, effect="Allow", conditional=False, other=False):
    return {
        "effect": effect,
        "conditional": conditional,
        "actions": list(actions),
        "resources": list(resources),
        "not_actions": other,
        "not_resources": False,
    }


def with_policies(*statements, attached=(), name="worker"):
    kept = role(name, broad_check="none")
    data = {**kept.data, "statements": list(statements), "attached": list(attached)}
    return replace(kept, data=data)


def policy(name, *statements, owner=ACCOUNT):
    return Resource(
        service="iam",
        resource_type="policy",
        account_id=ACCOUNT,
        region=None,
        resource_id=name,
        resource_arn=f"arn:aws:iam::{owner}:policy/{name}",
        data={"statements": list(statements)},
    )


def exposed_function():
    """An open URL, and no AWS-managed policy that the function itself would show."""
    kept = function()
    return replace(kept, data={**kept.data, "role_policies": []})


def account(workload, its_role, *others):
    return snapshot(
        [workload, its_role, *others], relationships=(runs_as(workload, its_role),), version=2
    )


EVERYTHING = statement(["*"])
POWER_USER = statement(["iam:*", "organizations:*", "account:*"], other=True)
ADMIN_ROLE = replace(role("ops-admin"))


@pytest.mark.parametrize(
    ("its_role", "others"),
    [
        (with_policies(EVERYTHING), ()),
        (
            with_policies(attached=[f"arn:aws:iam::{ACCOUNT}:policy/company-admin"]),
            (policy("company-admin", EVERYTHING),),
        ),
        (
            with_policies(attached=[f"{AWS}PowerUserAccess"]),
            (policy("PowerUserAccess", POWER_USER, owner="aws"),),
        ),
        (
            with_policies(
                statement(["lambda:CreateFunction", "lambda:InvokeFunction"]),
                statement(["iam:PassRole"], [ADMIN_ROLE.resource_arn]),
            ),
            (ADMIN_ROLE,),
        ),
    ],
    ids=["own policy", "company policy", "nearly everything", "can become administrator"],
)
@pytest.mark.parametrize(("workload", "pattern"), [(exposed_function, URL), (instance, EC2)])
def test_an_exposed_workload_with_a_powerful_role_is_a_lead(workload, pattern, its_role, others):
    value = account(workload(), its_role, *others)
    report = evaluate_snapshot(value)
    (lead,) = leads(value, pattern)
    assert "worker" in {item["resource_id"] for item in lead["related_resources"]}
    assert any(entry["check_id"].startswith("AWSH-IAM-") for entry in lead["findings"])
    (item,) = [
        found
        for found in build_investigations(value, report=report).investigations
        if found.pattern_id == pattern
    ]
    assert item.priority == "HIGH"
    assert build_evidence_pack(value, lead["lead_id"])["findings"]


@pytest.mark.parametrize(
    "its_role",
    [
        with_policies(statement(["s3:GetObject"], ["arn:aws:s3:::one-bucket/*"])),
        with_policies(statement(["s3:*"])),  # One service is wide, not nearly everything.
        with_policies(statement(["*"], conditional=True)),
        with_policies(EVERYTHING, statement(["*"], effect="Deny")),
        with_policies(attached=[f"{AWS}SecurityAudit"]),
    ],
    ids=["narrow", "one service", "with a condition", "denied", "reads only"],
)
def test_a_function_with_a_weaker_role_is_none(its_role):
    reads = policy("SecurityAudit", statement(["ec2:Describe*", "s3:List*"]), owner="aws")
    value = account(exposed_function(), its_role, reads)
    assert powerful_roles(value) == frozenset() and leads(value, URL) == []


def test_a_policy_alone_is_no_reason_for_a_public_instance():
    """Nearly every role has a policy with a wildcard somewhere."""
    reads = policy("SecurityAudit", statement(["ec2:Describe*", "s3:List*"]), owner="aws")
    value = account(instance(), with_policies(attached=[f"{AWS}SecurityAudit"]), reads)
    assert leads(value, EC2) == []


def test_without_a_scan_of_iam_only_the_function_itself_counts():
    value = snapshot([function(), exposed_function()], version=2)
    assert powerful_roles(value) == frozenset()
