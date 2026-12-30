"""Who may enter a role, read from its trust policy, and secrets in variables of functions."""

import json
from urllib.parse import quote

import pytest

from awsherlock.evaluation import evaluate_snapshot
from awsherlock.fixes import fix_for
from awsherlock.models import Severity
from awsherlock.rules.trust import TRUST_RULES
from awsherlock.snapshot import capture_snapshot
from awsherlock.trust_facts import entrances
from test_leads_v2 import role

OWN, OTHER = "123456789012", "444455556666"
HUB = "token.actions.githubusercontent.com"
PROVIDER = {"Federated": f"arn:aws:iam::{OWN}:oidc-provider/{HUB}"}


def policy(principal, condition=None, action="sts:AssumeRole", effect="Allow"):
    statement = {"Effect": effect, "Principal": principal, "Action": action}
    return statement | ({"Condition": condition} if condition is not None else {})


def read(*statements):
    return entrances({"Version": "2012-10-17", "Statement": list(statements)}, OWN)


def github(*subjects, operator="StringLike", **more):
    condition = {"StringEquals": {f"{HUB}:aud": "sts.amazonaws.com"}}
    if subjects:
        condition.setdefault(operator, {})[f"{HUB}:sub"] = list(subjects)
    for name, value in more.items():
        condition["StringEquals"][f"{HUB}:{name}"] = value
    return read(policy(PROVIDER, condition, "sts:AssumeRoleWithWebIdentity"))


def found(trust):
    resource = role()
    resource.data["trust"] = trust
    return [finding.id for rule in TRUST_RULES for finding in rule.evaluate(resource)]


@pytest.mark.parametrize(
    ("subjects", "limit", "check"),
    [
        ((), "none", ["AWSH-IAM-018"]),
        (("*",), "none", ["AWSH-IAM-018"]),
        (("repo:*",), "none", ["AWSH-IAM-018"]),
        (("repo:*/shop:*",), "none", ["AWSH-IAM-018"]),
        (("repo:acme*/shop:*",), "none", ["AWSH-IAM-018"]),  # acme-evil fits as well.
        (("repo:acme/shop:*", "repo:*"), "none", ["AWSH-IAM-018"]),  # One of them is enough.
        (("repo:acme/*",), "organization", ["AWSH-IAM-019"]),
        (("repo:acme/*:ref:refs/heads/main",), "organization", ["AWSH-IAM-019"]),
        (("repo:acme/shop:*",), "named", []),
        (("repo:acme/shop-*:ref:refs/heads/main",), "named", []),
        (("repo:acme/shop:environment:production", "repo:acme/web:*"), "named", []),
        (("repository_owner:acme",), "named", []),
        (("repository_owner:*",), "none", ["AWSH-IAM-018"]),
    ],
)
def test_how_many_repositories_a_github_role_lets_in(subjects, limit, check):
    (entry,) = trust = github(*subjects)
    assert (entry["kind"], entry["limit"]) == ("github", limit)
    assert entry["names"] == sorted(subjects) and found(trust) == check


def test_a_star_is_only_a_letter_when_the_condition_asks_for_equality():
    assert github("repo:*", operator="StringEquals")[0]["limit"] == "named"


def test_another_claim_of_github_can_narrow_too():
    assert github(repository_owner="acme")[0]["limit"] == "named"
    assert github("repo:acme/*", repository="acme/shop")[0]["limit"] == "named"


@pytest.mark.parametrize(
    ("principal", "condition", "expected", "check"),
    [
        ("*", None, ("anyone", "*", "none"), ["AWSH-IAM-018"]),
        ({"AWS": "*"}, None, ("anyone", "*", "none"), ["AWSH-IAM-018"]),
        (
            {"AWS": "*"},
            {"StringEquals": {"aws:PrincipalOrgID": "o-abc"}},
            ("anyone", "*", "organization"),
            [],
        ),
        ({"AWS": f"arn:aws:iam::{OTHER}:root"}, None, ("account", OTHER, "none"), ["AWSH-IAM-020"]),
        ({"AWS": OTHER}, None, ("account", OTHER, "none"), ["AWSH-IAM-020"]),
        (
            {"AWS": f"arn:aws:iam::{OTHER}:role/scanner"},
            {},
            ("account", f"arn:aws:iam::{OTHER}:role/scanner", "none"),
            ["AWSH-IAM-020"],
        ),
        (
            {"AWS": OTHER},
            {"StringEquals": {"sts:ExternalId": "private-marker"}},
            ("account", OTHER, "external_id"),
            [],
        ),
        (
            {"AWS": OTHER},
            {"ForAnyValue:StringLike": {"aws:PrincipalOrgPaths": "o-abc/r-1/*"}},
            ("account", OTHER, "organization"),
            [],
        ),
        (
            {"AWS": OTHER},
            {"Bool": {"aws:MultiFactorAuthPresent": "true"}},
            ("account", OTHER, "condition"),
            [],
        ),
        ({"AWS": f"arn:aws:iam::{OWN}:root"}, None, ("own_account", OWN, "none"), []),
        ({"Service": "ec2.amazonaws.com"}, None, ("service", "ec2.amazonaws.com", "none"), []),
        (
            {"Federated": "cognito-identity.amazonaws.com"},
            None,
            ("provider", "cognito-identity.amazonaws.com", "none"),
            [],
        ),
        (
            {"AWS": "AIDAEXAMPLEEXAMPLE"},
            None,
            ("unknown", "an identity that no longer exists", "none"),
            [],
        ),
    ],
)
def test_who_may_enter(principal, condition, expected, check):
    (entry,) = trust = read(policy(principal, condition))
    assert (entry["kind"], entry["who"], entry["limit"]) == expected
    assert found(trust) == check
    assert "private-marker" not in json.dumps(trust)


def test_statements_that_let_nobody_in_do_not_count():
    assert read(policy({"AWS": "*"}, action="sts:TagSession")) == []
    denied = policy({"AWS": "*"}, {"Null": {"sts:ExternalId": "true"}}, effect="Deny")
    (entry,) = trust = read(policy({"AWS": OTHER}), denied)
    assert entry["limit"] == "condition" and found(trust) == []  # The denial may narrow it.
    assert (
        read({"Effect": "Allow", "NotPrincipal": {"AWS": OTHER}, "Action": "sts:AssumeRole"})[0][
            "kind"
        ]
        == "anyone"
    )


def test_the_document_arrives_encoded():
    document = json.dumps({"Statement": policy({"AWS": OTHER})})
    assert entrances(quote(document), OWN)[0]["who"] == OTHER


@pytest.mark.parametrize(
    "document",
    [
        None,
        "bad-json",
        {},
        {"Statement": ["x"]},
        {"Statement": policy({})},
        {"Statement": policy(3)},
    ],
)
def test_a_trust_policy_that_cannot_be_read_is_not_a_pass(document):
    with pytest.raises(ValueError):
        entrances(document, OWN)


def test_severities_and_corrections():
    assert [rule.severity for rule in TRUST_RULES] == [
        Severity.HIGH,
        Severity.MEDIUM,
        Severity.MEDIUM,
    ]
    resource = role()
    resource.data["trust"] = read(policy({"AWS": [OTHER, "*"]}))
    for rule in (TRUST_RULES[0], TRUST_RULES[2]):
        (finding,) = rule.evaluate(resource)
        assert len(finding.evidence["trust"]) == 1  # Only the entrance it is about.
        fix = fix_for(finding)
        assert fix.steps and fix.careful and not fix.change
        assert fix.check[0].command() == "aws iam get-role --role-name worker"


def functions(serverless_context, environment):
    client = serverless_context.session.client("lambda")
    listed = client.get_paginator("list_functions").paginate.return_value
    listed[0]["Functions"][0]["Environment"] = environment
    return capture_snapshot(serverless_context, ["lambda"])


def test_names_of_variables_are_kept_and_values_never(serverless_context):
    variables = {"DB_PASSWORD": "private-marker", "TOKEN_URL": "x", "STAGE": "private-marker"}
    snapshot = functions(serverless_context, {"Variables": variables})
    data = snapshot.services["lambda"].resources[0].data
    assert data["secret_like_names"] == ["DB_PASSWORD"]
    assert "private-marker" not in json.dumps(snapshot.to_dict()) and "STAGE" not in str(data)
    (finding,) = [f for f in evaluate_snapshot(snapshot).findings if f.id == "AWSH-LAMBDA-004"]
    assert finding.severity is Severity.HIGH


def test_variables_that_aws_could_not_decrypt_are_an_open_question(serverless_context):
    error = {"Error": {"ErrorCode": "AccessDeniedException", "Message": "private-marker"}}
    snapshot = functions(serverless_context, error)
    collected = snapshot.services["lambda"]
    assert "secret_like_names" not in collected.resources[0].data
    assert "FunctionVariables" in {issue.operation for issue in collected.issues}
    assert "private-marker" not in json.dumps(snapshot.to_dict())
