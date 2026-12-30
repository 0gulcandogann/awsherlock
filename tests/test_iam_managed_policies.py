"""AWS sends every old version of its own policies in the large list, so they are read one by one."""

from datetime import datetime, timezone
from unittest.mock import Mock

import pytest

from awsherlock.aws.context import ScanContext
from awsherlock.collectors.iam import collect_iam
from iam_answers import ACCOUNT_SUMMARY, PASSWORD_POLICY, TRUST
from test_iam import aws_error

NOW = datetime(2026, 12, 26, tzinfo=timezone.utc)
NAMES = ("AdministratorAccess", "ReadOnlyAccess")
ALLOW = {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}


def policy(name, **more):
    arn = f"arn:aws:iam::aws:policy/{name}"
    return {"PolicyName": name, "Arn": arn, "DefaultVersionId": "v2"} | more


def version(number, document=ALLOW):
    return {"VersionId": f"v{number}", "IsDefaultVersion": number == 2, "Document": document}


class Client:
    """IAM with one role and two managed policies of AWS."""

    def __init__(self, refused=()):
        self.refused, self.asked = set(refused), []

    def get_paginator(self, operation):
        return Mock(paginate=lambda **asked: self.pages(operation, asked))

    def pages(self, operation, asked):
        self.asked.append((operation, asked))
        if operation == "list_policies":
            self.maybe("ListPolicies")
            assert asked == {"Scope": "AWS", "OnlyAttached": True}
            return [{"Policies": [policy(NAMES[0])]}, {"Policies": [policy(NAMES[1])]}]
        if asked["Filter"] == ["AWSManagedPolicy"]:
            self.maybe("LargeList")
            old = version(1, {"Statement": []})
            versions = [old, version(2)]
            return [{"Policies": [policy(name, PolicyVersionList=versions)]} for name in NAMES]
        assert "AWSManagedPolicy" not in asked["Filter"]
        role = {
            "RoleName": "web",
            "Arn": "arn:aws:iam::123456789012:role/web",
            "AssumeRolePolicyDocument": TRUST,
        }
        return [{"RoleDetailList": [role | {"AttachedManagedPolicies": [], "RolePolicyList": []}]}]

    def get_policy_version(self, PolicyArn, VersionId):
        self.asked.append(("get_policy_version", PolicyArn))
        self.maybe(PolicyArn.rpartition("/")[2])
        assert VersionId == "v2"
        return {"PolicyVersion": version(2)}

    def maybe(self, name):
        if name in self.refused:
            raise aws_error("AccessDenied")

    def get_account_summary(self):
        return ACCOUNT_SUMMARY

    def get_account_password_policy(self):
        return PASSWORD_POLICY


def collect(client):
    session = Mock()
    session.client.return_value = client
    return collect_iam(ScanContext("123456789012", "arn", "aws", None, None, session), now=NOW)


def policies(result):
    return [entry for entry in result.resources if entry.resource_type == "policy"]


def test_only_the_current_version_is_asked_for():
    client = Client()
    result = collect(client)
    assert [entry.resource_id for entry in policies(result)] == list(NAMES) and not result.issues
    assert all(entry.data["statements"] for entry in policies(result))
    assert not any(asked == {"Filter": ["AWSManagedPolicy"]} for _, asked in client.asked)


@pytest.mark.parametrize("refused", [["ListPolicies"], ["ReadOnlyAccess"], list(NAMES)])
def test_without_the_new_permissions_the_result_is_the_same(refused):
    client = Client(refused)
    result, usual = collect(client), collect(Client())
    assert not result.issues and len(result.resources) == len(usual.resources)

    def known(entries):
        return sorted((entry.resource_arn, repr(entry.data)) for entry in entries)

    assert known(policies(result)) == known(policies(usual))
    assert ("get_account_authorization_details", {"Filter": ["AWSManagedPolicy"]}) in client.asked


def test_if_neither_way_is_allowed_that_is_said_once():
    result = collect(Client(["ListPolicies", "LargeList"]))
    assert [(issue.operation, issue.message) for issue in result.issues] == [
        ("GetAccountAuthorizationDetails", "AccessDenied")
    ]
    assert not policies(result) and any(e.resource_type == "role" for e in result.resources)
