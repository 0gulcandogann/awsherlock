"""A wildcard that AWS requires below one named resource is not a wide policy."""

import pytest

from awsherlock.models import Resource
from awsherlock.rules.iam import IAM_RULES

LOGS = "arn:aws:logs:eu-west-1:123456789012:log-group"
TABLE = "arn:aws:dynamodb:eu-west-1:123456789012:table"
SECRET = "arn:aws:secretsmanager:eu-west-1:123456789012:secret"


def findings(resource, actions=("s3:GetObject",), not_resources=False):
    statement = {
        "effect": "Allow",
        "conditional": False,
        "actions": list(actions),
        "not_actions": False,
        "resources": [resource],
        "not_resources": not_resources,
    }
    role = Resource(
        service="iam",
        resource_type="role",
        account_id="123456789012",
        region=None,
        resource_id="role",
        resource_arn="arn:aws:iam::123456789012:role/role",
        data={"statements": [statement]},
    )
    rules = [rule for rule in IAM_RULES if getattr(rule, "number", None) in (2, 3)]
    assert len(rules) == 2
    return {finding.id for rule in rules for finding in rule.evaluate(role)}


@pytest.mark.parametrize(
    "resource",
    [
        "arn:aws:s3:::one-bucket",
        "arn:aws:s3:::one-bucket/*",
        "arn:aws-cn:s3:::one-bucket/reports/*",
        f"{LOGS}:/aws/lambda/one:*",
        f"{LOGS}:/aws/lambda/one:log-stream:*",
        f"{TABLE}/orders/index/*",
        f"{TABLE}/orders/stream/*",
        f"{SECRET}:db-password-??????",
    ],
)
def test_wildcard_inside_one_named_resource_is_not_reported(resource):
    assert findings(resource) == set()


@pytest.mark.parametrize(
    "resource",
    [
        "*",
        "arn:aws:s3:::*",
        "arn:aws:s3:::*/*",
        "arn:aws:s3:::one-*/*",
        "arn:aws:s3:::${aws:username}/*",
        "arn:*:s3:::one-bucket/*",
        f"{LOGS}:*",
        f"{LOGS}:/aws/lambda/*",
        f"{LOGS}:/aws/lambda/*:*",
        "arn:aws:logs:*:123456789012:log-group:one:*",
        "arn:aws:logs:eu-west-1:*:log-group:one:*",
        f"{TABLE}/*",
        f"{TABLE}/*/index/*",
        f"{TABLE}/orders*",
        f"{SECRET}:*",
        f"{SECRET}:db-*",
        "arn:aws:iam::123456789012:role/*",
        "arn:aws:lambda:eu-west-1:123456789012:function:one:*",
    ],
)
def test_wider_wildcards_are_still_reported(resource):
    assert findings(resource) == {"AWSH-IAM-003"}


def test_actions_and_not_resource_are_unchanged():
    bucket = "arn:aws:s3:::one-bucket/*"
    assert findings(bucket, actions=["s3:*"]) == {"AWSH-IAM-002"}
    assert findings(bucket, not_resources=True) == {"AWSH-IAM-003"}
