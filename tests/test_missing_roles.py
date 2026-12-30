"""A function or project may outlive its role. A role that is gone grants nothing."""

from unittest.mock import Mock

from botocore.exceptions import ClientError
import pytest

from iam_answers import NO_POLICY
from awsherlock.aws.context import ScanContext
from awsherlock.collectors.lambda_service import collect_lambda
from awsherlock.collectors.pipeline_roles import RolePolicies
from test_s3 import aws_error

ACCOUNT = "123456789012"
ROLE = f"arn:aws:iam::{ACCOUNT}:role/service-role/gone"
FUNCTION = {
    "FunctionName": "old",
    "FunctionArn": f"arn:aws:lambda:us-east-1:{ACCOUNT}:function:old",
    "Role": ROLE,
    "PackageType": "Zip",
    "Runtime": "python3.13",
}


def context(code):
    pages = {
        "list_functions": [{"Functions": [FUNCTION]}],
        "list_function_url_configs": [{"FunctionUrlConfigs": []}],
    }

    def paginator(operation):
        if operation == "list_attached_role_policies":
            return Mock(paginate=Mock(side_effect=aws_error(code)))
        return Mock(paginate=Mock(return_value=pages[operation]))

    session = Mock()
    session.client.return_value.get_paginator.side_effect = paginator
    session.client.return_value.get_policy.side_effect = NO_POLICY
    return ScanContext(ACCOUNT, f"arn:aws:iam::{ACCOUNT}:root", "aws", None, "us-east-1", session)


def test_a_function_whose_role_is_gone_is_read_completely():
    result = collect_lambda(context("NoSuchEntity"))
    assert not result.issues
    assert result.resources[0].data["role_policies"] == []


def test_a_denied_role_stays_an_incomplete_reading():
    result = collect_lambda(context("AccessDenied"))
    assert [issue.operation for issue in result.issues] == ["ListAttachedRolePolicies"]
    assert "role_policies" not in result.resources[0].data


def test_pipelines_treat_a_missing_role_the_same_way():
    assert RolePolicies(context("NoSuchEntity")).read(ROLE) == []
    with pytest.raises(ClientError):
        RolePolicies(context("AccessDenied")).read(ROLE)
