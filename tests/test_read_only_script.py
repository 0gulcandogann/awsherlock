"""The lock for live runs. It must hold even if the program had a mistake."""

import importlib.util
import json
from pathlib import Path

import boto3
from botocore.client import BaseClient
import botocore.session
import pytest

spec = importlib.util.spec_from_file_location(
    "read_only", Path(__file__).resolve().parents[1] / "scripts/read_only.py"
)
read_only = importlib.util.module_from_spec(spec)
spec.loader.exec_module(read_only)

SERVICES = (
    "iam s3 s3control ec2 lambda secretsmanager cloudtrail kms rds guardduty dynamodb bedrock "
    "bedrock-agent codebuild codepipeline cloudwatch autoscaling accessanalyzer sts"
).split()


@pytest.fixture
def lines(monkeypatch):
    found, sent = [], []
    monkeypatch.setattr(
        BaseClient, "_make_api_call", lambda client, operation, parameters: sent.append(operation)
    )
    read_only.lock(found.append)
    return found, sent


def test_a_writing_request_is_stopped_and_noted(lines):
    found, sent = lines
    client = boto3.client("ec2", "eu-west-1", aws_access_key_id="a", aws_secret_access_key="b")
    client.describe_instances()
    with pytest.raises(read_only.NotReading):
        client.terminate_instances(InstanceIds=["i-0123"])
    assert sent == ["DescribeInstances"]
    assert [json.loads(line) for line in found] == [
        ["ec2", "DescribeInstances", "eu-west-1", "ok"],
        ["ec2", "TerminateInstances", "eu-west-1", "NotReading"],
    ]
    assert "i-0123" not in "".join(found)


def test_no_operation_that_changes_something_may_leave():
    """AWS marks requests by method for some services; the names must agree with that."""
    session = botocore.session.get_session()
    words = (
        "Create",
        "Delete",
        "Put",
        "Update",
        "Attach",
        "Run",
        "Start",
        "Stop",
        "Assume",
        "Send",
    )
    for name in SERVICES:
        for operation in session.get_service_model(name).operation_names:
            if operation.startswith(words):
                assert not read_only.may_leave(operation), (name, operation)


@pytest.mark.parametrize("operation", ["GetSecretValue", "BatchGetSecretValue", "GetObject"])
def test_contents_stay_unread(operation):
    assert not read_only.may_leave(operation)
