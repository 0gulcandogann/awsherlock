"""Secrets Manager metadata only; GetSecretValue is never called."""

from typing import Any

from awsherlock.aws.context import ScanContext
from awsherlock.collectors.common import (
    AWS_ERRORS,
    CollectionIssue,
    CollectionResult,
    InvalidResponse,
    Once,
    collect_fact,
    error_message,
    items,
    side_by_side,
    text_field,
)
from awsherlock.models import Resource
from awsherlock.resource_policy import statements


def _read_kms_key(context: ScanContext, key: str) -> dict:
    response = context.client("kms", region_name=context.region).describe_key(KeyId=key)
    metadata = response.get("KeyMetadata") if isinstance(response, dict) else None
    if not isinstance(metadata, dict):
        raise InvalidResponse()
    state = text_field(metadata.get("KeyState"))
    return {"manager": text_field(metadata.get("KeyManager")), "state": state}


def _read_secret(context: ScanContext, client: Any, keys: Once, secret: Any) -> CollectionResult:
    result = CollectionResult()
    name = None
    try:
        if not isinstance(secret, dict):
            raise InvalidResponse()
        name, arn = text_field(secret.get("Name")), text_field(secret.get("ARN"))
        resource = Resource(
            service="secretsmanager",
            resource_type="secret",
            account_id=context.account_id,
            region=context.region,
            resource_id=name,
            resource_arn=arn,
        )
        result.resources.append(resource)

        def rotation():
            value = secret.get("RotationEnabled", False)
            if type(value) is not bool:
                raise InvalidResponse()
            return value

        collect_fact(result, resource, "rotation", "RotationMetadata", rotation)

        def policy():
            response = client.get_resource_policy(SecretId=arn)
            if not isinstance(response, dict):
                raise InvalidResponse()
            return statements(response.get("ResourcePolicy"))

        collect_fact(result, resource, "policy", "GetResourcePolicy", policy)

        def encryption():
            key = secret.get("KmsKeyId")
            if key is None:
                return {
                    "manager": "AWS",
                    "state": "Enabled",
                }  # aws/secretsmanager default.
            key = text_field(key)
            return dict(keys.get(key, lambda: _read_kms_key(context, key)))

        collect_fact(result, resource, "encryption", "DescribeKey", encryption)
    except AWS_ERRORS as error:
        result.issues.append(CollectionIssue(name, "SecretMetadata", error_message(error)))
    return result


def collect_secrets(context: ScanContext) -> CollectionResult:
    if context.region is None:
        issue = CollectionIssue(None, "Region", "Configure an AWS region for Secrets Manager")
        return CollectionResult(issues=[issue])
    client, secrets, failed, keys = None, [], [], Once()
    try:
        client = context.client("secretsmanager", region_name=context.region)
        for page in client.get_paginator("list_secrets").paginate():
            secrets += items(page, "SecretList")
    except AWS_ERRORS as error:
        failed.append(CollectionIssue(None, "ListSecrets", error_message(error)))
    result = side_by_side(lambda secret: _read_secret(context, client, keys, secret), secrets)
    result.issues += failed
    return result
