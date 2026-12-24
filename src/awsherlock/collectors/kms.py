"""KMS configuration reads; never retrieve or decrypt key material."""

from typing import Any

from awsherlock.aws.context import ScanContext
from awsherlock.collectors.common import (
    AWS_ERRORS,
    CollectionIssue,
    CollectionResult,
    InvalidResponse,
    collect_fact,
    error_message,
    items,
    side_by_side,
    text_field,
)
from awsherlock.models import Resource
from awsherlock.resource_policy import statements


def _read_key(context: ScanContext, client: Any, key: Any) -> CollectionResult:
    result = CollectionResult()
    key_id = None
    try:
        if not isinstance(key, dict):
            raise InvalidResponse()
        key_id = text_field(key.get("KeyId"))
        response = client.describe_key(KeyId=key_id)
        metadata = response.get("KeyMetadata") if isinstance(response, dict) else None
        if not isinstance(metadata, dict) or metadata.get("KeyManager") not in {
            "AWS",
            "CUSTOMER",
        }:
            raise InvalidResponse()
        arn = text_field(metadata.get("Arn"))
        resource = Resource(
            service="kms",
            resource_type="key",
            account_id=context.account_id,
            region=context.region,
            resource_id=key_id,
            resource_arn=arn,
        )
        result.resources.append(resource)
        if metadata["KeyManager"] == "AWS":
            resource.data["rotation"] = {"eligible": False, "reason": "AWS-managed key"}
            return result

        def rotation():
            spec = text_field(metadata.get("KeySpec"))
            origin = text_field(metadata.get("Origin"))
            state = text_field(metadata.get("KeyState"))
            usage = text_field(metadata.get("KeyUsage"))
            eligible = (
                spec == "SYMMETRIC_DEFAULT"
                and origin == "AWS_KMS"
                and state == "Enabled"
                and usage == "ENCRYPT_DECRYPT"
            )
            if not eligible:
                return {
                    "eligible": False,
                    "reason": "Key type/origin/state is outside automatic rotation scope",
                }
            response = client.get_key_rotation_status(KeyId=key_id)
            if (
                not isinstance(response, dict)
                or type(response.get("KeyRotationEnabled")) is not bool
            ):
                raise InvalidResponse()
            return {"eligible": True, "enabled": response["KeyRotationEnabled"]}

        collect_fact(result, resource, "rotation", "GetKeyRotationStatus", rotation)

        def policy():
            response = client.get_key_policy(KeyId=key_id, PolicyName="default")
            if not isinstance(response, dict) or not isinstance(response.get("Policy"), str):
                raise InvalidResponse()
            return statements(response["Policy"])

        collect_fact(result, resource, "policy", "GetKeyPolicy", policy)
    except AWS_ERRORS as error:
        result.issues.append(CollectionIssue(key_id, "DescribeKey", error_message(error)))
    return result


def collect_kms(context: ScanContext) -> CollectionResult:
    if context.region is None:
        issue = CollectionIssue(None, "Region", "Configure an AWS region for KMS")
        return CollectionResult(issues=[issue])
    client, keys, failed = None, {}, []
    try:
        client = context.client("kms", region_name=context.region)
        for page in client.get_paginator("list_keys").paginate():
            for key in items(page, "Keys"):
                key_id = key.get("KeyId") if isinstance(key, dict) else None
                # Each key once. One without a usable ID is kept, so that it is reported.
                keys.setdefault(key_id if isinstance(key_id, str) else object(), key)
    except AWS_ERRORS as error:
        failed.append(CollectionIssue(None, "ListKeys", error_message(error)))
    result = side_by_side(lambda key: _read_key(context, client, key), keys.values())
    result.issues += failed
    return result
