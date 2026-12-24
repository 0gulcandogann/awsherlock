"""Read DynamoDB table PITR configuration without reading table data."""

import re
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
)
from awsherlock.models import Resource


def _pitr_enabled(response: object) -> bool:
    if not isinstance(response, dict):
        raise InvalidResponse()
    backups = response.get("ContinuousBackupsDescription")
    if not isinstance(backups, dict) or backups.get("ContinuousBackupsStatus") != "ENABLED":
        raise InvalidResponse()
    recovery = backups.get("PointInTimeRecoveryDescription")
    if not isinstance(recovery, dict):
        raise InvalidResponse()
    status = recovery.get("PointInTimeRecoveryStatus")
    if status not in {"ENABLED", "DISABLED"}:
        raise InvalidResponse()
    return status == "ENABLED"


def _read_table(context: ScanContext, client: Any, name: str) -> CollectionResult:
    resource = Resource(
        service="dynamodb",
        resource_type="table",
        account_id=context.account_id,
        region=context.region,
        resource_id=f"table:{name}",
        resource_arn=(
            f"arn:{context.partition}:dynamodb:{context.region}:{context.account_id}:table/{name}"
        ),
    )
    result = CollectionResult([resource])
    collect_fact(
        result,
        resource,
        "pitr_enabled",
        "DescribeContinuousBackups",
        lambda: _pitr_enabled(client.describe_continuous_backups(TableName=name)),
    )
    return result


def collect_dynamodb(context: ScanContext) -> CollectionResult:
    if context.region is None:
        issue = CollectionIssue(None, "Region", "Configure an AWS region for DynamoDB")
        return CollectionResult(issues=[issue])
    client, failed = None, []
    seen: dict[str, None] = {}
    try:
        client = context.client("dynamodb", region_name=context.region)
        for page in client.get_paginator("list_tables").paginate():
            for name in items(page, "TableNames"):
                valid = isinstance(name, str) and re.fullmatch(r"[A-Za-z0-9_.-]{3,255}", name)
                if not valid or name in seen:
                    known = f"table:{name}" if valid else None
                    failed.append(CollectionIssue(known, "ListTables", "Invalid AWS response"))
                else:
                    seen[name] = None
    except AWS_ERRORS as error:
        failed.append(CollectionIssue(None, "ListTables", error_message(error)))
    result = side_by_side(lambda name: _read_table(context, client, name), seen)
    result.issues += failed
    return result
