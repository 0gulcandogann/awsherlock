"""EFS file systems: whether what they store is encrypted. Files are never read."""

from collections.abc import Iterator
from typing import Any

from awsherlock.aws.context import ScanContext
from awsherlock.collectors.ec2 import name_fact
from awsherlock.collectors.common import (
    AWS_ERRORS,
    CollectionIssue,
    CollectionResult,
    InvalidResponse,
    collect_fact,
    error_message,
    items,
    read_region,
    text_field,
)
from awsherlock.models import Resource

_LIST = "DescribeFileSystems"


def collect_efs(context: ScanContext) -> CollectionResult:
    def listed(client: Any) -> Iterator[Any]:
        for page in client.get_paginator("describe_file_systems").paginate():
            yield from items(page, "FileSystems")

    def read(client: Any, entry: Any) -> CollectionResult:
        result, name = CollectionResult(), None

        def encrypted() -> bool:
            if type(entry.get("Encrypted")) is not bool:
                raise InvalidResponse()
            return entry["Encrypted"]

        try:
            if not isinstance(entry, dict):
                raise InvalidResponse()
            name = text_field(entry.get("FileSystemId"))
            if entry.get("LifeCycleState") in {"deleting", "deleted"}:
                return result
            system = Resource(
                service="efs",
                resource_type="file-system",
                account_id=context.account_id,
                region=context.region,
                resource_id=name,
                resource_arn=text_field(entry.get("FileSystemArn")),
                data=name_fact(entry),
            )
        except AWS_ERRORS as error:
            result.issues.append(CollectionIssue(name, _LIST, error_message(error)))
            return result
        result.resources.append(system)
        collect_fact(result, system, "encrypted", _LIST, encrypted)
        return result

    return read_region(context, "efs", "Amazon EFS", _LIST, listed, read)
