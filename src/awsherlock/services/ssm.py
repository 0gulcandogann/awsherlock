"""Documents of Systems Manager that every AWS account can read. Their content is not read."""

from collections.abc import Iterator
from typing import Any

from awsherlock.aws.context import ScanContext
from awsherlock.collectors.common import (
    CollectionResult,
    InvalidResponse,
    collect_fact,
    items,
    read_region,
    text_field,
)
from awsherlock.models import Resource, Severity
from awsherlock.services.spec import Check, Fact, Read, Service

_OWN = [{"Key": "Owner", "Values": ["Self"]}]


def collect(context: ScanContext) -> CollectionResult:
    def listed(client: Any) -> Iterator[str]:
        for page in client.get_paginator("list_documents").paginate(Filters=_OWN):
            for entry in items(page, "DocumentIdentifiers"):
                yield text_field(entry.get("Name") if isinstance(entry, dict) else None)

    def read(client: Any, name: str) -> CollectionResult:
        arn = f"arn:{context.partition}:ssm:{context.region}:{context.account_id}:document/{name}"
        document = Resource(
            service="ssm",
            resource_type="document",
            account_id=context.account_id,
            region=context.region,
            resource_id=name,
            resource_arn=arn,
        )
        result = CollectionResult([document])

        def public() -> bool:
            response = client.describe_document_permission(Name=name, PermissionType="Share")
            accounts = response.get("AccountIds", []) if isinstance(response, dict) else None
            if not isinstance(accounts, list):
                raise InvalidResponse()
            return "all" in accounts  # With "all" there is nobody else, so one page is enough.

        collect_fact(result, document, "public", "DescribeDocumentPermission", public)
        return result

    return read_region(context, "ssm", "Systems Manager", "ListDocuments", listed, read)


SSM = Service(
    identifier="ssm",
    scope="Opt-in regional documents of your own in Systems Manager: whether every AWS account can "
    "read them. Their content, automations and parameters are not read.",
    collector=collect,
    facts={
        "document": {
            "public": Fact(bool, "DescribeDocumentPermission", "Who may read a document"),
        }
    },
    reads={
        "ListDocuments": Read(("ssm:ListDocuments",), "Some or all documents"),
        "DescribeDocumentPermission": Read(("ssm:DescribeDocumentPermission",)),
    },
    checks=(
        Check(
            "ssm",
            "document",
            "SSM",
            1,
            Severity.HIGH,
            "public",
            "Systems Manager document is public",
            "The document is shared with all AWS accounts.",
            "Everybody can read its commands, and with them names, addresses and maybe passwords.",
            "Share it with the accounts that need it only.",
            "https://docs.aws.amazon.com/systems-manager/latest/userguide/documents-ssm-sharing.html",
            lambda value: {"public": True} if value else None,
            steps=(
                "Read the document as a stranger would. Replace every secret that is in it.",
                "Stop sharing it with everybody: aws ssm modify-document-permission --name NAME "
                "--permission-type Share --account-ids-to-remove all",
                "Share it with single accounts where that is needed, then block public sharing in "
                "the preferences of Documents.",
            ),
            careful="Accounts that use it today can no longer run it.",
            look=("ssm", "DescribeDocument", "Name"),
            from_outside=True,
        ),
    ),
)
