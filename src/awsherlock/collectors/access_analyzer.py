"""IAM Access Analyzer: whether one looks for access from outside in this region."""

from awsherlock.aws.context import ScanContext
from awsherlock.collectors.common import (
    CollectionIssue,
    CollectionResult,
    collect_fact,
    items,
    text_field,
)
from awsherlock.models import Resource

# The other types look at unused and internal access.
_EXTERNAL = {"ACCOUNT", "ORGANIZATION"}


def collect_access_analyzer(context: ScanContext) -> CollectionResult:
    if context.region is None:
        issue = CollectionIssue(None, "Region", "Configure an AWS region for Access Analyzer")
        return CollectionResult(issues=[issue])
    summary = Resource(
        service="accessanalyzer",
        resource_type="regional-summary",
        account_id=context.account_id,
        region=context.region,
        resource_id=f"accessanalyzer:{context.region}",
        resource_arn=None,
    )
    result = CollectionResult([summary])

    def present() -> bool:
        client = context.client("accessanalyzer", region_name=context.region)
        states = [
            (text_field(entry.get("type")), text_field(entry.get("status")))
            for page in client.get_paginator("list_analyzers").paginate()
            for entry in items(page, "analyzers")
        ]
        return any(kind in _EXTERNAL and status == "ACTIVE" for kind, status in states)

    collect_fact(result, summary, "external_analyzer", "ListAnalyzers", present)
    return result
