"""SQS queues and SNS topics: who may use them, and whether messages are encrypted."""

from collections.abc import Iterator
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
    read_region,
    text_field,
)
from awsherlock.models import Resource
from awsherlock.resource_policy import open_services, statements

_QUEUE = ["QueueArn", "Policy", "KmsMasterKeyId", "SqsManagedSseEnabled"]


def _read(
    context: ScanContext, service: str, kind: str, name: str, operation: str, ask: Any, arn_key: str
) -> tuple[CollectionResult, Resource | None, dict]:
    """One queue or topic. AWS gives its settings as a map of texts."""
    result = CollectionResult()
    try:
        response = ask()
        attributes = response.get("Attributes") if isinstance(response, dict) else None
        if not isinstance(attributes, dict):
            raise InvalidResponse()
        resource = Resource(
            service=service,
            resource_type=kind,
            account_id=context.account_id,
            region=context.region,
            resource_id=name,
            resource_arn=text_field(attributes.get(arn_key)),
        )
    except AWS_ERRORS as error:
        result.issues.append(CollectionIssue(name, operation, error_message(error)))
        return result, None, {}
    result.resources.append(resource)
    policy = attributes.get("Policy") or None
    collect_fact(result, resource, "policy", operation, lambda: statements(policy))
    collect_fact(result, resource, "open_services", operation, lambda: open_services(policy))
    return result, resource, attributes


def collect_sqs(context: ScanContext) -> CollectionResult:
    def listed(client: Any) -> Iterator[str]:
        # Without a page size SQS stops after 1,000 queues and does not say so.
        pages = client.get_paginator("list_queues").paginate(PaginationConfig={"PageSize": 1000})
        for page in pages:
            if not isinstance(page, dict):
                raise InvalidResponse()
            yield from map(text_field, items({"QueueUrls": page.get("QueueUrls", [])}, "QueueUrls"))

    def read(client: Any, url: str) -> CollectionResult:
        result, queue, attributes = _read(
            context,
            "sqs",
            "queue",
            url.rsplit("/", 1)[-1],
            "GetQueueAttributes",
            lambda: client.get_queue_attributes(QueueUrl=url, AttributeNames=_QUEUE),
            "QueueArn",
        )
        if queue is not None:
            queue.data["encrypted"] = (
                bool(attributes.get("KmsMasterKeyId"))
                or attributes.get("SqsManagedSseEnabled") == "true"
            )
        return result

    return read_region(context, "sqs", "Amazon SQS", "ListQueues", listed, read)


def collect_sns(context: ScanContext) -> CollectionResult:
    def listed(client: Any) -> Iterator[str]:
        for page in client.get_paginator("list_topics").paginate():
            for topic in items(page, "Topics"):
                yield text_field(topic.get("TopicArn") if isinstance(topic, dict) else None)

    def read(client: Any, arn: str) -> CollectionResult:
        return _read(
            context,
            "sns",
            "topic",
            arn.rsplit(":", 1)[-1],
            "GetTopicAttributes",
            lambda: client.get_topic_attributes(TopicArn=arn),
            "TopicArn",
        )[0]

    return read_region(context, "sns", "Amazon SNS", "ListTopics", listed, read)
