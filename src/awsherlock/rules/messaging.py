"""Checks for SQS queues, SNS topics and API Gateway."""

from awsherlock.models import Severity
from awsherlock.rules.fact_rule import FactRule, broad_statements

_SQS = "https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/"
_SNS = "https://docs.aws.amazon.com/sns/latest/dg/sns-security-best-practices.html"
_API = "https://docs.aws.amazon.com/apigateway/latest/developerguide/"
_SHOWN = 20  # Routes named in the evidence.

SQS_RULES = (
    FactRule(
        "sqs",
        "queue",
        "SQS",
        1,
        Severity.HIGH,
        "policy",
        "Queue policy allows everybody",
        "A statement without a condition allows any AWS account to use this queue.",
        "Other people may read, delete or send messages, whatever the statement allows.",
        "Name the accounts or roles, or add a condition such as aws:SourceArn.",
        _SQS + "sqs-security-best-practices.html",
        broad_statements,
    ),
    FactRule(
        "sqs",
        "queue",
        "SQS",
        2,
        Severity.MEDIUM,
        "encrypted",
        "Messages in the queue are not encrypted",
        "Neither SSE-SQS nor SSE-KMS is on for this queue.",
        "Messages are stored without encryption at rest.",
        "Turn on SSE-SQS, which costs nothing, or use a KMS key.",
        _SQS + "sqs-server-side-encryption.html",
        lambda value: {"encrypted": False} if value is False else None,
    ),
    FactRule(
        "sqs",
        "queue",
        "SQS",
        3,
        Severity.MEDIUM,
        "open_services",
        "Queue policy lets a service in for anybody",
        "Every customer of AWS can make a service act for them. Without a condition about the "
        "source, this policy does not ask for whom it acts here.",
        "Somebody else could send messages into the queue, for example from their own bucket.",
        "Name the source in the statement: aws:SourceArn, or aws:SourceAccount with your account.",
        "https://docs.aws.amazon.com/IAM/latest/UserGuide/confused-deputy.html",
        lambda value: value,
    ),
)

SNS_RULES = (
    FactRule(
        "sns",
        "topic",
        "SNS",
        1,
        Severity.HIGH,
        "policy",
        "Topic policy allows everybody",
        "A statement without a condition allows any AWS account to use this topic.",
        "Other people may send messages to your subscribers, or subscribe and read along.",
        "Name the accounts or services, or add a condition such as aws:SourceAccount.",
        _SNS,
        broad_statements,
    ),
    FactRule(
        "sns",
        "topic",
        "SNS",
        2,
        Severity.MEDIUM,
        "open_services",
        "Topic policy lets a service in for anybody",
        "Every customer of AWS can make a service act for them. Without a condition about the "
        "source, this policy does not ask for whom it acts here.",
        "Somebody else could publish to the topic, for example from their own bucket.",
        "Name the source in the statement: aws:SourceArn, or aws:SourceAccount with your account.",
        "https://docs.aws.amazon.com/IAM/latest/UserGuide/confused-deputy.html",
        lambda value: value,
    ),
)

APIGATEWAY_RULES = (
    FactRule(
        "apigateway",
        "api",
        "APIGW",
        1,
        Severity.MEDIUM,
        "open_routes",
        "API routes answer without authorization",
        "These routes have neither an authorizer nor an API key. Private APIs and APIs with a "
        "resource policy are left out.",
        "Anybody can call them. What stands behind a route may still ask for a sign-in.",
        "Add an authorizer to every route that is not meant for everybody.",
        _API + "apigateway-control-access-to-api.html",
        lambda value: value[:_SHOWN],
    ),
    FactRule(
        "apigateway",
        "api",
        "APIGW",
        2,
        Severity.LOW,
        "unlogged_stages",
        "API stage keeps no access log",
        "Requests to these stages are not written to an access log.",
        "Nobody can see later who called the API.",
        "Send access logs of the stage to CloudWatch Logs or Firehose.",
        _API + "set-up-logging.html",
        lambda value: value,
    ),
)
