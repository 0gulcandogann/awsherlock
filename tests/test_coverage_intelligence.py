"""Offline Coverage Intelligence stays evidence-derived and conservative."""

from datetime import datetime, timezone
import json

import pytest

from awsherlock.collectors.common import CollectionIssue, CollectionResult
from awsherlock.coverage_intelligence import coverage_issue_rows
from awsherlock.evaluation import evaluate_snapshot
from awsherlock.models import (
    ScanMetadata,
)
from awsherlock.snapshot import Snapshot

ACCOUNT = "123456789012"
REGION = "eu-central-1"
RUNTIME = "ExampleRuntime-abcdefghij"


def snapshot(*, service="s3", issues=(), resources=(), relationships=(), schema=2):
    return Snapshot(
        ScanMetadata(
            scan_id="coverage-scan",
            started_at=datetime(2026, 1, 2, 3, 4, 5, tzinfo=timezone.utc),
            account_id=ACCOUNT,
            region=REGION,
            version="0.5.0",
        ),
        {service: CollectionResult(list(resources), list(issues))},
        tuple(relationships),
        schema,
    )


def diagnostics(value):
    """What a model or the screen gets to see of the issues of a scan."""
    return [
        row
        for entry in evaluate_snapshot(value).coverage
        for row in coverage_issue_rows(
            entry["account_id"], REGION, entry["service"], entry["issues"]
        )
    ]


def limitations(document):
    return document


@pytest.mark.parametrize(
    ("message", "reason"),
    [
        ("AccessDenied", "ACCESS_DENIED"),
        ("AWS request throttled", "THROTTLED"),
        ("Invalid AWS response", "INVALID_RESPONSE"),
        ("AWS request timed out", "REQUEST_TIMEOUT"),
        ("AWS endpoint connection failed", "ENDPOINT_CONNECTION_FAILED"),
        ("AWS credentials expired or invalid", "CREDENTIALS_INVALID"),
        ("Event history page/time budget exhausted", "BUDGET_EXHAUSTED"),
        ("arbitrary private failure detail", "CAUSE_NOT_ESTABLISHED"),
    ],
)
def test_known_sanitized_reasons_are_bounded_and_unknown_text_is_not_exported(message, reason):
    value = snapshot(issues=[CollectionIssue(None, "ListBuckets", message)])
    document = diagnostics(value)
    item = limitations(document)[0]
    assert item["reason_code"] == reason
    assert message not in json.dumps(document) or message in {
        "AccessDenied",
        "AWS request throttled",
        "Invalid AWS response",
        "AWS request timed out",
        "AWS endpoint connection failed",
        "AWS credentials expired or invalid",
        "Event history page/time budget exhausted",
    }
    assert "discarded-private-detail" not in json.dumps(document)


@pytest.mark.parametrize(
    "message",
    [
        "AccessDenied: attacker-controlled text",
        "AccessDenied: SecretMarker123",
        "AccessDenied:",
        "AccessDeniedExtra",
        "AccessDenied!",
        "accessdenied",
        "ACCESSDENIED",
    ],
)
def test_access_denied_variants_do_not_establish_a_specific_cause(message):
    value = snapshot(issues=[CollectionIssue(None, "UnknownOperation", message)])
    document = diagnostics(value)
    item = limitations(document)[0]
    assert item["reason_code"] == "CAUSE_NOT_ESTABLISHED"
    assert item["operation"] is None
    assert message not in json.dumps(document)
    assert "SecretMarker123" not in json.dumps(document)


def test_unknown_operation_is_not_exported_as_validated_provenance():
    payload = "<svg onload=alert(1)>SecretMarker"
    value = snapshot(issues=[CollectionIssue("bucket", "GetSecretMarker", payload)])
    item = limitations(diagnostics(value))[0]
    assert item["operation"] is None
    assert item["reason_code"] == "CAUSE_NOT_ESTABLISHED"
    assert payload not in json.dumps(diagnostics(value))


@pytest.mark.parametrize(
    ("service", "operation"),
    [
        ("s3", "GetAccountPublicAccessBlock"),
        ("s3", "GetBucketLocation"),
        ("s3", "CreateRegionalClient"),
        ("secretsmanager", "SecretMetadata"),
        ("rds", "RDSClient"),
    ],
)
def test_known_collector_operations_retain_validated_provenance(service, operation):
    value = snapshot(
        service=service, issues=[CollectionIssue(None, operation, "Invalid AWS response")]
    )
    assert limitations(diagnostics(value))[0]["operation"] == operation


@pytest.mark.parametrize(
    ("operation", "expected"),
    [
        ("RequiredFact", "EVALUATION_INCOMPLETE"),
        ("RequiredCollection", "COLLECTION_INCOMPLETE"),
        ("CheckSelection", "SCOPE_NOT_RECORDED"),
        ("ResourceSelection", "SCOPE_NOT_RECORDED"),
    ],
)
def test_evaluation_and_scope_limitations_use_recorded_operations(operation, expected):
    value = snapshot(issues=[CollectionIssue(None, operation, "private detail")])
    item = limitations(diagnostics(value))[0]
    assert item["reason_code"] == expected and item["operation"] == operation
    assert item["issue_reference"]["source_field"] == "report.coverage.s3.issues"
    assert "private detail" not in json.dumps(diagnostics(value))


def test_unsupported_operation_claim_is_not_invented_from_ambiguous_issue():
    value = snapshot(
        issues=[CollectionIssue(None, "ListAgentRuntimeEndpoints", "Invalid AWS response")]
    )
    item = limitations(diagnostics(value))[0]
    assert item["reason_code"] == "INVALID_RESPONSE"
    assert item["reason_code"] != "UNSUPPORTED_OPERATION"


def test_agentcore_denied_reads_remain_incomplete_without_no_endpoint_claim():
    value = snapshot(
        service="iam",
        issues=[
            CollectionIssue(None, "ListAgentRuntimeEndpoints", "AccessDenied"),
            CollectionIssue(None, "GetAgentRuntime", "AWS request throttled"),
        ],
    )
    document = diagnostics(value)
    assert [item["reason_code"] for item in limitations(document)] == ["THROTTLED", "ACCESS_DENIED"]
    assert "no endpoint" not in json.dumps(document).lower()


def test_duplicate_reordered_issues_have_identical_json_and_keep_multiplicity():
    issues = [
        CollectionIssue(None, "GetAgentRuntime", "AWS request throttled"),
        CollectionIssue(None, "ListAgentRuntimeEndpoints", "AccessDenied"),
        CollectionIssue(None, "ListAgentRuntimeEndpoints", "AccessDenied"),
    ]
    first = json.dumps(diagnostics(snapshot(service="iam", issues=issues)))
    second = json.dumps(diagnostics(snapshot(service="iam", issues=reversed(issues))))
    assert first == second
    assert first.count('"reason_code": "ACCESS_DENIED"') == 2
