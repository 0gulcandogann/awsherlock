"""Lambda missing-fact explanations preserve coverage and offline safety."""

from awsherlock.reporting import render_html
import json
from unittest.mock import Mock

import pytest
from typer.testing import CliRunner

from awsherlock.cli import app
from awsherlock.collectors.common import CollectionIssue
from awsherlock.evaluation import evaluate_snapshot
from awsherlock.snapshot import capture_snapshot, read_snapshot, write_snapshot
from test_s3 import aws_error

FACT_OPERATIONS = (
    ("urls", "ListFunctionUrlConfigs", "AWSH-LAMBDA-001"),
    ("role_policies", "ListAttachedRolePolicies", "AWSH-LAMBDA-002"),
    ("runtime", "ManagedRuntime (images/unknown runtimes not scanned)", "AWSH-LAMBDA-003"),
    ("secret_like_names", "FunctionVariables", "AWSH-LAMBDA-004"),
    ("policy", "GetPolicy", "AWSH-LAMBDA-005"),
)


@pytest.mark.parametrize("fact,operation,check_id", FACT_OPERATIONS)
def test_matching_function_issue_names_only_check_and_fact(
    serverless_context, fact, operation, check_id
):
    snapshot = capture_snapshot(serverless_context, ["lambda"])
    snapshot.services["lambda"].resources[0].data.pop(fact)
    snapshot.services["lambda"].issues.append(
        CollectionIssue("test", operation, "AccessDenied: private-marker")
    )
    coverage = evaluate_snapshot(snapshot).coverage[0]
    required = [issue for issue in coverage["issues"] if issue["operation"] == "RequiredFact"]
    assert required == [
        {
            "resource_id": "test",
            "operation": "RequiredFact",
            "message": f"{check_id} requires {fact}; a related collection issue is recorded separately.",
        }
    ]
    assert "private-marker" not in required[0]["message"]
    assert coverage["status"] == "PARTIAL"
    assert coverage["evaluated"] == 5 and coverage["not_scanned"] == 1


@pytest.mark.parametrize("fact,operation,check_id", FACT_OPERATIONS)
def test_old_snapshot_does_not_blame_unrelated_issue(
    serverless_context, tmp_path, fact, operation, check_id
):
    snapshot = capture_snapshot(serverless_context, ["lambda"])
    snapshot.services["lambda"].resources[0].data.pop(fact)
    snapshot.services["lambda"].issues.extend(
        [
            CollectionIssue("different-function", operation, "AccessDenied"),
            CollectionIssue("test", "OtherRead", "AccessDenied"),
        ]
    )
    path = tmp_path / "old.json"
    write_snapshot(snapshot, path)
    required = [
        issue
        for issue in evaluate_snapshot(read_snapshot(path)).coverage[0]["issues"]
        if issue["operation"] == "RequiredFact"
    ]
    assert (
        required[0]["message"]
        == f"{check_id} requires {fact}; the fact is absent from this snapshot."
    )


def test_missing_only_and_selection_exclusions(serverless_context):
    snapshot = capture_snapshot(serverless_context, ["lambda"])
    snapshot.services["lambda"].resources[0].data.clear()
    coverage = evaluate_snapshot(snapshot).coverage[0]
    assert coverage["status"] == "NOT_SCANNED"
    assert coverage["evaluated"] == 0 and coverage["not_scanned"] == 5
    assert sum(issue["operation"] == "RequiredFact" for issue in coverage["issues"]) == 5
    selected = evaluate_snapshot(snapshot, selected_checks=["AWSH-LAMBDA-001"])
    assert (
        sum(issue["operation"] == "RequiredFact" for issue in selected.coverage[0]["issues"]) == 1
    )
    excluded = evaluate_snapshot(snapshot, selected_resources=["different-function"])
    assert not any(issue["operation"] == "RequiredFact" for issue in excluded.coverage[0]["issues"])
    assert excluded.coverage[0]["not_scanned"] == 6


def test_complete_function_preserves_secure_and_insecure_results(serverless_context):
    snapshot = capture_snapshot(serverless_context, ["lambda"])
    resource = snapshot.services["lambda"].resources[0]
    resource.data["urls"] = []
    resource.data["role_policies"] = []
    resource.data["secret_like_names"] = []
    resource.data["runtime"]["deprecated"] = False
    secure = evaluate_snapshot(snapshot)
    assert secure.coverage[0]["status"] == "COMPLETE"
    assert secure.coverage[0]["evaluated"] == 6 and not secure.findings
    resource.data["urls"] = [{"arn": resource.resource_arn, "auth": "NONE"}]
    insecure = evaluate_snapshot(snapshot)
    assert [finding.id for finding in insecure.findings] == ["AWSH-LAMBDA-001"]
    assert insecure.coverage[0]["status"] == "COMPLETE"
    assert not any(issue["operation"] == "RequiredFact" for issue in insecure.coverage[0]["issues"])


@pytest.mark.parametrize("fact,operation,check_id", FACT_OPERATIONS)
def test_actual_collector_issue_maps_to_required_fact(
    serverless_context, fact, operation, check_id
):
    client = serverless_context.session.client("lambda")
    if fact == "urls":
        original = client.get_paginator.side_effect

        def paginator(method):
            if method == "list_function_url_configs":
                raise aws_error("AccessDenied")
            return original(method)

        client.get_paginator.side_effect = paginator
    elif fact == "role_policies":
        serverless_context.session.client("iam").get_paginator.side_effect = aws_error(
            "AccessDenied"
        )
    elif fact == "policy":
        client.get_policy.side_effect = aws_error("AccessDeniedException")
    elif fact == "secret_like_names":
        listed = client.get_paginator("list_functions").paginate.return_value
        listed[0]["Functions"][0]["Environment"] = {"Error": {"ErrorCode": "AccessDenied"}}
    else:
        client.get_paginator("list_functions").paginate.return_value[0]["Functions"][0][
            "PackageType"
        ] = "Image"
    snapshot = capture_snapshot(serverless_context, ["lambda"])
    assert any(
        issue.operation == operation and issue.resource_id == "test"
        for issue in snapshot.services["lambda"].issues
    )
    coverage = evaluate_snapshot(snapshot).coverage[0]
    assert any(
        issue["operation"] == "RequiredFact"
        and issue["message"]
        == f"{check_id} requires {fact}; a related collection issue is recorded separately."
        for issue in coverage["issues"]
    )
    open_ = 2 if fact == "policy" else 1  # Two checks read the policy.
    assert coverage["status"] == "PARTIAL" and coverage["not_scanned"] == open_


def test_offline_json_console_html_explain_without_authenticating(
    serverless_context, monkeypatch, tmp_path
):
    snapshot = capture_snapshot(serverless_context, ["lambda"])
    snapshot.services["lambda"].resources[0].data.pop("role_policies")
    snapshot.services["lambda"].issues.append(
        CollectionIssue("test", "ListAttachedRolePolicies", "AccessDenied")
    )
    path = tmp_path / "facts.json"
    write_snapshot(snapshot, path)
    factory = Mock(side_effect=AssertionError("offline replay must not authenticate"))
    monkeypatch.setattr("awsherlock.cli.create_scan_context", factory)
    runner = CliRunner()
    result = runner.invoke(app, ["scan", str(path), "--output", "json"])
    assert result.exit_code == 1
    issues = json.loads(result.stdout)["coverage"][0]["issues"]
    assert any(
        issue["operation"] == "RequiredFact"
        and issue["message"]
        == "AWSH-LAMBDA-002 requires role_policies; a related collection issue is recorded separately."
        for issue in issues
    )
    assert "secret-marker" not in result.stdout
    html = render_html(evaluate_snapshot(read_snapshot(path)))
    assert "AWSH-LAMBDA-002 requires role_policies" in html
    assert "secret-marker" not in html
    factory.assert_not_called()
