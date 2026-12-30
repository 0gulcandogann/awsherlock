"""SARIF 2.1.0 for scans and workflow files; no raw evidence."""

from collections.abc import Iterable, Sequence
import json

from awsherlock import __version__
from awsherlock.catalog import check_catalog
from awsherlock.evaluation import Report
from awsherlock.models import Finding, Severity
from awsherlock.workflows.models import PIPELINES, WorkflowReport
from awsherlock.workflows.rules import CHECKS

SCHEMA_URI = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/schemas/sarif-schema-2.1.0.json"
LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}


def _rule(identifier: str, title: str) -> dict:
    return {"id": identifier, "name": title, "shortDescription": {"text": title}}


def _aws_rules() -> list[dict]:
    return [_rule(identifier, title) for identifier, _, title in check_catalog()]


def _aws_results(findings: Iterable[Finding]) -> list[dict]:
    """AWS resources are not files, so they have a name in place of a line."""
    results = []
    for finding in findings:
        resource = finding.resource_arn or finding.resource_id
        qualified = f"{finding.account_id}/{finding.region or 'global'}/{resource}"
        results.append(
            {
                "ruleId": finding.id,
                "level": LEVEL[finding.severity],
                "message": {"text": f"{finding.title}. {finding.description}"},
                "locations": [
                    {
                        "logicalLocations": [
                            {
                                "name": finding.resource_id,
                                "fullyQualifiedName": qualified,
                                "kind": "resource",
                            }
                        ]
                    }
                ],
                "properties": {
                    "awsherlockSeverity": finding.severity.value,
                    "accountId": finding.account_id,
                    "service": finding.service,
                    "region": finding.region,
                },
            }
        )
    return results


def render_sarif(report: Report) -> str:
    """Keep incomplete coverage alongside findings."""
    return _document(
        _aws_rules(),
        _aws_results(report.findings),
        {
            "coverage": report.coverage,
            "incomplete": report.incomplete,
            "scope": "Configuration risk indicators; effective access is not determined.",
        },
    )


def render_workflow_sarif(report: WorkflowReport, aws: Sequence[Report] = ()) -> str:
    """Findings in workflow files with their line, so GitHub can show them in the code."""
    rules = [_rule(check.identifier, check.title) for check in CHECKS]
    results = [
        {
            "ruleId": finding.check.identifier,
            "level": LEVEL[finding.severity],
            "message": {
                "text": f"{finding.check.title}. {finding.detail} {finding.check.remediation}"
            },
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": finding.path, "uriBaseId": "%SRCROOT%"},
                        "region": {"startLine": finding.line},
                    }
                }
            ],
            "properties": {
                "awsherlockSeverity": finding.severity.value,
                "job": finding.job,
                "outsiderEntry": finding.outsider_entry,
            },
        }
        for finding in report.findings
    ]
    found = [finding for entry in aws for finding in entry.findings if finding.service in PIPELINES]
    return _document(
        rules + (_aws_rules() if aws else []),
        results + _aws_results(found),
        {
            "files": report.files,
            "notRead": [issue.to_dict() for issue in report.issues],
            "incomplete": report.incomplete or any(entry.incomplete for entry in aws),
            "scope": "Workflow files as they are written; branch protection and approvals are unknown.",
        },
    )


def _document(rules: list[dict], results: list[dict], properties: dict) -> str:
    document = {
        "$schema": SCHEMA_URI,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "AWSherlock",
                        "version": __version__,
                        "informationUri": "https://github.com/0gulcandogann/awsherlock",
                        "rules": rules,
                    }
                },
                "results": results,
                "properties": properties,
            }
        ],
    }
    return json.dumps(document, indent=2, ensure_ascii=False, allow_nan=False) + "\n"
