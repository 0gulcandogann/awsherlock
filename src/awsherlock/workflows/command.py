"""`awsherlock cicd` for CI: the findings in workflow files as JSON or SARIF."""

from collections.abc import Sequence
import json
from pathlib import Path

from botocore.exceptions import BotoCoreError
import typer

from awsherlock.agent.command import open_session
from awsherlock.agent.session import AgentError, AgentSession, Scan
from awsherlock.aws.session import SessionError
from awsherlock.leads import investigation_leads
from awsherlock.models import Severity
from awsherlock.sarif import render_workflow_sarif
from awsherlock.terminal import note, problem
from awsherlock.workflows.links import report_to_dict
from awsherlock.workflows.models import PIPELINES, WorkflowReport
from awsherlock.workflows.reader import WorkflowError
from awsherlock.workflows.rules import scan_repository

AWS_SERVICES = ["iam", "codebuild", "codepipeline"]


def _aws_findings(scans: Sequence[Scan]) -> list:
    return [
        finding
        for scan in scans
        for finding in scan.report.findings
        if finding.service in PIPELINES
    ]


def _document(report: WorkflowReport, scans: Sequence[Scan]) -> dict:
    document = report_to_dict(report, scans)
    document["aws"] = [
        {
            "account_id": scan.snapshot.metadata.account_id,
            "region": scan.snapshot.metadata.region,
            "findings": [finding.to_dict() for finding in _aws_findings([scan])],
            "leads": [
                lead["title"]
                for lead in investigation_leads(scan.snapshot, report=scan.report)["leads"]
                if lead["pattern_id"] == "PIPELINE-ENTRY-BROAD-ROLE"
            ],
            "incomplete": scan.report.incomplete,
        }
        for scan in scans
    ]
    return document


def run_cicd(
    folder: Path,
    *,
    profile: str | None = None,
    regions: Sequence[str] | None = None,
    expect_account: str | None = None,
    fail_on: str | None = None,
    output: str = "json",
) -> int:
    """Scan workflow files, and AWS too when a profile or region is given."""
    try:
        report = scan_repository(folder)
        session: AgentSession | None = None
        scans: list[Scan] = []
        if profile is not None or regions is not None:
            session = open_session(
                profile=profile,
                regions=regions,
                snapshot_path=None,
                expect_account=expect_account,
                max_scans=None,
            )
            note(f"Scanning {', '.join(AWS_SERVICES)} ...", err=True)
            scans = session.run_scan(AWS_SERVICES)
    except (WorkflowError, AgentError, SessionError) as error:
        problem(str(error))
        return 1
    except BotoCoreError:
        problem("Could not read the AWS profile configuration.")
        return 1
    except OSError:
        problem("Could not read that folder.")
        return 1
    if output == "sarif":
        typer.echo(render_workflow_sarif(report, [scan.report for scan in scans]), nl=False)
    else:
        typer.echo(json.dumps(_document(report, scans), indent=2, sort_keys=True))
    severities = [finding.severity for finding in report.findings]
    severities += [finding.severity for finding in _aws_findings(scans)]
    order = list(Severity)
    if fail_on is not None and any(
        order.index(severity) <= order.index(Severity(fail_on.upper())) for severity in severities
    ):
        return 3
    return 1 if report.incomplete or any(scan.report.incomplete for scan in scans) else 0
