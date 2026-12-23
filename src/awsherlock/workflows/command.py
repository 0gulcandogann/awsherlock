"""Terminal and JSON output of `awsherlock cicd`."""

from collections.abc import Sequence
import json
from pathlib import Path

from botocore.exceptions import BotoCoreError
import typer

from awsherlock.agent.command import open_session
from awsherlock.agent.session import AgentError, AgentSession, Scan
from awsherlock.aws.session import SessionError
from awsherlock.branding import terminal_text
from awsherlock.leads import investigation_leads
from awsherlock.models import Severity
from awsherlock.terminal import CYAN, GREEN, ORANGE, RED, YELLOW, message
from awsherlock.workflows.links import is_lead, link_roles, reached_roles, report_to_dict
from awsherlock.workflows.models import WorkflowReport
from awsherlock.workflows.reader import WorkflowError
from awsherlock.workflows.rules import scan_repository

AWS_SERVICES = ["iam", "codebuild", "codepipeline"]
_PIPELINE_SERVICES = {"codebuild", "codepipeline"}
_COLORS = {
    Severity.CRITICAL: RED,
    Severity.HIGH: RED,
    Severity.MEDIUM: YELLOW,
    Severity.LOW: CYAN,
    Severity.INFO: CYAN,
}


def _aws_findings(scans: Sequence[Scan]) -> list:
    return [
        finding
        for scan in scans
        for finding in scan.report.findings
        if finding.service in _PIPELINE_SERVICES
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


def _show(report: WorkflowReport, scans: Sequence[Scan], gaps: list[str]) -> None:
    links = link_roles(report, scans)
    message(f"{len(report.files)} workflow files read in {terminal_text(report.root)}", style=GREEN)
    for finding in report.findings:
        message(
            f"\n{finding.severity.value:<8} {finding.check.title}", style=_COLORS[finding.severity]
        )
        message(
            f"         {terminal_text(finding.path)}:{finding.line}   {finding.check.identifier}"
        )
        message(f"         {terminal_text(finding.detail)}")
        for link in reached_roles(finding, links) if finding.outsider_entry else ():
            lead = is_lead(finding, [link])
            message(f"         {terminal_text(link.describe())}", style=RED if lead else CYAN)
    for finding in _aws_findings(scans):
        message(f"\n{finding.severity.value:<8} {finding.title}", style=_COLORS[finding.severity])
        message(f"         {terminal_text(finding.resource_id)}   {finding.id}")
    if not report.findings and not _aws_findings(scans):
        message("No findings. This does not mean the pipelines are secure.")
    if links:
        message("\nAWS roles these workflows use", style=ORANGE)
        for link in links:
            message(
                f"  {terminal_text(link.use.path)} ({terminal_text(link.use.job)}) {terminal_text(link.describe())}"
            )
    for issue in report.issues:
        message(f"\nNot read: {terminal_text(issue.path)}. {issue.message}", style=YELLOW)
    if gaps:
        message("\nNot fully checked:", style=YELLOW)
        for gap in gaps:
            message(f"  {terminal_text(gap)}", style=YELLOW)
    message(
        "\nBranch protection, environment approvals, job conditions and repository visibility "
        "are not in these files and were not checked.",
        style=CYAN,
    )


def run_cicd(
    folder: Path,
    *,
    profile: str | None = None,
    regions: Sequence[str] | None = None,
    expect_account: str | None = None,
    output: str = "console",
    fail_on: str | None = None,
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
            message(f"Scanning {', '.join(AWS_SERVICES)} ...", style=CYAN, err=True)
            scans = session.run_scan(AWS_SERVICES)
    except (WorkflowError, AgentError, SessionError) as error:
        message(f"Error: {terminal_text(str(error))}", style=RED, err=True)
        return 1
    except BotoCoreError:
        message("Error: Could not read the AWS profile configuration.", style=RED, err=True)
        return 1
    except OSError:
        message("Error: Could not read that folder.", style=RED, err=True)
        return 1
    if output == "json":
        typer.echo(json.dumps(_document(report, scans), indent=2, sort_keys=True))
    else:
        _show(report, scans, session.gaps() if session is not None else [])
    severities = [finding.severity for finding in report.findings]
    severities += [finding.severity for finding in _aws_findings(scans)]
    order = list(Severity)
    if fail_on is not None and any(
        order.index(severity) <= order.index(Severity(fail_on.upper())) for severity in severities
    ):
        return 3
    return 1 if report.incomplete or any(scan.report.incomplete for scan in scans) else 0
