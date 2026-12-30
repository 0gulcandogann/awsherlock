"""Read-only tools the agent can call. Every result is JSON text."""

from collections import Counter
from collections.abc import Callable
from dataclasses import asdict
import json
from typing import Literal

from awsherlock.agent.session import (
    AgentError,
    AgentSession,
    Scan,
    coverage_gaps,
    coverage_rows,
)
from awsherlock.catalog import describe_check as check_details
from awsherlock.costs import COSTS
from awsherlock.evaluation import Report
from awsherlock.escalation import escalation_paths, to_dict
from awsherlock.fixes import fix_for
from awsherlock.investigation_engine import build_investigations
from awsherlock.leads import investigation_leads
from awsherlock.models import Severity

PAGE_SIZE = 50
SeverityName = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]


def _json(document: dict) -> str:
    return json.dumps(document, sort_keys=True, ensure_ascii=False, allow_nan=False)


def _page(rows: list, offset: int, name: str) -> dict:
    if offset < 0:
        raise AgentError("offset must be 0 or greater.")
    end = offset + PAGE_SIZE
    return {
        name: rows[offset:end],
        "total": len(rows),
        "next_offset": end if end < len(rows) else None,
    }


def _summary(scan: Scan) -> dict:
    severity = Counter(finding.severity for finding in scan.report.findings)
    return {
        "scan_id": scan.scan_id,
        "account_id": scan.snapshot.metadata.account_id,
        "region": scan.snapshot.metadata.region,
        "collected_at": scan.snapshot.metadata.started_at.isoformat(),
        "services": sorted(scan.snapshot.services),
        "findings": {level.value: severity[level] for level in Severity},
        "accepted_findings": len(scan.report.suppression_matches),
        "coverage": {row["service"]: row["status"] for row in scan.report.coverage},
        "incomplete": scan.report.incomplete,
    }


def _cost(check_id: str) -> str:
    """What AWS charges after the correction. An empty value would leave the model guessing."""
    return str(COSTS[check_id]) if check_id in COSTS else "no charge is known"


def _accepted(report: Report, index: int) -> dict:
    """Why the user lives with a finding. Who wrote that is nobody else's business."""
    entry = report.suppression_matches.get(index)
    if entry is None:
        return {}
    return {"accepted": {"reason": entry["reason"], "until": entry["expires_on"]}}


def scan_summaries(session: AgentSession) -> list[dict]:
    return [_summary(scan) for scan in session.scans.values()]


def build_tools(session: AgentSession) -> list[Callable[..., str]]:
    """Bind the tools to one session. Docstrings are the model's instructions."""

    def run_scan(
        services: list[str], regions: list[str] | None = None, refresh: bool = False
    ) -> str:
        """Scan AWS configuration, read-only, and return a summary per region.

        Request related services together. Leads that connect a workload to its role need
        iam in the same scan as lambda, ec2 or bedrock.

        Args:
            services: Any of iam, s3, ec2, lambda, secretsmanager, cloudtrail, kms, rds,
                guardduty, dynamodb, bedrock, codebuild, codepipeline, config, ecr, ecs,
                eks, sqs, sns, apigateway, efs,
                accessanalyzer.
            regions: Allowed regions to scan. Omit to scan every allowed region.
            refresh: Scan again even if this scope was scanned before. Use it when the
                configuration may have changed, for example after a fix.
        """
        scans = session.run_scan(services, regions, refresh=refresh)
        return _json({"scans": [_summary(scan) for scan in scans]})

    def list_findings(
        scan_id: str,
        severity: SeverityName | None = None,
        service: str | None = None,
        offset: int = 0,
    ) -> str:
        """List findings from a scan, up to 50 at a time.

        A finding with "accepted" is one the user knows and lives with until that day.
        "correction_cost" says what AWS charges once it is corrected.

        Args:
            scan_id: Scan ID, for example scan-1.
            severity: Only this severity.
            service: Only this service.
            offset: Start position; use next_offset from the previous page.
        """
        report = session.get(scan_id).report
        rows = [
            {
                "index": index,
                "check_id": finding.id,
                "severity": finding.severity.value,
                "title": finding.title,
                "service": finding.service,
                "region": finding.region,
                "resource_id": finding.resource_id,
            }
            | {"correction_cost": _cost(finding.id)}
            | _accepted(report, index)
            for index, finding in enumerate(report.findings)
            if severity in (None, finding.severity.value) and service in (None, finding.service)
        ]
        return _json(_page(rows, offset, "findings"))

    def get_finding(scan_id: str, index: int) -> str:
        """Get one finding with its evidence, risk, remediation, references and correction cost.

        Args:
            scan_id: Scan ID, for example scan-1.
            index: The index shown by list_findings.
        """
        findings = session.get(scan_id).report.findings
        if not findings:
            raise AgentError("This scan has no findings.")
        if not 0 <= index < len(findings):
            raise AgentError(f"index must be from 0 to {len(findings) - 1}.")
        finding = findings[index]
        return _json(finding.to_dict() | {"correction_cost": _cost(finding.id)})

    def get_fix(scan_id: str, index: int) -> str:
        """Get ready AWS CLI commands and Terraform that correct one finding.

        Give these commands unchanged and with their warning. Nothing here runs them.

        Args:
            scan_id: Scan ID, for example scan-1.
            index: The index shown by list_findings.
        """
        findings = session.get(scan_id).report.findings
        if not 0 <= index < len(findings):
            raise AgentError("No finding has that index. Use list_findings first.")
        fix = fix_for(findings[index])
        return _json(
            {
                "check_id": findings[index].id,
                "resource_id": findings[index].resource_id,
                "careful": fix.careful,
                "correction_cost": _cost(findings[index].id),
                "check_first": [call.command() for call in fix.check],
                "change": [call.command() for call in fix.change],
                "undo": [call.command() for call in fix.undo],
                "terraform": fix.terraform,
                "steps": list(fix.steps),
            }
        )

    def list_leads(scan_id: str, offset: int = 0) -> str:
        """List what to look at first: findings joined on one workload and its role.

        Leads are review priorities, not proven attacks.

        Args:
            scan_id: Scan ID, for example scan-1.
            offset: Start position; use next_offset from the previous page.
        """
        scan = session.get(scan_id)
        rows = [
            {name: lead[name] for name in ("lead_id", "pattern_id", "title", "priority")}
            | {
                "resources": [
                    f"{item['service']} {item['resource_type']} {item['resource_id']}"
                    for item in [*lead["subjects"], *lead["related_resources"]]
                ]
            }
            for lead in investigation_leads(scan.snapshot, report=scan.report)["leads"]
        ]
        return _json(_page(rows, offset, "leads"))

    def list_paths(scan_id: str) -> str:
        """List ways in which an IAM identity could make itself an administrator.

        Read from policies, not tried. Needs a scan of iam; add lambda and ec2 for their roles.
        Those in already_administrators have full rights today; they are not a way.

        Args:
            scan_id: Scan ID, for example scan-1.
        """
        document = to_dict(escalation_paths(session.get(scan_id).snapshot))
        document["total"] = len(document["paths"])
        document["paths"] = document["paths"][:PAGE_SIZE]
        return _json(document)

    def get_role(name: str | None = None) -> str:
        """Get who can enter a role, what it may do, what runs as it and how busy that is.

        Joins every scan of this session with the workflow files and the load if they are known.
        "open" marks a way that begins outside. Read from settings, not tried. Needs a scan of iam;
        add lambda, ec2, ecs and codebuild for what runs as the role.

        Args:
            name: The name or ARN of the role. Omit it to list the roles, the riskiest first.
        """
        from awsherlock.roles import named, role_stories

        report = session.workflows() if session.workflow_root is not None else None
        stories = role_stories(list(session.scans.values()), report, session.loads.values())
        if not stories:
            raise AgentError("No scan has roles yet. Scan iam first.")
        found = named(stories, name) if name else []
        if name and not found:
            raise AgentError("No role has that name. Call get_role without a name to list them.")
        if len(found) == 1:
            return _json(found[0].to_dict())
        rows = [
            {
                "role": story.name,
                "open_ways": story.open_ways,
                "workloads": len(story.workloads),
                "rights": story.rights,
            }
            for story in found or stories
        ]
        return _json({"roles": rows[:PAGE_SIZE], "total": len(rows)})

    def get_investigation(scan_id: str, lead_id: str) -> str:
        """Get what is observed, inferred and unknown for one lead, and what to do next.

        Args:
            scan_id: Scan ID, for example scan-1.
            lead_id: The full lead_id shown by list_leads.
        """
        scan = session.get(scan_id)
        result = build_investigations(scan.snapshot, report=scan.report)
        match = next((item for item in result.investigations if item.lead_id == lead_id), None)
        if match is None:
            raise AgentError("Unknown lead ID. Use a full lead_id from list_leads.")
        detail = match.to_dict()

        def conditions(name: str) -> list[dict]:
            return [
                {"text": item["text"], "assumptions": item["assumptions"]} for item in detail[name]
            ]

        return _json(
            {
                "lead_id": detail["lead_id"],
                "pattern_id": detail["pattern_id"],
                "title": detail["title"],
                "priority": detail["priority"],
                "priority_status": detail["priority_status"],
                "priority_reasons": [item["explanation"] for item in detail["priority_factors"]],
                "observed": conditions("observed"),
                "inferred": conditions("inferred"),
                "unknown": conditions("unknown"),
                "supporting_findings": [
                    item["reference"] for item in detail["supporting_findings"]
                ],
                "relationships": [item["reference"] for item in detail["supporting_relationships"]],
                "next_steps": [item["text"] for item in detail["recommended_actions"]],
                "coverage_gaps": len(detail["coverage_gaps"]),
            }
        )

    def get_coverage(scan_id: str) -> str:
        """Show what a scan could not check, why, and what to do. No finding does not mean secure.

        Args:
            scan_id: Scan ID, for example scan-1.
        """
        scan = session.get(scan_id)
        return _json(
            {
                "scan_id": scan_id,
                "gaps": [asdict(gap) for gap in coverage_gaps([scan])],
                "services": coverage_rows(scan),
            }
        )

    def describe_check(check_id: str) -> str:
        """Explain a check, its remediation and its limits. This is not a scan result.

        Args:
            check_id: Check ID, for example AWSH-S3-001.
        """
        details = check_details(check_id)
        if details is None:
            raise AgentError(f"Unknown check ID: {check_id}.")
        session.explained.add(details["Check"])
        return _json(details)

    def scan_workflows(offset: int = 0) -> str:
        """Check the repository's GitHub Actions files: who can start them, which AWS role they
        enter. Scan iam first to learn what the roles can do. Branch protection, approvals and
        repository visibility are unknown.

        Args:
            offset: Start position; use next_offset from the previous page.
        """
        from awsherlock.workflows.links import report_to_dict

        document = report_to_dict(session.workflows(), session.scans.values())
        return _json({**document, **_page(document["findings"], offset, "findings")})

    def measure_load(
        regions: list[str] | None = None, refresh: bool = False, offset: int = 0
    ) -> str:
        """Measure 14 days of load: growth, throttling, closeness to limits and scaling settings.

        Covers Lambda, DynamoDB, RDS, EC2 Auto Scaling and CodeBuild. Forecasts are estimates.
        security_findings names problems on the same resource when a scan of it exists.

        Args:
            regions: Allowed regions to measure. Omit for every allowed region.
            refresh: Measure again even if this region was measured before.
            offset: Start position; use next_offset from the previous page.
        """
        from awsherlock.load.rules import report_to_dict

        document = report_to_dict(
            session.measure_load(regions, refresh=refresh), session.scans.values()
        )
        return _json({**document, **_page(document["findings"], offset, "findings")})

    tools = [
        list_findings,
        get_finding,
        get_fix,
        list_leads,
        list_paths,
        get_role,
        get_investigation,
        get_coverage,
        describe_check,
    ]
    if session.workflow_root is not None:
        tools.append(scan_workflows)
    if session.can_scan or session.loads:
        tools.append(measure_load)
    return [run_scan, *tools] if session.can_scan else tools
