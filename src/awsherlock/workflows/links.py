"""Join workflow jobs to the AWS roles they name, using scans that already exist."""

from collections.abc import Iterable
from dataclasses import dataclass

from awsherlock.agent.session import Scan
from awsherlock.leads import BROAD_IAM_CHECKS
from awsherlock.workflows.models import RoleUse, WorkflowFinding, WorkflowReport

UNKNOWN = "unknown"  # The file does not name the role.
NOT_SCANNED = "not scanned"
BROAD = "broad"
NO_SIGNAL = "no broad policy found"


@dataclass(frozen=True)
class RoleLink:
    use: RoleUse
    state: str
    checks: tuple[str, ...] = ()

    @property
    def role_name(self) -> str:
        return self.use.role_arn.rsplit("/", 1)[-1] if self.use.role_arn else "an unknown role"

    def describe(self) -> str:
        if self.state == UNKNOWN:
            return "signs in to an AWS role the file does not name"
        text = f"enters AWS role {self.role_name}"
        if self.state == BROAD:
            wide = (
                "AdministratorAccess" if "AWSH-IAM-001" in self.checks else "wildcard permissions"
            )
            return f"{text}, which has {wide}"
        if self.state == NOT_SCANNED:
            return f"{text}, which is not in an AWS scan yet"
        return f"{text}; no broad policy was found on it"

    def to_dict(self) -> dict:
        return {
            **self.use.to_dict(),
            "aws_state": self.state,
            "aws_checks": list(self.checks),
            "summary": self.describe(),
        }


def link_roles(report: WorkflowReport, scans: Iterable[Scan] = ()) -> list[RoleLink]:
    """A role ARN must match exactly. Nothing is guessed from names."""
    known: dict[str, set[str]] = {}
    for scan in scans:
        collection = scan.snapshot.services.get("iam")
        for resource in collection.resources if collection else ():
            if resource.resource_type == "role" and resource.resource_arn:
                known.setdefault(resource.resource_arn, set())
        for finding in scan.report.findings:
            if finding.id in BROAD_IAM_CHECKS and finding.resource_arn in known:
                known[finding.resource_arn].add(finding.id)
    links = []
    for use in report.roles:
        if use.role_arn is None:
            links.append(RoleLink(use, UNKNOWN))
        elif use.role_arn not in known:
            links.append(RoleLink(use, NOT_SCANNED))
        else:
            checks = tuple(sorted(known[use.role_arn]))
            links.append(RoleLink(use, BROAD if checks else NO_SIGNAL, checks))
    return links


def reached_roles(finding: WorkflowFinding, links: Iterable[RoleLink]) -> list[RoleLink]:
    """Roles the finding's own job signs in to."""
    return [
        link
        for link in links
        if link.use.path == finding.path and finding.job in (None, link.use.job)
    ]


def is_lead(finding: WorkflowFinding, links: Iterable[RoleLink]) -> bool:
    """An outsider may start the job, and its role is broad."""
    return finding.outsider_entry and any(
        link.state == BROAD for link in reached_roles(finding, links)
    )


def report_to_dict(report: WorkflowReport, scans: Iterable[Scan] = ()) -> dict:
    links = link_roles(report, scans)
    return {
        "schema_version": 1,
        "kind": "workflow-scan",
        "repository": report.root,
        "files": report.files,
        "findings": [
            {
                **finding.to_dict(),
                "reaches": [link.describe() for link in reached_roles(finding, links)],
                "lead": "PIPELINE-ENTRY-BROAD-ROLE" if is_lead(finding, links) else None,
            }
            for finding in report.findings
        ],
        "aws_roles": [link.to_dict() for link in links],
        "issues": [issue.to_dict() for issue in report.issues],
        "incomplete": report.incomplete,
        "not_evaluated": [
            "GitHub branch protection, environment approvals and repository visibility",
            "job conditions",
            "effective AWS permissions",
        ],
    }
