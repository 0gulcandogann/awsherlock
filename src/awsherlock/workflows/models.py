"""Results of reading workflow files. A file has no AWS account, so these are not Findings."""

from dataclasses import asdict, dataclass, field

from awsherlock.models import Severity

PIPELINES = frozenset({"codebuild", "codepipeline"})  # Findings of these belong to pipelines too.


@dataclass(frozen=True)
class WorkflowCheck:
    identifier: str
    severity: Severity
    title: str
    risk: str
    remediation: str
    reference: str


@dataclass(frozen=True)
class WorkflowFinding:
    check: WorkflowCheck
    path: str
    line: int
    job: str | None
    detail: str
    severity: Severity
    # True when somebody outside the project may start this with the workflow's own rights.
    outsider_entry: bool = False

    def to_dict(self) -> dict:
        return {
            "check_id": self.check.identifier,
            "severity": self.severity.value,
            "title": self.check.title,
            "path": self.path,
            "line": self.line,
            "job": self.job,
            "detail": self.detail,
            "outsider_entry": self.outsider_entry,
            "risk": self.check.risk,
            "remediation": self.check.remediation,
            "reference": self.check.reference,
        }


@dataclass(frozen=True)
class RoleUse:
    """A job that signs in to AWS with a role. The ARN is None when the file hides it."""

    path: str
    line: int
    job: str
    role_arn: str | None

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass(frozen=True)
class WorkflowIssue:
    path: str
    message: str

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class WorkflowReport:
    root: str
    files: list[str] = field(default_factory=list)
    findings: list[WorkflowFinding] = field(default_factory=list)
    roles: list[RoleUse] = field(default_factory=list)
    issues: list[WorkflowIssue] = field(default_factory=list)

    @property
    def incomplete(self) -> bool:
        return bool(self.issues)
