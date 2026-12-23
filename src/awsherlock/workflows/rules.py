"""Checks over parsed workflow files. Values are never copied into results."""

from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
import re

from awsherlock.models import Severity
from awsherlock.workflows.models import (
    RoleUse,
    WorkflowCheck,
    WorkflowFinding,
    WorkflowIssue,
    WorkflowReport,
)
from awsherlock.workflows.reader import Value, WorkflowError, read_workflow, workflow_files

_HARDENING = "https://docs.github.com/en/actions/reference/security/secure-use"

STATIC_KEYS = WorkflowCheck(
    "AWSH-GHA-001",
    Severity.HIGH,
    "Workflow signs in to AWS with long-lived access keys",
    "A leaked access key works from anywhere until somebody disables it.",
    "Let the job assume an IAM role through GitHub OIDC, then delete the access key.",
    "https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_create_for-idp_oidc.html",
)
UNTRUSTED_CHECKOUT = WorkflowCheck(
    "AWSH-GHA-002",
    Severity.HIGH,
    "Workflow runs a pull request's code with its own secrets",
    "Anyone who can open a pull request may run code with this workflow's secrets and AWS role. "
    "Job conditions and GitHub approval settings are not evaluated.",
    "Use pull_request instead, or do not check out the pull request's code in this workflow.",
    _HARDENING,
)
SCRIPT_INJECTION = WorkflowCheck(
    "AWSH-GHA-003",
    Severity.HIGH,
    "Text from outside goes straight into a script",
    "A crafted title, comment or branch name can become a command in this job.",
    "Pass the value through an environment variable and quote it in the script.",
    _HARDENING,
)
UNPINNED_ACTION = WorkflowCheck(
    "AWSH-GHA-004",
    Severity.MEDIUM,
    "Third-party action is not pinned to a commit",
    "The owner can change what a tag or branch points to, and the next run uses it.",
    "Pin the action to a full commit SHA.",
    _HARDENING,
)
WRITE_ALL = WorkflowCheck(
    "AWSH-GHA-005",
    Severity.MEDIUM,
    "Workflow token can write to everything",
    "A compromised step can change code, releases and settings the token reaches.",
    "List only the permissions each job needs.",
    _HARDENING,
)
CHECKS = (STATIC_KEYS, UNTRUSTED_CHECKOUT, SCRIPT_INJECTION, UNPINNED_ACTION, WRITE_ALL)

# These events run with the repository's secrets although an outsider can cause them.
_PRIVILEGED = {
    "pull_request_target",
    "workflow_run",
    "issues",
    "issue_comment",
    "discussion",
    "discussion_comment",
}
_FIRST_PARTY = {"actions", "github", "aws-actions"}
_EXPRESSION = re.compile(r"\$\{\{(.*?)\}\}", re.DOTALL)
_UNTRUSTED = re.compile(
    r"github\.head_ref"
    r"|github\.event\.(?:issue|discussion)\.(?:title|body)"
    r"|github\.event\.pull_request\.(?:title|body|head\.(?:ref|label)|head\.repo\.default_branch)"
    r"|github\.event\.(?:comment|review|review_comment)\.body"
    r"|github\.event\.pages\b.*?\.page_name"
    r"|github\.event\.(?:commits\b.*?|head_commit)\.(?:message|author\.(?:email|name))"
    r"|github\.event\.workflow_run\.(?:head_branch|head_commit\.(?:message|author\.\w+))",
    re.IGNORECASE,
)
_PULL_REQUEST_CODE = re.compile(
    r"github\.event\.pull_request\.head\.|github\.head_ref|refs/pull/"
    r"|github\.event\.pull_request\.number|github\.event\.workflow_run\.head_",
    re.IGNORECASE,
)
_FETCHES_PULL_REQUEST = re.compile(
    r"\bgh\s+pr\s+checkout\b|\bgit\b[^\n]*refs/pull/|\bpull/\S+/head"
)
_COMMIT = re.compile(r"[0-9a-f]{40}")
_ROLE = re.compile(r"arn:aws[a-z-]*:iam::[0-9]{12}:role/[^\s$]+")
_KEY_NAMES = {"aws-access-key-id", "aws-secret-access-key"}
_KEY_VARIABLES = {"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"}


@dataclass(frozen=True)
class _Step:
    job: str
    value: Value

    @property
    def action(self) -> str:
        uses = self.value.get("uses")
        return uses.text.strip() if uses else ""


def _triggers(workflow: Value) -> set[str]:
    events = workflow.get("on")
    if events is None:
        return set()
    if events.text:
        return {events.text}
    return {name for name, _ in events.items()} | {entry.text for entry in events.entries()}


def _jobs(workflow: Value) -> list[tuple[str, Value]]:
    jobs = workflow.get("jobs")
    return jobs.items() if jobs else []


def _steps(workflow: Value) -> Iterator[_Step]:
    for name, job in _jobs(workflow):
        steps = job.get("steps")
        for step in steps.entries() if steps else ():
            yield _Step(name, step)


def _stored_key(value: Value) -> bool:
    """A repository secret, a variable or a literal; not a value from an earlier step."""
    text = value.text.strip()
    return bool(text) and not re.search(r"\b(?:steps|needs|env|inputs)\.", text)


def scan_workflow(path: str, workflow: Value) -> tuple[list[WorkflowFinding], list[RoleUse]]:
    triggers = _triggers(workflow)
    privileged = sorted(triggers & _PRIVILEGED)
    findings: list[WorkflowFinding] = []

    def report(check, line, job, detail, *, severity=None, entry=False) -> None:
        findings.append(
            WorkflowFinding(check, path, line, job, detail, severity or check.severity, entry)
        )

    # 001: keys in env blocks at any level, or handed to the sign-in action.
    places = [(None, workflow.get("env"))]
    places += [(name, job.get("env")) for name, job in _jobs(workflow)]
    places += [(step.job, step.value.get("env")) for step in _steps(workflow)]
    named = [(job, env, _KEY_VARIABLES) for job, env in places if env]
    named += [
        (step.job, inputs, _KEY_NAMES)
        for step in _steps(workflow)
        if (inputs := step.value.get("with"))
    ]
    for job, block, names in named:
        stored = [value for name, value in block.items() if name in names and _stored_key(value)]
        if stored:
            report(STATIC_KEYS, stored[0].line, job, "Uses a stored AWS access key.")

    runs_outside_code = triggers & {"pull_request_target", "workflow_run"}
    for step in _steps(workflow):
        inputs, script = step.value.get("with"), step.value.get("run")
        # 002: privileged trigger plus the pull request's own code.
        if runs_outside_code:
            trigger = " and ".join(sorted(runs_outside_code))
            ref = inputs.get("ref") if inputs else None
            repository = inputs.get("repository") if inputs else None
            source = next(
                (
                    item
                    for item in (ref, repository)
                    if item and _PULL_REQUEST_CODE.search(item.text)
                ),
                None,
            )
            if step.action.lower().startswith("actions/checkout@") and source:
                report(
                    UNTRUSTED_CHECKOUT,
                    source.line,
                    step.job,
                    f"{trigger} checks out the pull request.",
                    entry=True,
                )
            elif script and _FETCHES_PULL_REQUEST.search(script.text):
                report(
                    UNTRUSTED_CHECKOUT,
                    script.line,
                    step.job,
                    f"{trigger} fetches the pull request.",
                    entry=True,
                )
        # 003: expressions are pasted into the script before the shell starts.
        if inputs and step.action.lower().startswith("actions/github-script@"):
            script = inputs.get("script")
        names = sorted(
            {
                match.group(0)
                for expression in _EXPRESSION.findall(script.text if script else "")
                if (match := _UNTRUSTED.search(expression))
            }
        )
        if names:
            report(
                SCRIPT_INJECTION,
                script.line,
                step.job,
                f"Uses {', '.join(names)}.",
                severity=Severity.HIGH if privileged else Severity.MEDIUM,
                entry=bool(privileged),
            )

    # 004: actions in steps and whole reusable workflows.
    used = [(step.job, step.value.get("uses")) for step in _steps(workflow)]
    used += [(name, job.get("uses")) for name, job in _jobs(workflow)]
    seen = set()
    for job, uses in used:
        action = uses.text.strip() if uses else ""
        if not action or action.startswith(("./", "docker://")) or action in seen:
            continue
        seen.add(action)
        name, _, version = action.partition("@")
        if name.split("/")[0].lower() not in _FIRST_PARTY and not _COMMIT.fullmatch(version):
            report(UNPINNED_ACTION, uses.line, job, f"{name} uses {version or 'no version'}.")

    # 005
    for job, block in [(None, workflow), *_jobs(workflow)]:
        permissions = block.get("permissions")
        if permissions and permissions.text == "write-all":
            report(WRITE_ALL, permissions.line, job, "permissions is write-all.")

    roles = []
    for step in _steps(workflow):
        inputs = step.value.get("with")
        role = inputs.get("role-to-assume") if inputs else None
        if role:
            arn = role.text.strip()
            roles.append(RoleUse(path, role.line, step.job, arn if _ROLE.fullmatch(arn) else None))
    return findings, roles


def scan_repository(folder: Path) -> WorkflowReport:
    """Read every workflow. A file that cannot be read is an issue, never a pass."""
    root = folder.resolve()
    report = WorkflowReport(root.name)
    for path in workflow_files(root):
        name = path.relative_to(root).as_posix()
        try:
            findings, roles = scan_workflow(name, read_workflow(path, root))
        except WorkflowError as error:
            report.issues.append(WorkflowIssue(name, str(error)))
            continue
        report.files.append(name)
        report.findings.extend(findings)
        report.roles.extend(roles)
    order = {severity: index for index, severity in enumerate(Severity)}
    report.findings.sort(
        key=lambda item: (order[item.severity], item.path, item.line, item.check.identifier)
    )
    return report
