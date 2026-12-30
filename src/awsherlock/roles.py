"""One role with everything that meets in it: who can enter, what it may do and what runs as it.

The scan, the workflow files and the measured load each know a part. Nothing here is new evidence.
"""

from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field

from awsherlock.agent.session import Scan
from awsherlock.escalation import (
    ADMINISTRATOR,
    NARROW,
    NEARLY_EVERYTHING,
    POSSIBLE_ADMINISTRATOR,
    WILDCARDS,
    escalation_paths,
    role_rights,
    sentence,
)
from awsherlock.leads import BROAD_IAM_CHECKS
from awsherlock.load.models import Measurement
from awsherlock.load.rules import evaluate
from awsherlock.services import SERVICES
from awsherlock.models import Finding, RelationshipType, Resource, Severity
from awsherlock.trust_facts import (
    ACCOUNT,
    ANYONE,
    CONDITION,
    EXTERNAL_ID,
    GITHUB,
    NONE,
    ORGANIZATION,
    OWN,
    PROVIDER,
    SERVICE,
)
from awsherlock.workflows.models import WorkflowReport

STRONG = frozenset({ADMINISTRATOR, NEARLY_EVERYTHING, POSSIBLE_ADMINISTRATOR})
RIGHTS = {
    ADMINISTRATOR: "It may do everything in the account.",
    NEARLY_EVERYTHING: "It may do nearly everything, except manage identities.",
    POSSIBLE_ADMINISTRATOR: "It could make itself an administrator.",
    WILDCARDS: "It has wildcards in its actions or resources.",
    NARROW: "No broad rights were found in its policies.",
}
_STRENGTH = {
    ADMINISTRATOR: 4,
    NEARLY_EVERYTHING: 3,
    POSSIBLE_ADMINISTRATOR: 3,
    WILDCARDS: 1,
    NARROW: 0,
}
# What a finding on a workload says about the way in.
_EXPOSED = {
    "AWSH-LAMBDA-001": "has a web address without a sign-in",
    "AWSH-LAMBDA-005": "can be called by every AWS account",
    "AWSH-EC2-005": "has a public address",
    "AWSH-ECS-003": "gives its tasks a public address",
    "AWSH-CB-001": "can be started by any pull request",
}
_KINDS = {
    ("lambda", "function"): "function",
    ("ec2", "instance"): "instance",
    ("ecs", "service"): "service",
    ("codebuild", "project"): "build",
    ("codepipeline", "pipeline"): "pipeline",
    ("bedrock", "agent"): "agent",
}
for _service in SERVICES:
    _KINDS |= {(_service.identifier, kind): word for kind, word in _service.kinds.items()}
    _EXPOSED |= {check.identifier: check.entrance for check in _service.checks if check.entrance}
_RUNS_ROLES = ("lambda", "ec2", "ecs", "codebuild")


@dataclass(frozen=True)
class Way:
    """Somebody or something that acts with the role. Open means that it begins outside."""

    text: str
    open: bool = False


@dataclass(frozen=True)
class RoleStory:
    role: Resource
    rights: str
    entrances: tuple[Way, ...] | None  # None: the scan does not know the trust policy.
    workloads: tuple[Way, ...]
    abilities: tuple[str, ...]
    load: tuple[str, ...]
    findings: tuple[tuple[Scan, Finding], ...]
    missing: tuple[str, ...] = field(default=())  # What was not looked at, and how to.

    @property
    def name(self) -> str:
        return self.role.resource_id

    @property
    def strong(self) -> bool:
        return self.rights in STRONG

    @property
    def open_ways(self) -> int:
        return sum(way.open for way in (*(self.entrances or ()), *self.workloads))

    @property
    def advice(self) -> str:
        """Where to begin, which depends on how many ways lead to how much."""
        one = self.open_ways == 1
        ways = "One way from outside leads" if one else f"{self.open_ways} ways from outside lead"
        if self.strong and self.open_ways:
            return f"{ways} to these rights. Narrow the rights first: that helps for every way in."
        if self.strong:
            return "No way from outside was found. Narrow the rights, so that a new one opens less."
        if self.open_ways:
            return f"{ways} here, but to limited rights. Close what nobody needs."
        if self.findings:
            return "No way from outside was found. What is left to look at are its findings."
        return "Nothing stands out in what was read."

    def to_dict(self) -> dict:
        def ways(found: tuple[Way, ...] | None) -> list[dict] | None:
            return None if found is None else [{"text": w.text, "open": w.open} for w in found]

        return {
            "role": self.name,
            "role_arn": self.role.resource_arn,
            "rights": RIGHTS[self.rights],
            "what_it_can_do": list(self.abilities),
            "who_can_enter": ways(self.entrances),
            "what_runs_as_it": ways(self.workloads),
            "load": list(self.load),
            "open_ways": self.open_ways,
            "advice": self.advice,
            "not_looked_at": list(self.missing),
            "findings": [
                {
                    "scan_id": scan.scan_id,
                    "index": scan.report.findings.index(finding),
                    "check_id": finding.id,
                    "severity": finding.severity.value,
                    "title": finding.title,
                    "resource_id": finding.resource_id,
                }
                for scan, finding in self.findings
            ],
        }


def _owner(names: Sequence[str]) -> str:
    owners = {name.partition(":")[2].partition("/")[0] for name in names}
    return ", ".join(sorted(owners))


def _entrance(entry: dict) -> Way:
    """A line of the trust policy in words."""
    kind, who, limit = entry["kind"], entry["who"], entry["limit"]
    if kind == SERVICE:
        return Way(f"AWS service {who.partition('.')[0]}")
    if kind == GITHUB:
        if limit == NONE:
            return Way("Any GitHub repository, also of other people", open=True)
        if limit == ORGANIZATION:
            return Way(f"Every GitHub repository of {_owner(entry['names'])}")
        named = ", ".join(entry["names"]) or "limited by a condition"
        return Way(f"GitHub Actions: {named}")
    if kind == PROVIDER:
        return Way(f"People or programs that sign in with {who}")
    how = {
        NONE: "",
        CONDITION: ", if a condition fits",
        EXTERNAL_ID: ", with an external ID",
        ORGANIZATION: ", from an AWS organization it names",
    }.get(limit, "")
    if kind == ANYONE:
        return Way(f"Anybody with an AWS account{how}", open=limit == NONE)
    name = who.rpartition("/")[2] if who.startswith("arn:") else ""
    if kind == OWN:
        return Way(f"{name or 'Whoever may assume roles'} in this account{how}")
    if kind == ACCOUNT:
        account = who.split(":")[4] if name else who
        lacks = ", without an external ID" if limit == NONE else how
        return Way(f"{f'{name} of account' if name else 'Account'} {account}{lacks}")
    return Way(f"{who[:1].upper()}{who[1:]}{how}")


def _workflow_ways(role_arn: str, report: WorkflowReport | None) -> list[Way]:
    ways = []
    for use in report.roles if report else ():
        if use.role_arn != role_arn:
            continue
        outsiders = any(
            finding.outsider_entry and finding.path == use.path and finding.job in (None, use.job)
            for finding in report.findings
        )
        file = use.path.rpartition("/")[2]
        text = f"Workflow {file}, job {use.job}"
        ways.append(Way(f"{text}, which outsiders can start" if outsiders else text, outsiders))
    return list(dict.fromkeys(ways))


def _missing(
    scans: Sequence[Scan], report: WorkflowReport | None, loads: Sequence[Measurement]
) -> tuple[str, ...]:
    scanned = {service for scan in scans for service in scan.snapshot.services}
    left = [service for service in _RUNS_ROLES if service not in scanned]
    return (
        *(
            (f"/scan iam,{','.join(_RUNS_ROLES)} for what runs in {', '.join(left)}",)
            if left
            else ()
        ),
        *(() if report else ("/cicd for workflow files that use the role",)),
        *(() if loads else ("/load for how busy it is",)),
    )


def _callers(scan: Scan) -> dict[str, list[tuple[str | None, str, bool]]]:
    """For the ARN of a function the agents and gateways that call it, and whether that is open."""
    found: dict[str, list[tuple[str | None, str, bool]]] = {}
    open_ones = {finding.resource_arn for finding in scan.report.findings if finding.id in _EXPOSED}
    names = {
        item.resource_arn: item.data["name"]
        for service in scan.snapshot.services.values()
        for item in service.resources
        if item.data.get("name")
    }
    for link in scan.snapshot.relationships:
        if link.relationship_type is not RelationshipType.INVOKES:
            continue
        source, target = link.source, link.target.resource_arn or ""
        kind = _KINDS.get((source.service, source.resource_type), source.service)
        name = names.get(source.resource_arn, source.resource_id)
        is_open = source.resource_arn in open_ones
        words = f"is a tool of the {kind} {name}"
        if is_open:
            words += ", which strangers can call"
        found.setdefault(target, []).append((source.resource_arn, words, is_open))
    return found


def role_stories(
    scans: Sequence[Scan],
    report: WorkflowReport | None = None,
    loads: Iterable[Measurement] = (),
) -> list[RoleStory]:
    """Every role of the scans, first those where open ways lead to strong rights."""
    loads = list(loads)
    missing = _missing(scans, report, loads)
    order = {severity: index for index, severity in enumerate(Severity)}
    busy: dict[str, list[str]] = {}
    for measurement in loads:
        for load in evaluate(measurement):
            if load.subject.arn:
                text = f"{load.subject.name}: {load.detail}"
                busy.setdefault(load.subject.arn, []).append(text)
    stories = {}
    for first in scans:  # IAM is the same in every region, so its first scan is enough.
        collection = first.snapshot.services.get("iam")
        rights = role_rights(first.snapshot) if collection else {}
        paths = escalation_paths(first.snapshot).found if collection else ()
        for role in collection.resources if collection else ():
            arn = role.resource_arn
            if role.resource_type != "role" or arn is None or arn in stories:
                continue
            if ":role/aws-service-role/" in arn:  # Only AWS can use or change them.
                continue
            attached = role.data.get("attached", [])
            about = {arn, *attached}
            workloads, used = [], []
            for scan in scans:
                names = {
                    item.resource_arn: item.data["name"]
                    for service in scan.snapshot.services.values()
                    for item in service.resources
                    if item.data.get("name")
                }
                callers = _callers(scan)
                for link in scan.snapshot.relationships:
                    source = link.source
                    if (
                        link.relationship_type is not RelationshipType.RUNS_AS
                        or link.target.resource_arn != arn
                    ):
                        continue
                    about.add(source.resource_arn)
                    used += busy.get(source.resource_arn or "", [])
                    exposed = [
                        _EXPOSED[finding.id]
                        for finding in scan.report.findings
                        if finding.id in _EXPOSED and finding.resource_arn == source.resource_arn
                    ]
                    kind = _KINDS.get((source.service, source.resource_type), source.service)
                    known = names.get(source.resource_arn)
                    name = f"{known} ({source.resource_id})" if known else source.resource_id
                    text = f"{kind.capitalize()} {name}, {source.region}"
                    called = callers.get(source.resource_arn or "", [])
                    about.update(caller for caller, _, _ in called)
                    said = [*exposed, *(words for _, words, _ in called)]
                    if said:
                        text += f": {' and '.join(said)}"
                    workloads.append(Way(text, bool(exposed) or any(way for *_, way in called)))
            abilities = [
                sentence(path).partition(" ")[2] for path in paths if path.identity is role
            ]
            if attached:
                policies = ", ".join(sorted(policy.rpartition("/")[2] for policy in attached))
                abilities.append(f"Attached: {policies}")
            related = {
                (finding.id, finding.resource_arn, finding.resource_id): (scan, finding)
                for scan in reversed(scans)
                for finding in scan.report.findings
                if finding.resource_arn in about
            }
            strength = rights.get(arn, NARROW)
            if strength == NARROW and any(
                finding.id in BROAD_IAM_CHECKS and finding.resource_arn in {arn, *attached}
                for _, finding in related.values()
            ):
                strength = WILDCARDS
            trust = role.data.get("trust")
            stories[arn] = RoleStory(
                role=role,
                rights=strength,
                entrances=(
                    None
                    if trust is None
                    else (*map(_entrance, trust), *_workflow_ways(arn, report))
                ),
                workloads=tuple(dict.fromkeys(workloads)),
                abilities=tuple(abilities),
                load=tuple(dict.fromkeys(used)),
                findings=tuple(
                    sorted(
                        related.values(),
                        key=lambda pair: (order[pair[1].severity], pair[1].id, pair[1].resource_id),
                    )
                ),
                missing=missing,
            )

    def weight(story: RoleStory) -> tuple:
        strength = _STRENGTH[story.rights]
        both = story.strong and story.open_ways > 0
        return not both, -strength, -story.open_ways, -len(story.workloads), story.name

    return sorted(stories.values(), key=weight)


def named(stories: Sequence[RoleStory], name: str) -> list[RoleStory]:
    """The role with this name or ARN, else every one that has the text in its name."""
    wanted = name.strip().lower()
    exact = [
        story
        for story in stories
        if wanted in (story.name.lower(), (story.role.resource_arn or "").lower())
    ]
    return exact or [story for story in stories if wanted in story.name.lower()]
