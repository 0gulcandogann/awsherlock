"""Turn scan data into styled text. No Textual import; AWS text is never markup."""

from collections import Counter
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import datetime
from difflib import get_close_matches
import json
import re
from typing import Protocol

from rich.console import Console, ConsoleOptions, Group, RenderableType, RenderResult
from rich.padding import Padding
from rich.table import Table
from rich.text import Text

from awsherlock.agent.citations import Citations
from awsherlock.agent.goal import PAUSED, ROUNDS, Goal
from awsherlock.agent.plans import Model, Plan
from awsherlock.agent.session import Scan, coverage_gaps, coverage_rows
from awsherlock.branding import terminal_text
from awsherlock.compliance import BENCHMARK, LIMITS as BENCHMARK_LIMITS, Result, Status
from awsherlock.escalation import LIMITS, Path, sentence
from awsherlock.fixes import Call, Fix
from awsherlock.load.models import LoadFinding, Measurement
from awsherlock.load.rules import number as number_text, shown_trend, sparkline, trends
from awsherlock import cervus
from awsherlock.cervus import Entry
from awsherlock.models import Finding, Severity
from awsherlock.roles import RIGHTS, RoleStory, Way
from awsherlock import services as described
from awsherlock.scanner import SERVICES
from awsherlock.workflows.links import RoleLink, is_lead, reached_roles
from awsherlock.workflows.models import WorkflowFinding, WorkflowReport
from awsherlock.screen.cards import DOTS, Card, meter, stack
from awsherlock.screen.commands import DAILY, GROUPS
from awsherlock.screen.sessions import Session
from awsherlock.screen.timeline import ABSENT, GONE, OPEN, SEEN, UNCLEAR, Story
from awsherlock.screen.theme import ALERT, HAIRLINE, INK, MUTED, ORANGE, PURPLE

KEYS = (
    ("tab", "Complete a command, service, region, profile or file"),
    ("esc", "Close the menu, or stop what is running"),
    ("enter", "While something runs, the line waits for its turn"),
    ("↑ ↓", "Lines you typed before, also last time"),
    ("page up", "Scroll back; page down goes on"),
    ("ctrl+c", "Copy the marked text, clear the line, or leave"),
)
_ORDER = {severity: index for index, severity in enumerate(Severity)}
_STYLES = {
    Severity.CRITICAL: ALERT,
    Severity.HIGH: ALERT,
    Severity.MEDIUM: ORANGE,
    Severity.LOW: MUTED,
    Severity.INFO: MUTED,
}
PAGE = 20
_GAPS = 8  # Shown at once by /coverage, which explains each in several lines.
WIDE = 124  # From this width on, pages use columns.
_WAYS = 8  # A role can run a hundred functions.
_NOT_TRIED = (
    "● begins outside. This is read from settings and not tried: networks, conditions and "
    "approvals may still stop somebody."
)


@dataclass(frozen=True)
class FindingItem:
    scan: Scan
    finding: Finding
    accepted: dict | None = None  # Why a person lives with it, and until when.
    name: str | None = None  # What people call the resource, if its ID says nothing.

    @property
    def resource(self) -> str:
        known = self.finding.resource_id
        return f"{self.name} ({known})" if self.name and self.name != known else known


@dataclass(frozen=True)
class GroupItem:
    """Many findings of one check, which would fill the page with the same sentence."""

    items: tuple[FindingItem, ...]

    @property
    def finding(self) -> Finding:
        return self.items[0].finding


@dataclass(frozen=True)
class AcceptedItem:
    entry: dict
    item: FindingItem | None  # Without one it ran out, or the scan did not find it.


@dataclass(frozen=True)
class HistoryItem:
    story: Story
    item: FindingItem | None  # Only if the scan on the page has it.


@dataclass(frozen=True)
class LeadItem:
    scan: Scan
    lead: dict


@dataclass(frozen=True)
class WorkflowItem:
    finding: WorkflowFinding
    links: tuple[RoleLink, ...]


@dataclass(frozen=True)
class PathItem:
    path: Path


@dataclass(frozen=True)
class ProfileItem:
    name: str
    about: str


@dataclass(frozen=True)
class SignInItem:
    way: str  # "cervus", or "own" for the profiles of the AWS CLI.


@dataclass(frozen=True)
class RoleItem:
    story: RoleStory


@dataclass(frozen=True)
class PlanItem:
    plan: Plan
    model: Model | None


@dataclass(frozen=True)
class LoadItem:
    finding: LoadFinding
    links: tuple[tuple[str, str, str], ...]  # Security findings on the same resource.


def safe(value: object) -> str:
    return terminal_text(str(value))


def section(title: str, *body: RenderableType) -> Group:
    return Group(Text(title, style=f"bold {INK}"), Text(), *body)


def detail(kind: str, heading: str, *body: RenderableType) -> Group:
    """One opened item: what it is, its name, then everything about it."""
    return Group(Text(kind, style=MUTED), Text(heading, style=f"bold {INK}"), Text(), *body)


def label(severity: Severity) -> Text:
    """A colored dot and a word, so the color never carries the meaning alone."""
    strong = severity in (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM)
    word = (severity.value.lower(), f"bold {INK}" if strong else MUTED)
    return Text.assemble(("● ", _STYLES[severity]), word)


_SPINNER = "⣾⣽⣻⢿⡿⣟⣯⣷"
_BAR = 28
_METER = 12  # Columns of a severity line in the side cards.


class Working(Protocol):
    work: str
    now: str
    steps: list[str]
    progress: tuple[int, int] | None
    turn: int
    seconds: float


def activity(job: Working) -> Text:
    """Finished steps with a tick, then the current one with a spinner and the time so far."""
    text = Text()
    for step in job.steps[-6:]:
        text.append("✓ ", style=PURPLE)
        text.append(f"{step}\n", style=MUTED)
    text.append(f"{_SPINNER[job.turn % len(_SPINNER)]} ", style=f"bold {PURPLE}")
    text.append(job.work, style=f"bold {INK}")
    text.append(f"  {job.now}" if job.now else "", style=INK)
    text.append(f"  {job.seconds:.0f}s", style=MUTED)
    if not job.stopping:
        text.append("   esc", style=f"bold {INK}")
        text.append(" stops it", style=MUTED)
    if job.progress is not None:
        done, total = job.progress
        text.append("\n  ")
        text.append_text(meter(done / total if total else 0, _BAR, PURPLE))
        text.append(f"  {done} of {total}", style=MUTED)
    for line in job.queue:
        text.append("\n  then  ", style=MUTED)
        text.append(safe(line), style=INK)
    return text


def took(work: str, seconds: float) -> Text:
    past = {
        "Scanning": "Scanned",
        "Thinking": "Thought",
        "Measuring": "Measured",
        "Looking": "Looked",
    }
    word = past.get(work.partition(",")[0], "Worked")
    return Text(f"✓ {word} for {seconds:.0f}s", style=MUTED)


def name() -> Text:
    """The words for a terminal too narrow for the large ones."""
    return Text.assemble(("aws", f"bold {ORANGE}"), ("herlock", f"bold {PURPLE}"))


def edition(version: str, newer: str | None) -> Text:
    """The version in the corner, and the way to a newer one."""
    line = Text(justify="right")
    if newer is not None:
        line.append(f"{newer} is available  ", style=INK)
        line.append("/update", style=f"bold {PURPLE}")
        line.append("    ")
    return line.append(version, style=MUTED)


def ago(seconds: float) -> str:
    """How long ago, as exact as somebody wants to know it."""
    for size, unit in ((86_400, "day"), (3600, "hour"), (60, "minute")):
        if seconds >= size:
            return f"{count(int(seconds // size), unit)} ago"
    return "just now"


def session_line(session: Session, now: float) -> str:
    """One earlier session in the menu: what it was about, when and where."""
    title = safe(session.title)
    title = title if len(title) <= 40 else f"{title[:39].rstrip()}…"
    where = session.snapshot_name or session.profile or "default profile"
    return f"{title:<40}  {ago(max(0.0, now - session.saved)):<14}  {where}"


def keep_view() -> RenderableType:
    """Asked once after the first scan, before anything about an account is written."""
    return section(
        "Keep your sessions on this computer?",
        Text(
            "Then awsherlock --resume goes on where you stopped, as in other AI tools. A session has "
            "account IDs, resource names, your questions and the answers. Each scan also leaves a note "
            "for /history. Secret values are never collected. Everything stays in your home folder, and /keep off deletes it.",
            style=INK,
        ),
        Text("\nType yes or no.", style=f"bold {INK}"),
    )


def keys(*, home: bool, more: bool = False, last: float | None = None) -> Text:
    """Short hints below the prompt: the key is bright, what it does is quiet."""
    third = ("/help", "every command") if last is None else ("/resume", f"session, {ago(last)}")
    hints = (
        (("/demo", "an example account"), ("/scan", "your own"), third)
        if home
        else (("/", "commands"), ("tab", "complete"), ("↑", "history"), ("ctrl+c", "leave"))
    )
    if more:
        hints = (("page down", "more below"), *hints[:3])
    line = Text()
    for key, meaning in hints:
        line.append(key, style=f"bold {INK}")
        line.append(f" {meaning}    ", style=MUTED)
    return line


def side(
    scope: list[str],
    model: str | None,
    scans: list[Scan],
    items: list[FindingItem],
    leads: int,
    accepted: int = 0,
    goal: Goal | None = None,
) -> RenderableType:
    """The cards beside the conversation: where you are and what is known so far."""
    where = [Text(part, style=INK, overflow="ellipsis", no_wrap=True) for part in scope]
    cards = [Card("Account", *where)]
    if model is not None:
        cards.append(Card("Model", *(Text(part.strip(), style=INK) for part in model.split(","))))
    if goal is not None:
        what = safe(goal.text)
        what = what if len(what) <= 80 else f"{what[:79].rstrip()}…"
        cards.append(Card("Goal", Text(what, style=INK), Text(goal_state(goal), style=MUTED)))
    if not scans:
        return stack(*cards, Card("Findings", Text("no scan yet", style=MUTED)))
    counts = Counter(item.finding.severity for item in items)
    most = max(counts.values(), default=0)
    lines = []
    for severity in Severity:
        number = counts[severity]
        if not number and severity in (Severity.CRITICAL, Severity.INFO):
            continue
        lines.append(
            Text.assemble(
                (f"{severity.value.lower():<10}", INK if number else MUTED),
                meter(number / most if number else 0, _METER, _STYLES[severity]),
                (f"{number:>4}", f"bold {INK}" if number else MUTED),
            )
        )
    if leads:
        lines.append(Text.assemble(f"\n{leads} to look at first  ", ("/leads", f"bold {PURPLE}")))
    if accepted:
        before = "" if leads else "\n"
        lines.append(Text.assemble(f"{before}{accepted} accepted  ", ("/accept", f"bold {PURPLE}")))
    cards.append(Card("Findings", *lines))
    rows = [row for scan in scans for row in coverage_rows(scan)]
    partial = sorted({row["service"] for row in rows if row["status"] != "COMPLETE"})
    checked = len({row["service"] for row in rows}) - len(partial)
    known = [Text(f"{checked + len(partial)} of {len(SERVICES)} services", style=INK)]
    known += [Text(f"{safe(service)} only partly", style=ALERT) for service in partial]
    return stack(*cards, Card("Checked", *known))


class Wide:
    """Two layouts of the same content; the space decides which one is drawn."""

    def __init__(self, narrow: RenderableType, wide: RenderableType) -> None:
        self.narrow, self.wide = narrow, wide

    def __rich_console__(self, console: Console, options: ConsoleOptions) -> RenderResult:
        yield self.wide if options.max_width >= WIDE else self.narrow


def split(left: list[RenderableType], right: list[RenderableType]) -> Wide:
    """Details below each other, or side by side when there is room."""
    if not right:
        return Wide(Group(*left), Group(*left))
    first = right[0]
    top = Text(first.plain.lstrip("\n"), style=first.style) if isinstance(first, Text) else first
    page = Table.grid(expand=True, padding=(0, 8, 0, 0))
    page.add_column(ratio=1)
    page.add_column(ratio=1)
    page.add_row(Group(*left), Group(top, *right[1:]))
    return Wide(Group(*left, *right), page)


def listing(*columns: str) -> Table:
    """A one-line-per-item table for wide screens.

    The finding and its resource stay close together; what is left goes before the rest.
    """
    table = Table.grid(padding=(0, 3, 0, 0), expand=True)
    table.add_column(justify="right", style=MUTED, width=3)
    table.add_column(width=10)
    table.add_column(max_width=92, overflow="fold")
    table.add_column(max_width=48, overflow="fold")
    table.add_column(ratio=1)
    for _ in columns[2:]:
        table.add_column(no_wrap=True)
    names = [Text(name, style=MUTED) for name in columns]
    table.add_row("", "", *names[:2], "", *names[2:])
    return table


def facts(rows: list[tuple[str, str]]) -> Table:
    table = Table.grid(padding=(0, 3, 0, 0))
    table.add_column(style=MUTED, no_wrap=True)
    table.add_column(style=INK, overflow="fold")
    for name, value in rows:
        table.add_row(Text(safe(name)), Text(safe(value)))  # A plain string would be markup.
    return table


def count(number: int, name: str, many: str | None = None) -> str:
    return f"{number} {name if number == 1 else many or f'{name}s'}"


def rank(severity: str) -> int:
    return _ORDER[Severity(severity)]


_SEVERITIES = {severity.value.lower() for severity in Severity}
_SAME = 5  # More findings of one check share a row.
# Somebody outside the account may get to these. They come first within their severity.
# Their IDs say nothing to a person, so the name comes with it.
_NAMED = {"ec2", "efs", "bedrock"} | {service.identifier for service in described.SERVICES}
_FROM_OUTSIDE = frozenset(
    f"AWSH-{check}"
    for check in (
        "S3-005 S3-007 EC2-001 EC2-002 EC2-003 EC2-005 EC2-011 EC2-012 EC2-013 LAMBDA-001 LAMBDA-005 SECRET-002 KMS-002 RDS-001 RDS-003 "
        "CB-001 ECR-001 ECS-003 EKS-001 SQS-001 SNS-001 APIGW-001 IAM-010"
    ).split()
) | {
    check.identifier
    for service in described.SERVICES
    for check in service.checks
    if check.from_outside
}


def _about(
    word: str, finding: Finding, name: str | None, services: set[str], regions: set[str]
) -> bool:
    """A severity, service or region has only that meaning. Else it is a part of a name."""
    if word in _SEVERITIES:
        return word == finding.severity.value.lower()
    if word in services or word in SERVICES:  # "rds" is not a part of "records".
        return word == finding.service
    if word in regions:
        return word == (finding.region or "global")
    names = (finding.id, finding.resource_id, name or "")
    return any(word in text.lower() for text in names)


def resource_names(scan: Scan) -> dict[tuple[str, str], str]:
    return {
        (service, resource.resource_id): resource.data["name"]
        for service, collection in scan.snapshot.services.items()
        if service in _NAMED
        for resource in collection.resources
        if "name" in resource.data
    }


def scanned(scans: list[Scan]) -> tuple[set[str], set[str]]:
    """The services and regions these scans looked at."""
    services = {row["service"] for scan in scans for row in scan.report.coverage}
    regions = {finding.region or "global" for scan in scans for finding in scan.report.findings}
    return services, regions | {scan.snapshot.metadata.region or "global" for scan in scans}


def ordered_findings(
    scans: list[Scan], word: str | None = None, *, accepted: bool = False
) -> list[FindingItem]:
    """Most severe first, without the accepted ones or only those. Every word has to fit.

    A global finding repeated in several regions appears once.
    """
    items, seen = [], set()
    words = (word or "").split()
    services, regions = scanned(scans) if words else (set(), set())
    for scan in scans:
        names = resource_names(scan)
        for index, finding in enumerate(scan.report.findings):
            entry = scan.report.suppression_matches.get(index)
            key = json.dumps(finding.to_dict(), sort_keys=True)
            if key in seen or (entry is not None) is not accepted:
                continue
            seen.add(key)
            name = names.get((finding.service, finding.resource_id))
            if all(_about(part, finding, name, services, regions) for part in words):
                items.append(FindingItem(scan, finding, entry, name))
    return sorted(
        items,
        key=lambda item: (_ORDER[item.finding.severity], item.finding.id not in _FROM_OUTSIDE),
    )


def grouped(items: list[FindingItem]) -> list[FindingItem | GroupItem]:
    """One row for a check with many findings, at the place of its first one."""
    many = {
        check for check, number in Counter(i.finding.id for i in items).items() if number > _SAME
    }
    if len(many) == 1 and len({item.finding.id for item in items}) == 1:
        return list(items)  # Somebody opened this group.
    rows, seen = [], set()
    for item in items:
        check = item.finding.id
        if check not in many:
            rows.append(item)
        elif check not in seen:
            seen.add(check)
            rows.append(GroupItem(tuple(i for i in items if i.finding.id == check)))
    return rows


def findings_of(rows: Sequence[FindingItem | GroupItem]) -> list[FindingItem]:
    return [i for row in rows for i in (row.items if isinstance(row, GroupItem) else (row,))]


def unknown_word(scans: list[Scan], word: str) -> str | None:
    """What to say about a filter that fits nothing. A known word may simply have no findings."""
    services, regions = scanned(scans)
    known = _SEVERITIES | services | regions
    strange = [part for part in word.split() if part not in known]
    strange = [part for part in strange if not ordered_findings(scans, part)]
    if not strange:
        return None
    if strange[0] in SERVICES:
        return f"{strange[0]} was not scanned. /scan {strange[0]} reads it."
    near = get_close_matches(strange[0], sorted(known), n=1)
    guess = f" Did you mean {near[0]}?" if near else ""
    return (
        f'Nothing here has "{strange[0]}" in its name.{guess} A filter is a severity, a service, '
        "a region, a check or a part of a name, for example /findings high s3."
    )


def tally(items: list[FindingItem]) -> Text:
    counts = Counter(item.finding.severity for item in items)
    text = Text()
    for severity in Severity:
        if counts[severity] or severity in (Severity.HIGH, Severity.MEDIUM, Severity.LOW):
            text.append("● ", style=_STYLES[severity] if counts[severity] else HAIRLINE)
            text.append(f"{counts[severity]}", style=f"bold {INK if counts[severity] else MUTED}")
            text.append(f" {severity.value.lower()}     ", style=MUTED)
    return text


def _stacked() -> Table:
    table = Table.grid(padding=(0, 2, 0, 0), expand=True)
    table.add_column(justify="right", style=MUTED, width=3)
    table.add_column(width=10)
    table.add_column(ratio=1, overflow="fold")
    return table


def start_view(text: str, *ways: tuple[str, str]) -> Card:
    """The one thing to look at first, and what to type for it."""
    line = Text("\n")
    for command, meaning in ways:
        line.append(command, style=f"bold {PURPLE}").append(f" {meaning}     ", style=MUTED)
    line.rstrip()
    return Card("Start here", Text(safe(text), style=INK), line)


_AWS_CLI = "https://docs.aws.amazon.com/cli/latest/userguide/getting-started-install.html"


def sign_in_view(recovery: str | None, profile: str | None, *, has_cli: bool) -> RenderableType:
    """What to type in another terminal to get into AWS, for the profile that is chosen."""
    named = f" --profile {profile}" if re.fullmatch(r"[\w.@+-]+", profile or "") else ""
    again = "Then type /scan again."
    if recovery == "profiles":
        rows, again = [("/profile", "shows the profiles of this computer")], "Then type /scan."
    elif recovery == "sso":
        rows = [(f"aws sso login{named}", "signs in again")]
    else:
        rows = [
            (f"aws login{named}", "signs in with your browser, as in the AWS console"),
            (f"aws configure sso{named}", "if your company has a sign-in page of its own"),
        ]
    table = Table.grid(padding=(0, 3, 0, 0))
    table.add_column(style=f"bold {PURPLE}", overflow="fold")
    table.add_column(style=MUTED, overflow="fold")
    for command, meaning in rows:
        table.add_row(Text(command), Text(meaning))
    parts: list[RenderableType] = []
    if recovery != "profiles":
        parts.append(Text("In another terminal:", style=INK))
        if not has_cli:
            parts[0] = Text(f"This needs the AWS CLI: {_AWS_CLI}\nIn another terminal:", style=INK)
    end = Text(f"\n{again} Or look around first with ", style=INK)
    return Group(*parts, table, end.append("/demo", style=f"bold {PURPLE}"))


_BETA = (
    "Cervus is a beta by the author of AWSherlock, and nobody has reviewed it independently yet."
)


def _choices(rows: Sequence[tuple[str, RenderableType]]) -> Table:
    table = Table.grid(padding=(0, 2, 0, 0))
    table.add_column(justify="right", style=MUTED, min_width=3)
    table.add_column(style=f"bold {INK}", overflow="fold")
    table.add_column(style=MUTED, overflow="fold")
    for number, (name, about) in enumerate(rows, 1):
        table.add_row(str(number), Text(safe(name)), about)
    return table


def _way(item: SignInItem) -> tuple[str, str]:
    if item.way == "own":
        return "With what you have", "profiles of the AWS CLI, aws login, your company's sign-in"
    if not cervus.runs_here():
        return "With Cervus", "keeps keys encrypted. Not on Windows, but in WSL"
    name = "With Cervus, recommended" if cervus.recommended() else "With Cervus"
    return name, "keys stay encrypted on this computer, no plain files. Beta"


def sign_in_choice(items: list[SignInItem]) -> RenderableType:
    return section(
        "How do you want to sign in to AWS?",
        _choices([_way(item) for item in items]),
        Text("\nType a number. Or look around first with ", style=MUTED).append(
            "/demo", style=f"bold {PURPLE}"
        ),
    )


def profiles_view(items: list[ProfileItem | SignInItem]) -> RenderableType:
    rows = [
        (item.name, item.about) if isinstance(item, ProfileItem) else _way(item) for item in items
    ]
    return section(
        "Profiles", _choices(rows), Text("\nType a number, or /profile and a name.", style=MUTED)
    )


def cervus_view(items: list[ProfileItem], *, installed: bool, runs: bool) -> RenderableType:
    """Its roles, or the way there. A person types these commands, nothing here runs them."""
    if items:
        return section(
            "Roles in Cervus",
            _choices([(item.name.removeprefix(cervus.PREFIX), item.about) for item in items]),
            Text(
                "\nType a number. If Cervus needs your passphrase or a yes, it asks in this "
                "terminal, and AWSherlock does not see it. A role that only reads is enough.",
                style=MUTED,
            ),
        )
    if not runs:
        return section(
            "Cervus",
            Text("Cervus does not run on Windows. Open AWSherlock in WSL to use it.", style=INK),
            Text(cervus.SITE, style=PURPLE),
        )
    table = Table.grid(padding=(0, 3, 0, 0))
    table.add_column(style=f"bold {PURPLE}", overflow="fold")
    table.add_column(style=MUTED, overflow="fold")
    steps = [
        ("cervus identity add work", "asks for an access key and keeps it encrypted"),
        ("cervus role add audit --identity work --arn ROLE-ARN", "a role to scan with"),
    ]
    if not installed:
        steps = [(cervus.SITE, "how to install it"), ("cervus", "sets it up"), *steps]
    for command, meaning in steps:
        table.add_row(Text(command), Text(meaning))
    return section(
        "Cervus",
        Text(_BETA, style=INK),
        Text("\nIn another terminal:", style=INK),
        table,
        Text("\nThen type /profile again.", style=MUTED),
    )


def _accepted_line(number: int) -> Text:
    line = Text(f"{count(number, 'more finding')} you accepted  ", style=MUTED)
    return line.append("/accept", style=f"bold {PURPLE}")


def findings_view(
    items: Sequence[FindingItem | GroupItem], title: str, *, start: int = 0, accepted: int = 0
) -> RenderableType:
    if not items:
        nothing = Text("No findings. This does not mean the account is secure.", style=MUTED)
        return section(title, nothing, *([_accepted_line(accepted)] if accepted else []))
    table = _stacked()
    wide = listing("Finding", "Resource", "Region", "Check")
    for number, item in enumerate(items[start : start + PAGE], start + 1):
        finding = item.finding
        name, region = safe(finding.title), safe(finding.region or "global")
        if isinstance(item, GroupItem):
            names = [safe(one.name or one.finding.resource_id) for one in item.items]
            resource, region = f"{len(names)} resources: {_some(names, 2)}", ""
        else:
            resource = safe(item.resource)
        body = Text(name, style=INK)
        body.append(f"\n{resource}  {safe(finding.id)}", style=MUTED)
        severity = label(finding.severity)
        table.add_row(str(number), severity, body)
        wide.add_row(
            str(number),
            severity,
            Text(name, style=INK),
            Text(resource, style=INK),
            "",
            Text(region, style=MUTED),
            Text(safe(finding.id), style=MUTED),
        )
    parts: list[RenderableType] = [tally(findings_of(items)), Text(), Wide(table, wide)]
    if accepted:
        parts += [Text(), _accepted_line(accepted)]
    left = len(items) - start - PAGE
    what = "a finding"
    if any(isinstance(item, GroupItem) for item in items):
        what = "a finding, or a row with several"
    hint = f"Type a number to open {what}."
    if left > 0:
        hint = f"{left} more. Type /more to continue, or a number to open {what}."
    return section(title, *parts, Text(f"\n{hint}", style=MUTED))


_STATES = {
    "accepted": ("accepted", PURPLE),
    "ran out": ("ran out", ORANGE),
    "not found": ("not found", MUTED),
}


def accepted_view(items: list[AcceptedItem], ran_out: Callable[[dict], bool]) -> RenderableType:
    """What a person accepted in this account, with the reason and the last day."""
    title = "Accepted findings"
    if not items:
        how = "Nothing is accepted in this account. Example: /accept 3 public on purpose"
        return section(title, Text(how, style=MUTED))
    table = _stacked()
    wide = listing("Finding", "Reason", "Until", "Check")
    states = set()
    for number, accepted in enumerate(items, 1):
        entry = accepted.entry
        state = "ran out" if ran_out(entry) else "accepted" if accepted.item else "not found"
        states.add(state)
        word, ink = _STATES[state]
        mark = Text.assemble(("● ", ink), (word, INK if state == "accepted" else MUTED))
        resource = safe(re.split("[:/]", entry["resource_id"])[-1] or entry["resource_id"])
        name = safe(accepted.item.finding.title) if accepted.item else resource
        about = Text(name, style=INK)
        if accepted.item:
            about.append(f"\n{resource}", style=MUTED)
        reason, until = safe(entry["reason"]), entry["expires_on"]
        body = about.copy().append(f"\n{reason}", style=INK)
        body.append(f"\nuntil {until}  {entry['check_id']}", style=MUTED)
        table.add_row(str(number), mark, body)
        ends = Text(until, style=MUTED)
        check = Text(entry["check_id"], style=MUTED)
        wide.add_row(str(number), mark, about, Text(reason, style=INK), "", ends, check)
    hints = ["Type a number to open one, or /accept undo and its number to take it back."]
    if "ran out" in states:
        hints.append("What ran out is in /findings again if it is still there.")
    if "not found" in states:
        hints.append("Not found: corrected, or its service or region was not in this scan.")
    return section(title, Wide(table, wide), Text("\n" + "\n".join(hints), style=MUTED))


def finding_view(item: FindingItem, since: str | None = None) -> RenderableType:
    finding = item.finding
    lives_with = [] if since is None else [("Since", since)]
    if item.accepted is not None:
        entry = item.accepted
        lives_with += [("Accepted", f"until {entry['expires_on']}: {entry['reason']}")]
    evidence = json.dumps(finding.evidence, indent=2, sort_keys=True, ensure_ascii=False)
    return detail(
        "Finding",
        safe(finding.title),
        split(
            [
                facts(
                    [
                        ("Severity", finding.severity.value),
                        ("Check", finding.id),
                        ("Resource", item.resource),
                        ("Service", finding.service),
                        ("Region", finding.region or "global"),
                        ("Account", finding.account_id),
                        *lives_with,
                    ]
                ),
                *_paragraph("Risk", finding.risk),
                *_paragraph("What to do", finding.remediation),
                Text.assemble(
                    ("\n/fix", f"bold {PURPLE}"), (" writes the commands for it.", MUTED)
                ),
            ],
            [
                *_paragraph("Evidence", evidence),
                *_paragraph("References", "\n".join(finding.references)),
            ],
        ),
    )


def _commands(title: str, calls: tuple[Call, ...]) -> list[RenderableType]:
    if not calls:
        return []
    lines = Text("\n".join(call.command() for call in calls), style=INK, overflow="fold")
    return [Text(f"\n{title}", style=MUTED), lines]


def fix_view(finding: Finding, fix: Fix) -> RenderableType:
    """How to correct one finding. Commands come from fixes.py, which checks every name."""
    parts: list[RenderableType] = [
        Text.assemble(
            (f"{safe(finding.resource_id)}  ", INK),
            (f"{finding.region or 'global'}  ", MUTED),
            (finding.id, MUTED),
        )
    ]
    if fix.careful:
        parts.append(Text.assemble(("\nCareful  ", f"bold {ORANGE}"), (fix.careful, INK)))
    if fix.cost:
        parts.append(Text.assemble(("\nCost  ", f"bold {ORANGE}"), (fix.cost, INK)))
    parts += _commands("Check first", fix.check)
    parts += _commands("Change", fix.change)
    parts += _commands("Undo", fix.undo)
    if fix.terraform:
        parts += [Text("\nTerraform", style=MUTED), Text(fix.terraform, style=INK)]
    parts += _list("Also" if fix.change else "What to do", list(fix.steps))
    if fix.change:
        parts.append(
            Text.assemble(
                (
                    "\nAWSherlock runs none of this. Words in capitals are yours to fill in.\n",
                    MUTED,
                ),
                ("/copy", f"bold {PURPLE}"),
                (" puts the commands under Change on the clipboard.", MUTED),
            )
        )
    return detail("Fix", safe(finding.title), Group(*parts))


def benchmark_view(results: list[Result]) -> RenderableType:
    """Requirements with their result. Only a complete reading passes."""
    words = {
        Status.FAIL: ("fails", ALERT),
        Status.PASS: ("passes", PURPLE),
        Status.UNKNOWN: ("open", MUTED),
    }
    counts = Counter(result.status for result in results)
    line = Text()
    for status, (word, ink) in words.items():
        line.append(f"{counts[status]} ", style=f"bold {ink if counts[status] else MUTED}")
        line.append(f"{word}     ", style=MUTED)
    table = Table.grid(padding=(0, 2, 0, 0))
    table.add_column(no_wrap=True)
    table.add_column(style=MUTED, no_wrap=True)
    table.add_column(style=INK, overflow="fold")
    for result in results:
        word, ink = words[result.status]
        what = Text(result.requirement.title, style=INK if result.findings else MUTED)
        if result.findings:
            what.append(f"  {count(len(result.findings), 'finding')}", style=f"bold {ink}")
        if result.why:
            what.append(f"  {result.why}", style=MUTED)
        mark = Text.assemble(("● ", ink), (word, INK if result.findings else MUTED))
        table.add_row(mark, result.requirement.number, what)
    return section(BENCHMARK, line, Text(), table, Text(f"\n{BENCHMARK_LIMITS}", style=MUTED))


def paths_view(
    items: list[PathItem], administrators: int, unread: int, missing: int = 0
) -> RenderableType:
    """Ways to become an administrator, one line each."""
    lines: list[RenderableType] = []
    if items:
        table = Table.grid(padding=(0, 2, 0, 0))
        table.add_column(justify="right", style=MUTED, min_width=3)
        table.add_column(style=INK, overflow="fold")
        for number, item in enumerate(items[:PAGE], start=1):
            identity = item.path.identity
            text = Text.assemble(
                (f"{identity.resource_type} ", MUTED),
                (safe(identity.resource_id), f"bold {INK}"),
                f" {item.path.method.title}",
                (f", or {count(len(also), 'other service')}" if (also := item.path.also) else ""),
            )
            table.add_row(str(number), text)
        lines.append(table)
        if len(items) > PAGE:
            rest = f"and {len(items) - PAGE} more. Their numbers open them too."
            lines.append(Text(rest, style=MUTED))
    else:
        lines.append(Text("No way found in the policies of this scan.", style=INK))
    known = f"\n{administrators} identities are administrators already."
    if unread:
        known += f" {count(unread, 'attached policy', 'attached policies')} could not be read."
    if missing:
        known += f" {count(missing, 'identity', 'identities')} could not be read."
    lines.append(Text(known, style=MUTED))
    ending = f"{LIMITS} Type a number to open one." if items else LIMITS
    lines.append(Text(ending, style=MUTED))
    return section("Ways to become administrator", *lines)


def path_view(item: PathItem) -> RenderableType:
    path = item.path
    through = [*path.targets, *([f"and {path.more} more"] if path.more else [])]
    return detail(
        "Way to become administrator",
        safe(sentence(path).partition(":")[0]),
        split(
            [
                *_paragraph("How it works", path.method.how),
                *_paragraph("How to close it", path.method.instead),
            ],
            [
                *_list("Its policies allow", list(path.method.actions)),
                *_list("On", through),
                *(_list("The same way with", list(path.also)) if path.also else []),
                Text(f"\n{LIMITS}", style=MUTED),
            ],
        ),
    )


def _outside(number: int) -> str:
    return f"{count(number, 'way')} from outside" if number else "no way from outside"


def roles_view(items: list[RoleItem], *, start: int = 0) -> RenderableType:
    """Roles with the ones first where ways from outside lead to strong rights."""
    if not items:
        return section("Roles", Text("There are no roles in this scan.", style=MUTED))
    table = Table.grid(padding=(0, 2, 0, 0))
    table.add_column(justify="right", style=MUTED, min_width=3)
    table.add_column(style=INK, overflow="fold")
    wide = Table.grid(padding=(0, 3, 0, 0))
    wide.add_column(justify="right", style=MUTED, width=3)
    for _ in range(4):
        wide.add_column(overflow="fold")
    wide.add_row("", *(Text(name, style=MUTED) for name in ("Role", "Rights", "Outside", "Runs")))
    for number, item in enumerate(items[start : start + PAGE], start + 1):
        story = item.story
        both = story.strong and story.open_ways > 0
        name = Text(safe(story.name), style=f"bold {INK}")
        rights = Text(RIGHTS[story.rights].rstrip("."), style=INK if story.strong else MUTED)
        outside = Text(_outside(story.open_ways), style=ALERT if both else MUTED)
        runs = Text(count(len(story.workloads), "workload"), style=MUTED)
        table.add_row(
            str(number), Text.assemble(name, "\n", rights, "\n", outside, ("  ", MUTED), runs)
        )
        wide.add_row(str(number), name, rights, outside, runs)
    left = len(items) - start - PAGE
    hint = "Type a number to open one, or /role and a name."
    if left > 0:
        hint = f"{left} more. Type /more to continue, or a number to open one."
    return section("Roles", Wide(table, wide), Text(f"\n{hint}", style=MUTED))


def _ways(title: str, ways: Sequence[Way], nothing: str) -> list[RenderableType]:
    """Who or what acts with a role. A red dot marks what begins outside."""
    head = Text(f"\n{title}", style=MUTED)
    if not ways:
        return [head, Text(nothing, style=INK)]
    table = Table.grid(padding=(0, 1, 0, 0))
    table.add_column(width=1)
    table.add_column(style=INK, overflow="fold")
    ordered = sorted(ways, key=lambda way: not way.open)
    for way in ordered[:_WAYS]:
        mark = Text("●", style=ALERT) if way.open else Text("–", style=MUTED)
        table.add_row(mark, Text(safe(way.text)))
    rest = [Text(f"and {len(ways) - _WAYS} more", style=MUTED)] if len(ways) > _WAYS else []
    return [head, table, *rest]


def _in_cervus(story: RoleStory, stored: Sequence[Entry]) -> list[RenderableType]:
    """How the person enters this role, and what to change if that is too easy."""
    if not stored:
        return []
    table = Table.grid(padding=(0, 1, 0, 0))
    table.add_column(width=1)
    table.add_column(style=INK, overflow="fold")
    for entry in stored:
        weak = story.strong and entry.without_mfa
        mark = Text("●", style=ALERT) if weak else Text("–", style=MUTED)
        line = Text(f"{entry.name}, {entry.how}")
        if weak:
            first = "" if entry.has_mfa else f"\ncervus identity mfa-setup {entry.identity}"
            line.append(
                f"{first}\ncervus role edit {entry.name} --mfa always --confirm", style=PURPLE
            )
        table.add_row(mark, line)
    return [Text("\nIn Cervus on this computer", style=MUTED), table]


def role_view(
    story: RoleStory, items: list[FindingItem], stored: Sequence[Entry] = (), *, can_scan: bool
) -> RenderableType:
    """Everything that meets in one role, and what to do about it first."""
    entrances = story.entrances
    unknown = "This scan does not have its trust policy. A new scan reads it."
    urgent = story.strong and story.open_ways > 0
    parts: list[RenderableType] = [
        Text(story.advice, style=f"bold {ALERT}" if urgent else INK),
        split(
            [
                *_ways(
                    "Who can enter",
                    entrances or (),
                    unknown if entrances is None else "Nobody: its trust policy lets nobody in.",
                ),
                *_ways("What runs as it", story.workloads, "Nothing in this scan."),
                *_in_cervus(story, stored),
            ],
            [
                *_paragraph("What it may do", RIGHTS[story.rights]),
                *_list("", list(story.abilities))[1:],
                *_list("How busy", list(story.load)),
            ],
        ),
    ]
    if items:
        table = _stacked()
        for number, item in enumerate(items[:PAGE], 1):
            body = Text(safe(item.finding.title), style=INK)
            body.append(f"\n{safe(item.resource)}  {safe(item.finding.id)}", style=MUTED)
            table.add_row(str(number), label(item.finding.severity), body)
        parts += [Text("\nFindings", style=MUTED), table]
        way = Text("\nType a number to open one, or ", style=MUTED)
        way.append("/fix 1", style=f"bold {PURPLE}").append(" for its commands.")
        parts.append(way)
    missing = [entry for entry in story.missing if can_scan or not entry.startswith("/scan")]
    if missing:
        parts += _list("Not looked at yet", missing)
    parts.append(Text(f"\n{_NOT_TRIED}", style=MUTED))
    return detail("Role", safe(story.name), *parts)


def changes_view(changes: list[dict], since: str) -> RenderableType:
    """What a newer scan shows that an older one did not, and the other way round."""
    groups = (
        ("NEW", "New", ALERT),
        ("RESOLVED", "Gone", PURPLE),
        ("UNKNOWN", "Cannot tell", MUTED),
    )
    counts = Counter(change["status"] for change in changes)
    line = Text()
    for status, title, ink in groups:
        line.append(f"{counts[status]} ", style=f"bold {ink if counts[status] else MUTED}")
        line.append(f"{title.lower()}     ", style=MUTED)
    line.append(f"{counts['UNCHANGED']} ", style=f"bold {INK}")
    line.append("unchanged", style=MUTED)
    parts: list[RenderableType] = [Text(f"Compared with {safe(since)}", style=MUTED), Text(), line]
    for status, title, ink in groups:
        rows = [change for change in changes if change["status"] == status]
        if not rows:
            continue
        table = Table.grid(padding=(0, 2, 0, 0))
        table.add_column(no_wrap=True)
        table.add_column(style=INK)
        table.add_column(style=MUTED, overflow="fold")
        for change in sorted(rows, key=lambda change: _ORDER[Severity(change["severity"])])[:PAGE]:
            where = f"{safe(change['resource_id'])}  {change['region'] or 'global'}"
            table.add_row(label(Severity(change["severity"])), safe(change["title"]), where)
        parts += [Text(f"\n{title}", style=f"bold {ink}"), table]
        if len(rows) > PAGE:
            parts.append(Text(f"and {len(rows) - PAGE} more", style=MUTED))
    if counts["UNKNOWN"]:
        why = "A service was not read completely in one of the scans. /coverage explains why."
        parts.append(Text(f"\n{why}", style=MUTED))
    return section("Changes", *parts)


def _days(earlier: datetime, later: datetime) -> str:
    """Whole days on the calendar of this computer. Hours would say more than scans can."""
    days = (later.astimezone().date() - earlier.astimezone().date()).days
    return "today" if days <= 0 else count(days, "day")


def since_text(story: Story, now: datetime) -> str:
    """How long a finding has been there, as far as the scans can tell."""
    day = story.since.astimezone().date()
    length = _days(story.since, story.last if story.state == GONE else now)
    if length == "today":
        length = "less than a day" if story.state == GONE else "first seen today"
    elif not story.exact:
        length = f"at least {length}"
    return f"{day}, {length}"


_MARKS = {SEEN: "⠶", ABSENT: "⠤"}


def _marks(story: Story) -> Text:
    """The last scans, the newest at the right."""
    text = Text()
    for mark in story.marks[-12:]:
        ink = _STYLES[Severity(story.severity)] if mark == SEEN else MUTED
        text.append(_MARKS.get(mark, "⠄"), style=ink if mark in _MARKS else HAIRLINE)
    return text


def history_view(
    items: list[HistoryItem], scans: int, first: datetime, now: datetime, *, start: int = 0
) -> RenderableType:
    """Open findings with their age, then what is gone. Both only as far as scans looked."""
    begun = f"{count(scans, 'scan')} since {first.astimezone().date()}"
    counts = Counter(item.story.state for item in items)
    line = Text(f"{begun}     ", style=MUTED)
    for state, word in ((OPEN, "open"), (GONE, "gone"), (UNCLEAR, "not checked last time")):
        if counts[state] or state != UNCLEAR:
            line.append(f"{counts[state]}", style=f"bold {INK}").append(
                f" {word}     ", style=MUTED
            )
    parts: list[RenderableType] = [line]
    for state, title in ((OPEN, "Open"), (UNCLEAR, "Not checked last time"), (GONE, "Gone")):
        rows = [
            (number, item)
            for number, item in enumerate(items[start : start + PAGE], start + 1)
            if item.story.state == state
        ]
        if not rows:
            continue
        table = _stacked()
        wide = listing("Finding", "Resource", "Since", "Scans")
        for number, item in rows:
            story = item.story
            since = Text(since_text(story, now), style=MUTED)
            if story.before:
                since.append(", ").append("came back", style=ORANGE)
            if story.gone is not None:
                ended = _days(story.gone, now)
                ended = "today" if ended == "today" else f"{ended} ago"
                since.append(", ").append(f"gone {ended}", style=PURPLE)
            name, resource = safe(story.title), safe(story.resource_id)
            body = Text(name, style=INK).append(f"\n{resource}  {story.check_id}\n", style=MUTED)
            body.append_text(since).append("  ").append_text(_marks(story))
            severity = label(Severity(story.severity))
            table.add_row(str(number), severity, body)
            names = Text(name, style=INK), Text(resource, style=INK)
            wide.add_row(str(number), severity, *names, "", since, _marks(story))
        parts += [Text(f"\n{title}", style=f"bold {INK}"), Wide(table, wide)]
    left = len(items) - start - PAGE
    hint = "⠶ found   ⠤ not found   ⠄ not checked, the newest scan at the right\n"
    hint += f"{left} more. Type /more to continue, or " if left > 0 else "Type "
    hint += "a number to open a finding."
    if scans < 2:
        hint += (
            "\nThis is the first scan that is noted. The next ones tell what stays and what goes."
        )
    return section("History", *parts, Text(f"\n{hint}", style=MUTED))


def _paragraph(title: str, body: str) -> list[RenderableType]:
    if not body:
        return []
    text = Text(terminal_text(body, multiline=True), style=INK, overflow="fold")
    return [Text(f"\n{title}", style=MUTED), text]


def _list(title: str, entries: list[str]) -> list[RenderableType]:
    if not entries:
        return []
    table = Table.grid(padding=(0, 1, 0, 0))
    table.add_column(style=MUTED, width=1)
    table.add_column(style=INK, overflow="fold")
    for entry in entries:
        table.add_row("–", Text(safe(entry)))
    return [Text(f"\n{title}", style=MUTED), table]


def leads_view(items: list[LeadItem]) -> RenderableType:
    if not items:
        return section(
            "Leads",
            Text(
                "No findings belong together on one resource and its role. Leads need iam "
                "in the same scan as lambda, ec2, ecs or codebuild.",
                style=MUTED,
            ),
        )
    table = _stacked()
    wide = listing("Lead", "Resources", "Pattern")
    for number, item in enumerate(items, 1):
        priority = item.lead["priority"]
        title, pattern = safe(item.lead["title"]), safe(item.lead["pattern_id"])
        body = Text(title, style=INK)
        subject = item.lead["subjects"][0]
        subject = safe(
            resource_names(item.scan).get(
                (subject["service"], subject["resource_id"]), subject["resource_id"]
            )
        )
        body.append(f"\n{subject}  {pattern}", style=MUTED)
        dot = label(Severity(priority))
        table.add_row(str(number), dot, body)
        related = [*item.lead["subjects"], *item.lead["related_resources"]]
        names = ", ".join(dict.fromkeys(safe(entry["resource_id"]) for entry in related))
        wide.add_row(
            str(number),
            dot,
            Text(title, style=INK),
            Text(names, style=INK),
            "",
            Text(pattern, style=MUTED),
        )
    hint = "A lead is a reason to look, not a proven attack. Type a number to open one."
    return section("Leads", Wide(table, wide), Text(f"\n{hint}", style=MUTED))


def lead_view(item: LeadItem, investigation: dict) -> RenderableType:
    def texts(name: str) -> list[str]:
        return [entry["text"] for entry in investigation[name]]

    resources = ", ".join(entry["resource_id"] for entry in investigation["resources"])
    role = next(
        (entry for entry in investigation["resources"] if entry["resource_type"] == "role"), None
    )
    return detail(
        "Lead",
        safe(investigation["title"]),
        split(
            [
                facts(
                    [
                        (
                            "Priority",
                            f"{investigation['priority']}, {investigation['priority_status']}",
                        ),
                        ("Pattern", investigation["pattern_id"]),
                        ("Resources", resources),
                    ]
                ),
                *_list("Observed", texts("observed")),
                *_list("Inferred", texts("inferred")),
            ],
            [
                *_list("Unknown", texts("unknown")),
                *_list("What to do", texts("recommended_actions")),
                Text.assemble(
                    *(
                        (
                            (f"\n/role {safe(role['resource_id'])}", f"bold {PURPLE}"),
                            (" shows who can enter it and what else runs as it.", MUTED),
                        )
                        if role
                        else ()
                    ),
                    ("\n/evidence", f"bold {PURPLE}"),
                    (" saves it for somebody else.", MUTED),
                ),
            ],
        ),
    )


def workflows_view(
    report: WorkflowReport, items: list[WorkflowItem], *, start: int = 0
) -> RenderableType:
    files = f"{count(len(report.files), 'workflow file')} read in {report.root}"
    table = _stacked()
    wide = listing("Finding", "File", "Check")
    for number, item in enumerate(items[start : start + PAGE], start + 1):
        finding = item.finding
        seen = Text(safe(finding.check.title), style=INK)
        body = Text(safe(finding.check.title), style=INK)
        body.append(
            f"\n{safe(finding.path)}:{finding.line}  {finding.check.identifier}", style=MUTED
        )
        for link in reached_roles(finding, item.links) if finding.outsider_entry else ():
            style = f"bold {ALERT}" if is_lead(finding, [link]) else MUTED
            body.append(f"\n{safe(link.describe())}", style=style)
            seen.append(f"\n{safe(link.describe())}", style=style)
        severity = label(finding.severity)
        table.add_row(str(number), severity, body)
        wide.add_row(
            str(number),
            severity,
            seen,
            Text(f"{safe(finding.path)}:{finding.line}", style=INK),
            "",
            Text(finding.check.identifier, style=MUTED),
        )
    left = len(items) - start - PAGE
    hint = "Type a number to open one." if items else "No findings. This does not mean safe."
    if left > 0:
        hint = f"{left} more. Type /more to continue, or a number to open one."
    lines: list[RenderableType] = [Text(safe(files), style=MUTED), Text(), Wide(table, wide)]
    for issue in report.issues if start == 0 else ():
        lines.append(Text(f"Not read: {safe(issue.path)}. {issue.message}", style=ALERT))
    if start == 0 and any(link.state == "not scanned" for item in items for link in item.links):
        hint += (
            "\nType /scan iam,codebuild,codepipeline and then /cicd again to see what the AWS "
            "roles can do."
        )
    return section("Pipelines", *lines, Text(f"\n{hint}", style=MUTED))


def workflow_view(item: WorkflowItem) -> RenderableType:
    finding = item.finding
    reaches = [link.describe() for link in reached_roles(finding, item.links)]
    return detail(
        "Pipeline finding",
        safe(finding.check.title),
        split(
            [
                facts(
                    [
                        ("Severity", finding.severity.value),
                        ("Check", finding.check.identifier),
                        ("File", f"{finding.path}:{finding.line}"),
                        ("Job", finding.job or "whole workflow"),
                        ("Seen", finding.detail),
                    ]
                ),
                *_list("AWS", [f"This job {text}." for text in reaches]),
            ],
            [
                *_paragraph("Risk", finding.check.risk),
                *_paragraph("What to do", finding.check.remediation),
                *_paragraph("References", finding.check.reference),
            ],
        ),
    )


def load_view(
    measurements: list[Measurement], items: list[LoadItem], *, start: int = 0
) -> RenderableType:
    lines: list[RenderableType] = [
        Text(
            f"{count(len(entry.subjects), 'resource')} in {safe(entry.region)}, last 14 days, "
            f"{count(entry.requests, 'CloudWatch request')}",
            style=MUTED,
        )
        for entry in measurements
    ]
    table = _stacked()
    wide = listing("Finding", "Resource", "Last 14 days", "Check")
    for number, item in enumerate(items[start : start + PAGE], start + 1):
        finding, subject = item.finding, item.finding.subject
        seen = Text(finding.check.title, style=INK)
        seen.append(f"\n{finding.detail}", style=MUTED)
        body = Text(finding.check.title, style=INK)
        body.append(
            f"\n{subject.service} {safe(subject.name)}  {finding.check.identifier}", style=MUTED
        )
        measured = shown_trend(finding)
        if measured is not None:
            body.append(f"\n{sparkline(measured.days)}", style=PURPLE)
            body.append(f"  {measured.label.lower()}", style=MUTED)
        body.append(f"\n{finding.detail}", style=MUTED)
        for check, severity, title in item.links[:1]:
            also = f"\nAlso {severity}: {safe(title)}  {check}"
            body.append(also, style=f"bold {ALERT}")
            seen.append(also, style=f"bold {ALERT}")
        severity = label(finding.severity)
        table.add_row(str(number), severity, body)
        chart = Text()
        if measured is not None:
            chart.append(sparkline(measured.days), style=PURPLE)
            chart.append(f"\n{measured.label.lower()}", style=MUTED)
        wide.add_row(
            str(number),
            severity,
            seen,
            Text(f"{subject.service} {safe(subject.name)}", style=INK),
            "",
            chart,
            Text(finding.check.identifier, style=MUTED),
        )
    left = len(items) - start - PAGE
    hint = "Type a number to open one."
    if not items:
        hint = "No findings. This does not mean there is room for more load."
    elif left > 0:
        hint = f"{left} more. Type /more to continue, or a number to open one."
    lines += [Text(), Wide(table, wide)]
    for gap in [gap for entry in measurements for gap in entry.gaps()] if start == 0 else ():
        lines.append(Text(f"Not measured: {safe(gap)}", style=ALERT))
    return section("Load and scaling", *lines, Text(f"\n{hint}", style=MUTED))


def load_finding_view(item: LoadItem) -> RenderableType:
    finding, subject = item.finding, item.finding.subject
    table = Table.grid(padding=(0, 3, 0, 0))
    table.add_column(style=MUTED, no_wrap=True)
    table.add_column(style=PURPLE, no_wrap=True)
    table.add_column(style=INK)
    for trend in trends(subject).values():
        text = f"{number_text(trend.recent)}{trend.unit}"
        text = f"{text} this week" if trend.total else f"peak {text}"
        if trend.change is not None:
            text += f", {trend.change:+.0%}"
        if trend.used is not None:
            text += f", {trend.used:.0%} of the limit"
        table.add_row(trend.label, sparkline(trend.days), text)
    return detail(
        "Load finding",
        finding.check.title,
        split(
            [
                facts(
                    [
                        ("Severity", finding.severity.value),
                        ("Check", finding.check.identifier),
                        ("Resource", f"{subject.service} {subject.kind} {subject.name}"),
                        ("Region", finding.region),
                        ("Seen", finding.detail),
                    ]
                ),
                Text(),
                table,
            ],
            [
                *_list(
                    "Security",
                    [f"{level}: {title} [{check}]" for check, level, title in item.links],
                ),
                *_paragraph("Risk", finding.check.risk),
                *_paragraph("What to do", finding.check.remediation),
                *_paragraph("References", finding.check.reference),
            ],
        ),
    )


def coverage_view(
    scans: list[Scan], only: str | None = None, *, saved: bool = False
) -> RenderableType:
    """How far each service was checked, then every gap with its reason and what to do."""
    regions: dict[tuple[str, str], list[str]] = {}
    for scan in scans:
        for entry in scan.report.coverage:
            if only in (None, entry["service"]):
                places = regions.setdefault((entry["service"], entry["status"]), [])
                places.append(scan.snapshot.metadata.region or "global")
    table = Table.grid(padding=(0, 3, 0, 0))
    table.add_column(style=INK, no_wrap=True)
    table.add_column(no_wrap=True)
    table.add_column(style=MUTED, overflow="fold")
    for (service, status), places in regions.items():
        word = Text(status.replace("_", " ").lower())
        word.stylize(MUTED if status == "COMPLETE" else f"bold {ALERT}")
        table.add_row(Text(safe(service)), word, Text(_some(places)))
    gaps = [gap for gap in coverage_gaps(scans) if only in (None, gap.service)]
    shown = gaps if only else gaps[:_GAPS]
    lines: list[RenderableType] = []
    for gap in shown:
        place = f"  {_some(gap.regions)}" if gap.regions else ""
        lines.append(Text.assemble("\n", (safe(gap.service), f"bold {INK}"), (safe(place), MUTED)))
        what = [
            ("Not checked" if not row else "", text) for row, text in enumerate(gap.not_checked)
        ]
        lines.append(facts([*what, ("Why", gap.why), ("What to do", gap.what_to_do)]))
    if left := Counter(gap.service for gap in gaps[len(shown) :]):
        names = ", ".join(f"{safe(service)} ({number})" for service, number in left.items())
        text = f"\n{count(left.total(), 'more gap')}: {names}. "
        lines.append(Text(f"{text}/coverage {next(iter(left))} shows one service.", style=MUTED))
    note = "Complete means the supported checks ran. It does not mean the service is secure."
    if gaps:
        note += "\nWhat was not checked can still have a problem."
        first = "/profile to leave this saved scan, then " if saved else ""
        note += f"\nTo scan again, type {first}/scan {safe(gaps[0].service)}."
    rest = [] if only else not_read(scans)
    left_out = [Text(), not_read_line(rest, saved=saved)] if rest else []
    return section("Coverage", table, *lines, *left_out, Text(f"\n{note}", style=MUTED))


def not_read(scans: list[Scan]) -> list[str]:
    """The services that no scan on the page looked at."""
    looked = {row["service"] for scan in scans for row in scan.report.coverage}
    return [service for service in SERVICES if service not in looked]


def not_read_line(services: list[str], *, saved: bool = False) -> RenderableType:
    text = Text(f"Not read: {', '.join(services)}. ", style=MUTED)
    if saved:
        return text
    return text.append("/scan all", style=f"bold {PURPLE}").append(
        f" reads all {len(SERVICES)} services.", style=MUTED
    )


def _some(names: Sequence[str], most: int = 4) -> str:
    left = len(names) - most
    return safe(", ".join(names[:most])) + (f" and {left} more" if left > 0 else "")


def goal_state(goal: Goal) -> str:
    if goal.state == PAUSED:
        return f"paused after {count(goal.rounds, 'round')}"
    return f"round {ROUNDS - goal.left + 1} of {ROUNDS}"


def goal_view(goal: Goal | None, seconds: float) -> RenderableType:
    if goal is None:
        text = Text(
            "No goal is set. The model works towards one by itself, round after round, until it is "
            f"met. After {ROUNDS} rounds it asks you.\n\n",
            style=MUTED,
        )
        for example in (
            "/goal findings as a table by service, with what each correction costs",
            "/goal every public resource, with its role and the command that closes it",
        ):
            text.append(f"{example}\n", style=INK)
        text.rstrip()
        return section("Goal", text)
    rows = [("Goal", goal.text), ("Now", goal_state(goal)), ("Since", f"{seconds:.0f}s")]
    rows += [("Missing", goal.missing)] if goal.missing else []
    ways = "/goal resume goes on, " if goal.state == PAUSED else "esc or /goal pause holds it, "
    return section("Goal", facts(rows), Text(f"\n{ways}/goal clear ends it.", style=MUTED))


def checks_view(citations: Citations, gaps: list[str]) -> Text | None:
    """What AWSherlock itself found when it checked a model's answer."""
    lines = Text()
    if citations.unbacked:
        lines.append("Not backed by a scan  ", style=f"bold {ALERT}")
        lines.append(", ".join(citations.unbacked) + "\n", style=INK)
    if citations.explained_only:
        lines.append("Explained, not found  ", style=MUTED)
        lines.append(", ".join(citations.explained_only) + "\n", style=INK)
    if gaps:
        services = sorted({gap.split(":", 1)[0] for gap in gaps})
        lines.append("Not fully checked  ", style=MUTED)
        lines.append(safe(", ".join(services)), style=INK)
        lines.append("  /coverage explains why", style=MUTED)
    lines.rstrip()
    return lines if lines.plain else None


def _named(rows: Sequence[tuple[str, str]]) -> Table:
    """Commands or keys with what they do. One width, so that all groups are in line."""
    table = Table.grid(padding=(0, 3, 0, 0))
    table.add_column(style=f"bold {PURPLE}", no_wrap=True, min_width=10)
    table.add_column(style=MUTED)
    for name, meaning in rows:
        table.add_row(name, meaning)
    return table


def help_view(everything: bool = False) -> RenderableType:
    """The commands for every day, or all of them in groups with the keys."""
    question = Text("\nAnything else you type is a question for your model.", style=MUTED)
    if not everything:
        others = sum(len(rows) for _, rows in GROUPS)
        rest = f" shows the other {others} commands and the keys."
        more = Text.assemble(("\n/help all", f"bold {PURPLE}"), (rest, MUTED))
        return section("Every day", _named(DAILY), question, more)
    parts: list[RenderableType] = [_named(DAILY)]
    for title, rows in (*GROUPS, ("Keys", KEYS)):
        parts += [Text(f"\n{title}", style=f"bold {INK}"), _named(rows)]
    return section("Every day", *parts, question)


def plan_items(plans: list[Plan]) -> list[PlanItem]:
    """What a number chooses: each plan that is ready, followed by its models."""
    items = []
    for plan in sorted(plans, key=lambda plan: plan.billed):
        if plan.ready:
            items.append(PlanItem(plan, None))
            items += [PlanItem(plan, model) for model in plan.models]
    return items


def models_view(
    plans: list[Plan], items: list[PlanItem], now: tuple[str | None, str | None], waiting: bool
) -> RenderableType:
    """Who can answer on this computer. A question that is waiting is sent after the choice."""
    lines: list[RenderableType] = [
        Text(
            (
                "Choose who answers. Your question is sent after that."
                if waiting
                else "Choose who answers your questions. Scans and findings need nobody."
            ),
            style=INK,
        )
    ]

    def group(title: str, billed: bool) -> None:
        table = Table.grid(padding=(0, 2, 0, 0))
        table.add_column(justify="right", style=MUTED, min_width=3)
        table.add_column(style=ORANGE, width=1)
        table.add_column(style=INK, no_wrap=True)
        table.add_column(style=MUTED)
        for number, item in enumerate(items, start=1):
            if item.plan.billed is not billed:
                continue
            model = item.model.model_id if item.model else None
            mark = DOTS if (item.plan.provider, model) == now else ""
            if item.model is None:
                name = Text(item.plan.title, style=f"bold {INK}")
                about = Text(safe(item.plan.plan), style=INK)
                if item.plan.note:
                    about.append(f"  {item.plan.note}", style=MUTED)
            else:
                name = Text(f"  {safe(item.model.name)}")
                about = Text(safe(item.model.about))
            table.add_row(str(number), mark, name, about)
        if table.row_count:
            lines.extend((Text(f"\n{title}", style=MUTED), table))

    group("Your plans", False)
    group("Billed by use", True)
    missing = [plan for plan in plans if not plan.ready]
    if missing:
        table = Table.grid(padding=(0, 2, 0, 0))
        table.add_column(min_width=6)  # In line with the names above.
        table.add_column(style=MUTED, no_wrap=True)
        table.add_column(style=MUTED, overflow="fold")
        for plan in missing:
            table.add_row("", plan.title, safe(plan.note))
        lines.extend((Text("\nNot ready", style=MUTED), table))
    ending = "Type a number. /model none turns questions off."
    lines.append(Text(f"\n{ending} AWSherlock never sees your sign-in.", style=MUTED))
    return section("Model", *lines)


def claude_view(waiting: bool) -> RenderableType:
    """What a yes to Claude Code means, before anything is opened or sent."""
    rows = [
        ("What happens", "Each question opens Claude Code, which asks it with AWSherlock's tools."),
        ("The answer", "Type /exit there when it is ready. It comes back to this page."),
        ("What is sent", "Findings, account IDs, ARNs and resource names. Never secret values."),
        ("What it uses", "Your own sign-in in Claude Code, for example your Claude plan."),
        ("Why it opens", "Anthropic does not clearly allow a plan to be used in the background."),
    ]
    lines = [
        Text("Send your questions to Claude Code?\n", style=INK),
        facts(rows),
        Text("\nIn a new folder Claude Code first asks whether you trust it.", style=MUTED),
        Text(
            ("Your question is sent after a yes. " if waiting else "") + "Type yes or no.",
            style=f"bold {INK}",
        ),
    ]
    return section("Claude Code", *lines)


def notice(text: str, *, problem: bool = False) -> Text:
    """A one-line result. Problems carry a word, not only a color."""
    line = Text()
    line.append("Problem  " if problem else "Done  ", style=f"bold {ALERT}" if problem else MUTED)
    line.append(terminal_text(text, multiline=True), style=INK)
    return line


def indented(body: RenderableType) -> Padding:
    return Padding(body, (0, 0, 0, 3))  # In line with the text a person typed.
