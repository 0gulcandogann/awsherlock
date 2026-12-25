"""The help pages, in the words and colors of the screen."""

import sys
from typing import Any

from rich.console import Group, RenderableType
from rich.padding import Padding
from rich.table import Table
from rich.text import Text
import typer
from typer.core import TyperArgument, TyperCommand, TyperGroup, TyperOption

from awsherlock import __version__
from awsherlock.branding import terminal_text
from awsherlock.screen.theme import MUTED, ORANGE, PURPLE
from awsherlock.terminal import Console, Indented, problem

_DOCS = "https://github.com/0gulcandogann/awsherlock/blob/main/docs/reference.md"
_ON_THE_SCREEN = (
    ("/scan", "Scan the account, read-only"),
    ("/leads", "Findings that belong together on one resource and its role"),
    ("/cicd", "Who can start your GitHub workflows, and the AWS role each one enters"),
    ("/fix 3", "Commands that correct finding 3"),
    ("/help", "Everything else"),
)
_WORDS = {  # What to write after an option.
    "--profile": "NAME",
    "--role": "ARN",
    "--role-session-name": "NAME",
    "--external-id": "ID",
    "--region": "REGION",
    "--regions": "REGIONS",
    "--expect-account": "ACCOUNT",
    "--services": "SERVICES",
    "--checks": "CHECKS",
    "--resources": "RESOURCES",
    "--output": "FORMAT",
    "--fail-on": "LEVEL",
    "--report-file": "FILE",
    "--save-snapshot": "FILE",
    "--snapshot": "FILE",
    "--workflows": "FOLDER",
    "--max-workers": "N",
    "--timeout": "SECONDS",
    "--connect-timeout": "SECONDS",
    "--read-timeout": "SECONDS",
}
_EXAMPLES = {
    "scan": (
        "scan --profile production --fail-on high > findings.json",
        "scan --regions eu-central-1,us-east-1 --output sarif --report-file findings.sarif",
    ),
    "cicd": ("cicd . --fail-on high > pipelines.json",),
    "mcp": ("mcp --profile production --regions eu-central-1",),
}
_CODES = (
    "Exit code 1: something could not be read, so no finding means nothing. 3: --fail-on found "
    "something. People get this on the screen: awsherlock"
)
_MOVED = {  # Commands of earlier versions, and where they are now.
    "leads": "/leads",
    "paths": "/paths",
    "cis": "/cis",
    "fix": "/fix",
    "diff": "/diff",
    "coverage": "/coverage",
    "load": "/load",
    "claude": "/claude",
    "agent": "a question",
    "snapshot": "/save",
    "profiles": "/profile",
    "whoami": "/profile",
    "guide": "/scan",
    "history": "/history",
    "investigate": "/leads",
}
_GONE = {"identities"}


def name() -> Text:
    return Text.assemble(("AWS", f"bold {ORANGE}"), ("herlock", f"bold {PURPLE}"))


def _rows(rows: list[tuple[str, str]] | tuple[tuple[str, str], ...], width: int) -> Table:
    """Names and their meaning. One width for the whole page keeps the columns in line."""
    table = Table.grid(padding=(0, 2, 0, 0))
    table.add_column(style=f"bold {PURPLE}", min_width=width, no_wrap=True)
    table.add_column(overflow="fold")
    for first, second in rows:
        table.add_row(Text(first), Text(second))
    return table


def _part(title: str, body: RenderableType) -> list[RenderableType]:
    return [Text(f"\n{title}", style=MUTED), Padding(body, (0, 0, 0, 2))]


def _show(*parts: RenderableType) -> None:
    Console().print(Indented(Group(Text(), *parts, Text())), end="")


def show_facts(title: str, rows: list[tuple[str, str]]) -> None:
    table = Table.grid(padding=(0, 3, 0, 0))
    table.add_column(style=MUTED, no_wrap=True)
    table.add_column(overflow="fold")
    for key, value in rows:
        table.add_row(Text(key), Text(terminal_text(value)))
    _show(Text(title, style="bold"), Text(), table)


def _option(option: TyperOption) -> tuple[str, str]:
    names = ", ".join(sorted(option.opts, key=len))
    if not option.is_flag:
        names += f" {_WORDS.get(max(option.opts, key=len), 'VALUE')}"
    return names, (option.help or "").rstrip(".")


def _options(command: TyperCommand | TyperGroup) -> dict[str, list[tuple[str, str]]]:
    groups: dict[str, list[tuple[str, str]]] = {}
    for option in command.params:
        if isinstance(option, TyperOption) and not option.hidden:
            title = option.rich_help_panel or "Options"
            groups.setdefault(title, []).append(_option(option))
    return groups


def _link() -> Text:
    return Text.assemble(("\nEverything in detail  ", MUTED), _DOCS)


def show_program(group: TyperGroup) -> None:
    options = _options(group)["Options"]
    rows = [("awsherlock", "Open the screen. Everything happens there"), *options]
    _show(
        Text.assemble(name(), (f" {__version__}", MUTED), f"  {group.help}\n"),
        Padding(_rows(rows, 14), (0, 0, 0, 2)),
        *_part("On the screen", _rows(_ON_THE_SCREEN, 14)),
        _link(),
    )


def show_command(called: str, command: TyperCommand) -> None:
    words = [f"[{a.name.upper()}]" for a in command.params if isinstance(a, TyperArgument)]
    parts: list[RenderableType] = [
        Text.assemble(("awsherlock ", MUTED), (called, "bold"), f" {' '.join(words)}"),
        Text(f"\n{command.help}"),
    ]
    lines = "\n".join(f"awsherlock {example}" for example in _EXAMPLES[called])
    parts += _part("For example", Text(lines, style=PURPLE))
    groups = _options(command)
    width = max(len(first) for rows in groups.values() for first, _ in rows)
    for title, rows in groups.items():
        parts += _part(title, _rows(rows, width))
    if called != "mcp":
        parts.append(Text(f"\n{_CODES}", style=MUTED))
    _show(*parts, _link())


class PlainCommand(TyperCommand):
    def format_help(self, ctx: Any, formatter: Any) -> None:
        show_command(self.name, self)


class RootHelpGroup(TyperGroup):
    def main(self, args: Any = None, *rest: Any, **options: Any) -> Any:
        # Typer has no other place for errors than its module, which takes a while to load. Without
        # anything typed after the name, there can be no such error.
        if sys.argv[1:] if args is None else args:
            _use_plain_errors()
        return super().main(args, *rest, **options)

    def format_help(self, ctx: Any, formatter: Any) -> None:
        show_program(self)

    def resolve_command(self, ctx: Any, args: list[str]) -> Any:
        """Commands of earlier versions say where they are now."""
        first = args[0]
        if first in _MOVED:
            problem(
                f"{first} is on the screen now.",
                ("awsherlock", f"opens it. Then type {_MOVED[first]}"),
            )
            ctx.exit(2)
        if first in _GONE:
            problem(f"{first} is not in this version. The screen does not have it yet.")
            ctx.exit(2)
        return super().resolve_command(ctx, args)


def show_usage_error(error: Any) -> None:
    """Instead of a box: what is wrong, and where to look."""
    context = getattr(error, "ctx", None)
    problem(
        error.format_message(),
        None if context is None else (f"{context.command_path} --help", "shows how."),
    )


def use_plain_pages(app: typer.Typer) -> None:
    """Give every command these pages."""
    for entry in app.registered_commands:
        entry.cls = PlainCommand


def _use_plain_errors() -> None:
    from typer import rich_utils

    rich_utils.rich_format_error = show_usage_error
    rich_utils.rich_abort_error = lambda: problem("Stopped.")
