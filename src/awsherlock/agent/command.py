"""Terminal behavior of `awsherlock agent`: setup, conversation and honest output."""

from collections.abc import Sequence
import importlib.util
from pathlib import Path
import sys

import boto3
from botocore.exceptions import BotoCoreError
from rich.markdown import Markdown
import typer

from awsherlock.agent.citations import check_citations
from awsherlock.agent.session import AgentError, AgentSession
from awsherlock.aws.context import ScanContext
from awsherlock.aws.session import SessionError, create_scan_context, verify_account_id
from awsherlock.branding import terminal_banner, terminal_text
from awsherlock.snapshot import SnapshotError, read_snapshot
from awsherlock.terminal import CYAN, ORANGE, RED, YELLOW, Console, message

_MAX_GAPS = 8
_ACTIVITY = {
    "list_findings": "Reading findings",
    "get_finding": "Reading a finding",
    "list_leads": "Reading leads",
    "get_investigation": "Reading a lead's evidence",
    "get_coverage": "Checking coverage",
    "describe_check": "Looking up a check",
    "scan_workflows": "Reading workflow files",
}


def _missing_extra(module: str, extra: str) -> bool:
    if importlib.util.find_spec(module) is not None:
        return False
    message("This command is an optional extra. Install it with:", style=YELLOW, err=True)
    message(f'  pipx install --force "awsherlock[{extra}]"', err=True)
    return True


def _show_setup_error(error: Exception) -> None:
    if isinstance(error, BotoCoreError):
        text = "Could not read the AWS profile configuration."
    elif isinstance(error, OSError):
        text = "Could not read the snapshot file."
    else:
        text = terminal_text(str(error))
    message(f"Error: {text}", style=RED, err=True)


def tool_activity(name: str, arguments: dict) -> str:
    """Describe a tool call in a few safe words."""
    if name == "run_scan":
        parts = [arguments.get("services"), arguments.get("regions")]
        services, regions = (
            ", ".join(map(str, part)) if isinstance(part, list) else "" for part in parts
        )
        text = f"Scanning {services}" + (f" in {regions}" if regions else "")
    else:
        text = _ACTIVITY.get(name, "Working")
    return terminal_text(text)


def _show_tool(name: str, arguments: dict) -> None:
    message(f"  {tool_activity(name, arguments)} ...", style=CYAN, err=True)


def _print_answer(text: str) -> None:
    safe = terminal_text(text, multiline=True)
    console = Console()
    if console.is_terminal:
        console.print(Markdown(safe, hyperlinks=False))
    else:
        encoding = getattr(sys.stdout, "encoding", None) or "utf-8"
        typer.echo(safe.encode(encoding, "replace").decode(encoding))


def _print_checks(text: str, session: AgentSession) -> None:
    """Printed by code, so they appear even when the model leaves them out."""
    citations = check_citations(text, session)
    if citations.unbacked:
        message(f"\nNot backed by a scan result: {', '.join(citations.unbacked)}", style=RED)
    if citations.explained_only:
        message(
            f"\nExplained only, not found in a scan: {', '.join(citations.explained_only)}",
            style=YELLOW,
        )
    gaps = session.gaps()
    if gaps:
        message("\nNot fully checked:", style=YELLOW)
        for gap in gaps[:_MAX_GAPS]:
            message(f"  {terminal_text(gap)}", style=YELLOW)
        if len(gaps) > _MAX_GAPS:
            message(f"  and {len(gaps) - _MAX_GAPS} more", style=YELLOW)


def _answer(agent, session: AgentSession, question: str) -> int:
    try:
        answer = agent.ask(question)
    except AgentError as error:
        message(f"Error: {terminal_text(str(error))}", style=RED, err=True)
        return 1
    if answer.text:
        _print_answer(answer.text)
        _print_checks(answer.text, session)
    if answer.stopped is not None:
        message(terminal_text(answer.stopped), style=YELLOW, err=True)
    turns = "1 model turn" if answer.turns == 1 else f"{answer.turns} model turns"
    message(f"\n{turns}, {answer.tokens:,} tokens", style="dim", err=True)
    return 0 if answer.stopped is None else 1


def _converse(agent, session: AgentSession) -> int:
    message("Ask a question. Type exit to leave.", err=True)
    while True:
        try:
            question = input("\n> ").strip()
        except EOFError:
            return 0
        if question.lower() in {"exit", "quit"}:
            return 0
        if question:
            _answer(agent, session, question)


def open_session(
    *,
    profile: str | None,
    regions: Sequence[str] | None,
    snapshot_path: Path | None,
    expect_account: str | None,
    max_scans: int | None = 3,
    workflows: Path | None = None,
) -> AgentSession:
    """Choose the allowed scope without contacting AWS; sign-in waits for the first scan."""
    if snapshot_path is not None:
        snapshot = read_snapshot(snapshot_path)
        if expect_account is not None:
            verify_account_id(snapshot.metadata.account_id, expect_account)
        return AgentSession(snapshot=snapshot, workflow_root=workflows)
    selected = list(regions or [])
    if not selected:
        configured = boto3.Session(profile_name=profile).region_name
        if not configured:
            raise AgentError("No region is configured. Choose one with --regions.")
        selected = [configured]

    def connect() -> ScanContext:
        return create_scan_context(profile, region=selected[0], expect_account=expect_account)

    return AgentSession(
        connect=connect, regions=selected, max_scans=max_scans, workflow_root=workflows
    )


def _model_region(session: AgentSession, profile: str | None) -> str:
    region = (
        session.regions[0] if session.regions else boto3.Session(profile_name=profile).region_name
    )
    if not region:
        raise AgentError("No region is configured for Amazon Bedrock. Use --model-region.")
    return region


def run_agent(
    question: str | None,
    *,
    profile: str | None = None,
    regions: Sequence[str] | None = None,
    snapshot_path: Path | None = None,
    expect_account: str | None = None,
    workflows: Path | None = None,
    provider: str = "bedrock",
    model: str | None = None,
    model_profile: str | None = None,
    model_region: str | None = None,
    max_turns: int = 15,
) -> int:
    """Answer one question, or hold a conversation, and return the exit code."""
    if _missing_extra("anthropic", "agent"):
        return 1
    from awsherlock.agent import loop

    try:
        session = open_session(
            profile=profile,
            regions=regions,
            snapshot_path=snapshot_path,
            expect_account=expect_account,
            workflows=workflows,
        )
        bedrock_profile = model_profile or profile
        if provider == "anthropic":
            region, destination = None, "the Anthropic API"
        else:
            region = model_region or _model_region(session, bedrock_profile)
            destination = f"Amazon Bedrock ({region})"
        client = loop.create_client(profile=bedrock_profile, region=region)
        agent = loop.AgentLoop(
            session,
            client,
            model=model or loop.default_model(region),
            max_turns=max_turns,
            on_tool=_show_tool,
        )
        if question is None and Console(stderr=True).is_terminal:
            message(terminal_banner(), style=ORANGE, err=True)
        message(
            "Findings, account IDs, ARNs and resource names are sent to a model through "
            f"{destination}. Secret values are never collected.",
            style=YELLOW,
            err=True,
        )
        if question is not None:
            return _answer(agent, session, question)
        return _converse(agent, session)
    except KeyboardInterrupt:
        message("\nCancelled.", style=YELLOW, err=True)
        return 130
    except (AgentError, SessionError, SnapshotError, BotoCoreError, OSError) as error:
        _show_setup_error(error)
        return 1


def run_server(
    *,
    profile: str | None = None,
    regions: Sequence[str] | None = None,
    snapshot_path: Path | None = None,
    expect_account: str | None = None,
    workflows: Path | None = None,
) -> int:
    """Serve the tools over stdio until the client disconnects."""
    if _missing_extra("mcp", "mcp"):
        return 1
    from awsherlock.agent import server

    try:
        # The server cannot tell questions apart, so the client's tool approval is the limit.
        session = open_session(
            profile=profile,
            regions=regions,
            snapshot_path=snapshot_path,
            expect_account=expect_account,
            workflows=workflows,
            max_scans=None,
        )
        server.serve(session)
    except KeyboardInterrupt:
        return 130
    except (AgentError, SessionError, SnapshotError, BotoCoreError, OSError) as error:
        _show_setup_error(error)
        return 1
    return 0
