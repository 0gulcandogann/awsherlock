"""Terminal behavior of `awsherlock agent`: setup, conversation and honest output."""

from collections.abc import Sequence
import importlib.util
from pathlib import Path
import sys

from botocore.exceptions import BotoCoreError
from rich.markdown import Markdown
import typer

from awsherlock.aws.sdk import boto3
from awsherlock.agent.citations import check_citations
from awsherlock.agent.exchange import load, save
from awsherlock.agent.session import AgentError, AgentSession
from awsherlock.agent.subscription import AGENTS, open_claude
from awsherlock.aws.context import ScanContext
from awsherlock.aws.session import SessionError, create_scan_context, verify_account_id
from awsherlock.branding import terminal_banner, terminal_text
from awsherlock.snapshot import SnapshotError, read_snapshot
from awsherlock.terminal import CYAN, ORANGE, RED, YELLOW, Console, message

DESTINATIONS = {
    "bedrock": "Amazon Bedrock",
    "anthropic": "the Anthropic API",
    "codex": "OpenAI Codex",
    "kiro": "Kiro",
}
_MAX_GAPS = 8
_ACTIVITY = {
    "list_findings": "Reading findings",
    "get_finding": "Reading a finding",
    "get_fix": "Looking up the fix",
    "list_paths": "Looking for ways to become administrator",
    "list_leads": "Reading leads",
    "get_investigation": "Reading a lead's evidence",
    "get_coverage": "Checking coverage",
    "describe_check": "Looking up a check",
    "scan_workflows": "Reading workflow files",
    "measure_load": "Measuring load",
}


def _missing_package(module: str) -> bool:
    if importlib.util.find_spec(module) is not None:
        return False
    message(f"The {module} package is missing. Repair the installation with:", err=True)
    message("  pipx install --force awsherlock", err=True)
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
    message(f"\n{answer.usage}", style="dim", err=True)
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
        connect=connect,
        regions=selected,
        max_scans=max_scans,
        workflow_root=workflows,
        profile=profile,
        expect_account=expect_account,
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
    subscription = provider in AGENTS
    if _missing_package("mcp" if subscription else "anthropic"):
        return 1

    try:
        session = open_session(
            profile=profile,
            regions=regions,
            snapshot_path=snapshot_path,
            expect_account=expect_account,
            workflows=workflows,
        )
        if subscription:
            agent = AGENTS[provider](session, model=model, on_tool=_show_tool)
            destination = f"{DESTINATIONS[provider]}, using your {agent.source}"
        else:
            from awsherlock.agent import loop

            bedrock_profile = model_profile or profile
            region = None
            if provider == "bedrock":
                region = model_region or _model_region(session, bedrock_profile)
            destination = DESTINATIONS[provider] + (f" ({region})" if region else "")
            agent = loop.AgentLoop(
                session,
                loop.create_client(profile=bedrock_profile, region=region),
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


def run_claude(
    *,
    profile: str | None = None,
    regions: Sequence[str] | None = None,
    snapshot_path: Path | None = None,
    expect_account: str | None = None,
    workflows: Path | None = None,
) -> int:
    """Open the user's own Claude Code with the read-only tools attached."""
    if _missing_package("mcp"):
        return 1
    try:
        session = open_session(
            profile=profile,
            regions=regions,
            snapshot_path=snapshot_path,
            expect_account=expect_account,
            max_scans=None,
            workflows=workflows,
        )
        return open_claude(session)
    except KeyboardInterrupt:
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
    session_dir: Path | None = None,
    max_scans: int | None = None,
) -> int:
    """Serve the tools over stdio until the client disconnects."""
    if _missing_package("mcp"):
        return 1
    from awsherlock.agent import server

    try:
        # The server cannot tell questions apart. Without a limit, tool approval is the limit.
        if session_dir is not None and regions is None:
            session = AgentSession(workflow_root=workflows)
        else:
            session = open_session(
                profile=profile,
                regions=regions,
                snapshot_path=snapshot_path,
                expect_account=expect_account,
                workflows=workflows,
                max_scans=max_scans,
            )
        if session_dir is None:
            server.serve(session)
        else:
            load(session, session_dir)
            server.serve(session, lambda: save(session, session_dir), session_dir)
    except KeyboardInterrupt:
        return 130
    except (AgentError, SessionError, SnapshotError, BotoCoreError, OSError) as error:
        _show_setup_error(error)
        return 1
    return 0
