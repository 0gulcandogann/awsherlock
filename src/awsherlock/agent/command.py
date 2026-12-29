"""What the screen and `awsherlock mcp` share: opening a scope and naming the tools."""

from collections.abc import Sequence
import importlib.util
from pathlib import Path

from botocore.exceptions import BotoCoreError

from awsherlock.aws.sdk import boto3
from awsherlock.agent.exchange import load, save
from awsherlock.agent.session import AgentError, AgentSession
from awsherlock.aws.context import ScanContext
from awsherlock.aws.session import SessionError, create_scan_context, verify_account_id
from awsherlock.branding import terminal_text
from awsherlock.snapshot import SnapshotError, read_snapshot
from awsherlock.terminal import problem

DESTINATIONS = {
    "bedrock": "Amazon Bedrock",
    "anthropic": "the Anthropic API",
    "codex": "OpenAI Codex",
    "kiro": "Kiro",
}
ANSWERERS = {**DESTINATIONS, "claude": "Claude Code"}
_ACTIVITY = {
    "list_findings": "Reading findings",
    "get_finding": "Reading a finding",
    "get_fix": "Looking up the fix",
    "list_paths": "Looking for ways to become administrator",
    "get_role": "Looking at a role",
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
    problem(
        f"The {module} package is missing.",
        ("pipx install --force awsherlock", "repairs the installation."),
    )
    return True


def _show_setup_error(error: Exception) -> None:
    if isinstance(error, BotoCoreError):
        text = "Could not read the AWS profile configuration."
    elif isinstance(error, OSError):
        text = "Could not read the snapshot file."
    else:
        text = str(error)
    problem(text)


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
