"""Share one session between AWSherlock and the MCP server another program starts.

Both sides use a private temporary folder: saved snapshots plus a small state file.
"""

from collections.abc import Iterator
from contextlib import contextmanager
import json
from pathlib import Path
import shutil
import tempfile

from awsherlock.agent.session import AgentError, AgentSession
from awsherlock.snapshot import read_snapshot, write_snapshot

_STATE = "state.json"


def save(session: AgentSession, folder: Path) -> None:
    for scan_id, scan in session.scans.items():
        path = folder / f"{scan_id}.json"
        if not path.exists():
            write_snapshot(scan.snapshot, path)
    state = {
        "used": session.used_scans(),
        "explained": sorted(session.explained),
        "workflow_checks": sorted(session.workflow_checks),
        "workflow_gaps": session.workflow_gaps,
    }
    temporary = folder / f"{_STATE}.new"
    temporary.write_text(json.dumps(state), encoding="utf-8")
    temporary.replace(folder / _STATE)


def load(session: AgentSession, folder: Path) -> None:
    """Add scans the other side made, in order, so scan IDs stay the same on both sides."""
    while (path := folder / f"scan-{len(session.scans) + 1}.json").is_file():
        session.add_snapshot(read_snapshot(path))
    if (folder / _STATE).is_file():
        state = json.loads((folder / _STATE).read_text(encoding="utf-8"))
        for scan_id in state["used"]:
            session.get(scan_id)
        session.explained |= set(state["explained"])
        session.workflow_checks |= set(state["workflow_checks"])
        session.workflow_gaps = list(state["workflow_gaps"])


@contextmanager
def shared_folder(session: AgentSession) -> Iterator[Path]:
    """Hold the session's scans for one question or one visit, then delete them."""
    folder = Path(tempfile.mkdtemp(prefix="awsherlock-"))
    try:
        save(session, folder)
        yield folder
        try:
            load(session, folder)
        except (OSError, ValueError, KeyError, AgentError):
            raise AgentError("The scans made for this question could not be read back.") from None
    finally:
        shutil.rmtree(folder, ignore_errors=True)
