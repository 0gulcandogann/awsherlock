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
from awsherlock.load.models import measurements_to_json, read_measurements
from awsherlock.snapshot import read_snapshot, write_snapshot

_STATE = "state.json"
_LOAD = "load.json"
_QUESTION = "question.txt"
_ANSWER = "answer.md"
_LONGEST_ANSWER = 100_000


def save(session: AgentSession, folder: Path) -> None:
    for scan_id, scan in session.scans.items():
        path = folder / f"{scan_id}.json"
        if not path.exists():
            write_snapshot(scan.snapshot, path)
    if session.loads:
        _replace(folder / _LOAD, measurements_to_json(list(session.loads.values())))
    state = {
        "used": session.used_scans(),
        "explained": sorted(session.explained),
        "workflow_checks": sorted(session.workflow_checks),
        "workflow_gaps": session.workflow_gaps,
        "used_loads": sorted(session.used_loads),
    }
    _replace(folder / _STATE, json.dumps(state))


def _replace(path: Path, text: str) -> None:
    """The other side may read at any time, so it must never see half a file."""
    temporary = path.with_suffix(".new")
    temporary.write_text(text, encoding="utf-8")
    temporary.replace(path)


def load(session: AgentSession, folder: Path) -> None:
    """Add scans the other side made, in order, so scan IDs stay the same on both sides."""
    while (path := folder / f"scan-{len(session.scans) + 1}.json").is_file():
        session.add_snapshot(read_snapshot(path))
    if (folder / _LOAD).is_file():
        for measurement in read_measurements(folder / _LOAD):
            session.loads[measurement.region] = measurement
    if (folder / _STATE).is_file():
        state = json.loads((folder / _STATE).read_text(encoding="utf-8"))
        for scan_id in state["used"]:
            session.get(scan_id)
        session.explained |= set(state["explained"])
        session.workflow_checks |= set(state["workflow_checks"])
        session.workflow_gaps = list(state["workflow_gaps"])
        session.used_loads |= set(state["used_loads"]) & set(session.loads)


def write_question(folder: Path, text: str) -> None:
    _replace(folder / _QUESTION, text)


def read_question(folder: Path) -> str | None:
    """What a program that was opened for one question should answer, if it was."""
    path = folder / _QUESTION
    return path.read_text(encoding="utf-8") if path.is_file() else None


def write_answer(folder: Path, text: str) -> None:
    _replace(folder / _ANSWER, text[:_LONGEST_ANSWER])


def read_answer(folder: Path) -> str | None:
    path = folder / _ANSWER
    text = path.read_text(encoding="utf-8").strip() if path.is_file() else ""
    return text or None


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
