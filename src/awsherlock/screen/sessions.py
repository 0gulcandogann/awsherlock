"""Sessions kept on this computer, so that somebody can go on where they stopped.

A session holds scans, questions and answers. They name accounts, roles and other resources, so
nothing is written before a clear yes, and /keep off deletes everything that was.
"""

from collections.abc import Iterable
from dataclasses import asdict, dataclass, field
from datetime import datetime
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import secrets
import shutil

from awsherlock.screen import night
from awsherlock.snapshot import Snapshot, SnapshotError, snapshot_from_dict

MOST = 20
_ID = re.compile(r"\d{8}-\d{6}-[0-9a-f]{4}")
_UNREADABLE = (OSError, ValueError, TypeError, KeyError, SnapshotError)


def _new_id() -> str:
    return f"{datetime.now():%Y%m%d-%H%M%S}-{secrets.token_hex(2)}"


@dataclass
class Session:
    """What the list shows, and the conversation. The scans are in a file next to it."""

    profile: str | None = None
    regions: list[str] = field(default_factory=list)
    snapshot_name: str | None = None  # Set when a saved file was open instead of AWS.
    account: str = ""
    findings: int = 0
    provider: str | None = None
    model: str | None = None
    exchanges: list[list[str]] = field(default_factory=list)  # Questions with their answers.
    session_id: str = field(default_factory=_new_id)
    saved: float = 0.0  # When it was written last. Taken from the file.

    @property
    def title(self) -> str:
        if self.exchanges:
            return " ".join(self.exchanges[0][0].split())
        return f"{self.findings} finding{'' if self.findings == 1 else 's'}, no question yet"


def _folder() -> Path:
    return night.SETTINGS.with_name("sessions")


def _old_folder() -> Path:
    """Where v0.17 to v0.19 kept one scan for each profile."""
    return night.SETTINGS.with_name("scans")


def is_on() -> bool:
    return night.setting("keep") is True


def is_undecided() -> bool:
    return night.setting("keep") is None


def turn(on: bool) -> bool:
    """Whether the choice could be written, and with it all sessions deleted when it is off."""
    if not night.write_setting("keep", on):
        return False
    if on:
        return True
    try:
        for folder in (_folder(), _old_folder()):
            if folder.is_dir():
                shutil.rmtree(folder)
    except OSError:
        return False
    return True


def _write(path: Path, content: object) -> None:
    """Readable only by its owner, and replaced in one step so that no half file is left."""
    new = path.with_suffix(".new")
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    with os.fdopen(os.open(new, flags, 0o600), "w", encoding="utf-8") as output:
        json.dump(content, output, allow_nan=False)
    new.replace(path)


def _heads() -> list[Path]:
    """The newest first."""
    found = [path for path in _folder().glob("*.json") if _ID.fullmatch(path.stem)]
    return sorted(found, key=lambda path: (path.stat().st_mtime, path.stem), reverse=True)


def save(session: Session, snapshots: Iterable[Snapshot] | None = None) -> bool:
    """Write a session. Its scans are written only when they are given, because they are large."""
    try:
        _folder().mkdir(parents=True, exist_ok=True)
        head = _folder() / f"{session.session_id}.json"
        if snapshots is not None:
            _write(head.with_suffix(".scans"), [snapshot.to_dict() for snapshot in snapshots])
        content = asdict(session)
        del content["saved"]
        _write(head, content)
        for old in _heads()[MOST:]:
            old.with_suffix(".scans").unlink(missing_ok=True)
            old.unlink()
    except OSError:
        return False
    return True


def _read(path: Path) -> Session:
    data = json.loads(path.read_text(encoding="utf-8"))
    session = Session(**data, saved=path.stat().st_mtime)
    texts = (
        session.account,
        *session.regions,
        *(text for pair in session.exchanges for text in pair),
    )
    optional = (session.profile, session.snapshot_name, session.provider, session.model)
    if (
        session.session_id != path.stem
        or type(session.findings) is not int
        or any(not isinstance(text, str) for text in texts)
        or any(text is not None and not isinstance(text, str) for text in optional)
        or any(len(pair) != 2 for pair in session.exchanges)
    ):
        raise ValueError("Not a session")
    return session


def listed() -> list[Session]:
    """The newest first. A file that cannot be read is left out."""
    found = []
    try:
        for path in _heads():
            try:
                found.append(_read(path))
            except _UNREADABLE:
                continue
    except OSError:
        return []
    return found


def newest_age(now: float) -> float | None:
    """Seconds since the last session, or None without one."""
    try:
        heads = _heads() if is_on() else []
        return max(0.0, now - heads[0].stat().st_mtime) if heads else None
    except OSError:
        return None


def _snapshots(path: Path) -> list[Snapshot]:
    """Validated like every other snapshot file. An unusable one is as good as none."""
    try:
        return [snapshot_from_dict(entry) for entry in json.loads(path.read_text(encoding="utf-8"))]
    except _UNREADABLE:
        return []


def scans(session: Session) -> list[Snapshot]:
    if _ID.fullmatch(session.session_id) is None:
        return []
    return _snapshots(_folder() / f"{session.session_id}.scans")


def old_scan(profile: str | None) -> list[Snapshot]:
    """The one scan that an older version kept for this profile."""
    name = sha256((profile or "").encode()).hexdigest()[:16]
    return _snapshots(_old_folder() / f"{name}.json")
