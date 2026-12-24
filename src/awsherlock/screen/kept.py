"""The last scan of each profile, kept on this computer if the person asked for it.

A scan names accounts, roles and other resources, so nothing is written before /keep on, and
/keep off deletes what was written.
"""

from hashlib import sha256
import json
import os
from pathlib import Path

from awsherlock.screen import night
from awsherlock.snapshot import Snapshot, SnapshotError, snapshot_from_dict


def _folder() -> Path:
    return night.SETTINGS.with_name("scans")


def _file(profile: str | None) -> Path:
    # A profile can have any name, a file cannot.
    return _folder() / f"{sha256((profile or '').encode()).hexdigest()[:16]}.json"


def is_on() -> bool:
    return night.setting("keep") is True


def turn(on: bool) -> bool:
    """Whether the choice could be written, and with it all scans deleted when it is off."""
    if not night.write_setting("keep", on):
        return False
    if on:
        return True
    try:
        for path in _folder().glob("*"):
            path.unlink()
        if _folder().is_dir():
            _folder().rmdir()
    except OSError:
        return False
    return True


def save(profile: str | None, snapshots: list[Snapshot]) -> bool:
    """Replace the scan before in one step, so that no half written one is left."""
    path = _file(profile)
    new = path.with_suffix(".new")
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
        with os.fdopen(os.open(new, flags, 0o600), "w", encoding="utf-8") as output:
            json.dump([snapshot.to_dict() for snapshot in snapshots], output, allow_nan=False)
        new.replace(path)
    except OSError:
        return False
    return True


def age(profile: str | None, now: float) -> float | None:
    """Seconds since the kept scan, or None without one."""
    try:
        return max(0.0, now - _file(profile).stat().st_mtime) if is_on() else None
    except OSError:
        return None


def load(profile: str | None) -> list[Snapshot]:
    """Validated like every other snapshot file. An unusable one is as good as none."""
    try:
        entries = json.loads(_file(profile).read_text(encoding="utf-8"))
        return [snapshot_from_dict(entry) for entry in entries]
    except (OSError, ValueError, TypeError, SnapshotError):
        return []
