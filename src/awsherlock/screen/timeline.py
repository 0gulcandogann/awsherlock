"""Since when each finding has been there, from a short note of every scan.

A note holds what was looked at and which findings there were, without their evidence. Notes are
written only when somebody lets AWSherlock keep sessions, and /keep off deletes them too. A finding
counts as gone only after a scan that looked for it and read its service completely.
"""

from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime
from hashlib import sha256
import json
from pathlib import Path
import shutil

from awsherlock.accepted import write_private
from awsherlock.agent.session import Scan
from awsherlock.regional import GLOBAL_SERVICES
from awsherlock.registry import check_specs
from awsherlock.screen import night

MOST = 300  # Notes for one account; one for each region of a scan.
SEEN, ABSENT, UNKNOWN = "seen", "absent", "unknown"
OPEN, GONE, UNCLEAR = "open", "gone", "unclear"


@dataclass(frozen=True)
class Story:
    """One finding on one resource, over all scans that could tell something about it."""

    check_id: str
    title: str
    severity: str
    service: str
    region: str | None
    resource_id: str
    state: str
    since: datetime  # The first scan that saw it, after the last one that did not.
    exact: bool  # Whether an earlier scan looked and did not see it.
    last: datetime  # The last scan that saw it.
    gone: datetime | None  # The first one after that which did not.
    before: int  # How often it had been gone already.
    marks: tuple[str, ...]

    @property
    def key(self) -> tuple[str, str, str]:
        return self.check_id, self.region or "", self.resource_id


def _folder() -> Path:
    return night.SETTINGS.with_name("timeline")


def _path(account_id: str) -> Path:
    return _folder() / f"{sha256(account_id.encode()).hexdigest()[:16]}.json"


def forget() -> None:
    if _folder().is_dir():
        shutil.rmtree(_folder())


def _note(scan: Scan, at: str) -> dict:
    services = {row["service"]: row["status"] for row in scan.report.coverage}
    return {
        "scan_id": scan.snapshot.metadata.scan_id,
        "at": at,
        "region": scan.snapshot.metadata.region,
        "services": services,
        "checks": sorted(check.identifier for check in check_specs() if check.service in services),
        "findings": [
            [
                finding.id,
                finding.title,
                finding.severity.value,
                finding.service,
                finding.region,
                finding.resource_id,
            ]
            for finding in scan.report.findings
        ],
    }


def _read(account_id: str) -> tuple[list[dict], bool]:
    """The notes, the oldest first, and whether earlier sessions are in them.

    A file that cannot be read is as good as none.
    """
    try:
        content = json.loads(_path(account_id).read_text(encoding="utf-8"))
        found = content["notes"]
        if content["schema_version"] != 1:
            raise ValueError
        for note in found:
            datetime.fromisoformat(note["at"])
            if not all(isinstance(note[name], list) for name in ("checks", "findings")):
                raise ValueError
            if not isinstance(note["services"], dict) or any(
                len(row) != 6 for row in note["findings"]
            ):
                raise ValueError
        found.sort(key=lambda note: datetime.fromisoformat(note["at"]))
        return found, content["with_sessions"] is True
    except (OSError, ValueError, TypeError, KeyError):
        return [], False


def _write(account_id: str, found: list[dict], with_sessions: bool) -> bool:
    found = sorted(found, key=lambda note: datetime.fromisoformat(note["at"]))[-MOST:]
    try:
        _folder().mkdir(parents=True, exist_ok=True)
        content = {"schema_version": 1, "with_sessions": with_sessions, "notes": found}
        write_private(_path(account_id), content)
    except OSError:
        return False
    return True


def notes(account_id: str) -> list[dict]:
    return _read(account_id)[0]


def wants_sessions(account_id: str) -> bool:
    """Whether scans of sessions from before there were notes still have to be noted."""
    return not _read(account_id)[1]


def has_sessions(account_id: str) -> None:
    _write(account_id, notes(account_id), True)


def add(scans: Iterable[Scan]) -> bool:
    """Note scans that are not noted yet. Those of one call count as one moment."""
    by_account: dict[str, list[Scan]] = {}
    for scan in scans:
        by_account.setdefault(scan.snapshot.metadata.account_id, []).append(scan)
    for account_id, group in by_account.items():
        found, with_sessions = _read(account_id)
        known = {note["scan_id"] for note in found}
        new = [scan for scan in group if scan.snapshot.metadata.scan_id not in known]
        if not new:
            continue
        at = min(scan.snapshot.metadata.started_at for scan in new).isoformat()
        if not _write(account_id, [*found, *(_note(scan, at) for scan in new)], with_sessions):
            return False
    return True


def _tells(note: dict, check_id: str, service: str) -> str:
    """What a scan without this finding says about it."""
    looked = note["services"].get(service) == "COMPLETE" and check_id in note["checks"]
    return ABSENT if looked else UNKNOWN


def stories(account_id: str) -> list[Story]:
    found = notes(account_id)
    places: dict[tuple, tuple[list, str | None]] = {}  # The last words about each finding.
    seen: dict[tuple, set[int]] = {}
    for number, note in enumerate(found):
        for row in note["findings"]:
            check_id, _, _, service, region, resource_id = row
            where = None if service in GLOBAL_SERVICES else note["region"]
            key = check_id, region, resource_id, where
            places[key] = row, where
            seen.setdefault(key, set()).add(number)
    result: dict[tuple[str, str, str], Story] = {}
    for key, (row, where) in places.items():
        check_id, title, severity, service, region, resource_id = row
        moments: dict[str, str] = {}  # The regions of one scan are one moment.
        for number, note in enumerate(found):
            if service not in note["services"] or (where is not None and note["region"] != where):
                continue
            says = SEEN if number in seen[key] else _tells(note, check_id, service)
            told = moments.get(note["at"])
            if told is None or says == SEEN or (says == ABSENT and told == UNKNOWN):
                moments[note["at"]] = says
        story = _story(check_id, title, severity, service, region, resource_id, moments)
        other = result.get(story.key)  # A trail for all regions is found in each of them.
        if other is None or len(other.marks) < len(story.marks):
            result[story.key] = story
    return list(result.values())


def _story(
    check_id: str,
    title: str,
    severity: str,
    service: str,
    region: str | None,
    resource_id: str,
    moments: dict[str, str],
) -> Story:
    since = last = gone = None
    exact, before = False, 0
    looked = False  # Whether any scan so far looked and did not see it.
    for stamp, says in moments.items():
        at = datetime.fromisoformat(stamp)
        if says == ABSENT:
            looked = True
            gone = gone or (at if last is not None else None)
        elif says == SEEN:
            if since is None or gone is not None:
                before += since is not None
                since, exact, gone = at, looked, None
            last = at
    newest = next(reversed(moments.values()))
    state = GONE if gone is not None else OPEN if newest == SEEN else UNCLEAR
    assert since is not None and last is not None  # Somebody saw it, or it had no story.
    return Story(
        check_id,
        title,
        severity,
        service,
        region,
        resource_id,
        state,
        since,
        exact,
        last,
        gone,
        before,
        tuple(moments.values()),
    )
