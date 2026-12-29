"""Findings a person knows about and lives with for now.

They stay in the scan, the reports, the leads and the benchmark. Only the list on the page leaves
them out, and after their last day they are back in it. Without a readable file nothing is hidden.
"""

from datetime import date, datetime, timedelta, timezone
import getpass
import json
import os
from pathlib import Path

from awsherlock.evaluation import Report
from awsherlock.models import Finding
from awsherlock.suppressions import (
    MOST,
    MOST_TEXT,
    SuppressionError,
    apply_suppressions,
    read_suppressions,
)

FILE = Path.home() / ".awsherlock" / "accepted.json"
DAYS = 90
MOST_DAYS = 365


def write_private(path: Path, content: object) -> None:
    """Readable only by its owner, and replaced in one step so that no half file is left."""
    new = path.with_suffix(".new")
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    with os.fdopen(os.open(new, flags, 0o600), "w", encoding="utf-8") as output:
        json.dump(content, output, allow_nan=False)
    new.replace(path)


def entries() -> list[dict]:
    """What was accepted. A file that cannot be read is an error and never an empty list."""
    return read_suppressions(FILE) if FILE.exists() else []


def _write(kept: list[dict]) -> None:
    try:
        FILE.parent.mkdir(exist_ok=True)
        write_private(FILE, {"schema_version": 1, "suppressions": kept})
    except OSError:
        raise SuppressionError("That could not be written to your home folder") from None


def covers(entry: dict, finding: Finding) -> bool:
    return (
        entry["check_id"] == finding.id
        and entry["account_id"] == finding.account_id
        and entry["region"] == finding.region
        and entry["resource_id"] in {finding.resource_id, finding.resource_arn}
    )


def _somebody() -> str:
    try:
        return getpass.getuser()[:MOST_TEXT] or "unknown"
    except (OSError, KeyError, ImportError):  # No login name, for example in a container.
        return "unknown"


def accept(finding: Finding, reason: str, days: int = DAYS) -> dict:
    """Write down why this finding is fine, instead of an earlier reason if there is one."""
    today = datetime.now(timezone.utc).date()
    entry = {
        "check_id": finding.id,
        "account_id": finding.account_id,
        "region": finding.region,
        "resource_id": finding.resource_arn or finding.resource_id,
        "owner": _somebody(),
        "reason": reason,
        "expires_on": (today + timedelta(days=days)).isoformat(),
    }
    kept = [old for old in entries() if not covers(old, finding)]
    if len(kept) >= MOST:
        raise SuppressionError(f"No more than {MOST} findings can be accepted")
    _write([*kept, entry])
    return entry


def take_back(entry: dict) -> None:
    _write([old for old in entries() if old != entry])


def ran_out(entry: dict) -> bool:
    return date.fromisoformat(entry["expires_on"]) < datetime.now(timezone.utc).date()


def mark(report: Report, account_id: str, region: str | None) -> None:
    """Note the accepted findings of one scan in its report, and nothing about other accounts."""
    try:
        mine = [entry for entry in entries() if entry["account_id"] == account_id]
    except SuppressionError:
        mine = []
    report.suppression_audit, report.suppression_matches = None, {}
    mine = [
        entry
        for entry in mine
        if entry["region"] in (None, region)
        or any(covers(entry, finding) for finding in report.findings)
    ]
    if mine:
        apply_suppressions(report, mine)
