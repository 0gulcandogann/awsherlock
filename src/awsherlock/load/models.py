"""Measured load. Collection fills these; rules only read them, so a saved file works too."""

from dataclasses import asdict, dataclass, field
import json
import math
from pathlib import Path

from awsherlock.models import Severity

DAYS = 14
WEEK = 7
_MAX_FILE = 20_000_000


class LoadError(ValueError):
    """A saved measurement that cannot be used."""


@dataclass(frozen=True)
class LoadCheck:
    identifier: str
    title: str
    risk: str
    remediation: str
    reference: str


@dataclass
class Subject:
    """One resource. A series has one value per day, oldest first; None means no data."""

    service: str
    kind: str
    name: str
    arn: str | None = None
    settings: dict[str, int | bool | None] = field(default_factory=dict)
    series: dict[str, list[float | None]] = field(default_factory=dict)


@dataclass(frozen=True)
class LoadIssue:
    service: str
    message: str
    count: int = 1

    def describe(self) -> str:
        return f"{self.service}: {self.message}" + (
            f" ({self.count} times)" if self.count > 1 else ""
        )


@dataclass
class Measurement:
    account_id: str
    region: str
    collected_at: str
    requests: int = 0
    subjects: list[Subject] = field(default_factory=list)
    issues: list[LoadIssue] = field(default_factory=list)

    @property
    def incomplete(self) -> bool:
        return bool(self.issues)

    def gaps(self) -> list[str]:
        return [f"load, {self.region}: {issue.describe()}" for issue in self.issues]


@dataclass(frozen=True)
class LoadFinding:
    check: LoadCheck
    severity: Severity
    region: str
    subject: Subject
    detail: str
    metric: str  # The series that shows it.

    def to_dict(self) -> dict:
        return {
            "check_id": self.check.identifier,
            "severity": self.severity.value,
            "title": self.check.title,
            "service": self.subject.service,
            "region": self.region,
            "resource": self.subject.name,
            "resource_arn": self.subject.arn,
            "detail": self.detail,
            "risk": self.check.risk,
            "remediation": self.check.remediation,
            "reference": self.check.reference,
        }


def measurements_to_json(measurements: list[Measurement]) -> str:
    document = {
        "schema_version": 1,
        "kind": "load-measurements",
        "measurements": [asdict(measurement) for measurement in measurements],
    }
    return json.dumps(document, indent=2, sort_keys=True, allow_nan=False) + "\n"


def _text(value: object) -> str:
    if not isinstance(value, str) or not value or len(value) > 2048:
        raise ValueError
    return value


def _count(value: object) -> int:
    if type(value) is not int or value < 0:
        raise ValueError
    return value


def _setting(value: object) -> int | bool | None:
    return value if value is None or isinstance(value, bool) else _count(value)


def _values(value: object) -> list[float | None]:
    if not isinstance(value, list) or len(value) != DAYS:
        raise ValueError
    for item in value:
        number = isinstance(item, (int, float)) and not isinstance(item, bool)
        if item is not None and not (number and math.isfinite(item) and item >= 0):
            raise ValueError
    return value


def read_measurements(path: Path) -> list[Measurement]:
    """Read a saved file strictly; anything unexpected is refused."""
    try:
        if path.stat().st_size > _MAX_FILE:
            raise LoadError("The load file is too large.")
        document = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise LoadError("The load file was not found.") from None
    except (OSError, UnicodeError, json.JSONDecodeError, RecursionError):
        raise LoadError("The load file could not be read.") from None
    try:
        return measurements_from_document(document)
    except (KeyError, TypeError, ValueError, AttributeError):
        raise LoadError("This is not a load file saved by awsherlock load --save.") from None


def measurements_from_document(document: dict) -> list[Measurement]:
    if document["schema_version"] != 1 or document["kind"] != "load-measurements":
        raise ValueError
    return [
        Measurement(
            account_id=_text(entry["account_id"]),
            region=_text(entry["region"]),
            collected_at=_text(entry["collected_at"]),
            requests=_count(entry["requests"]),
            subjects=[
                Subject(
                    service=_text(item["service"]),
                    kind=_text(item["kind"]),
                    name=_text(item["name"]),
                    arn=None if item["arn"] is None else _text(item["arn"]),
                    settings={
                        _text(key): _setting(value) for key, value in item["settings"].items()
                    },
                    series={_text(key): _values(value) for key, value in item["series"].items()},
                )
                for item in entry["subjects"]
            ],
            issues=[
                LoadIssue(_text(item["service"]), _text(item["message"]), _count(item["count"]))
                for item in entry["issues"]
            ],
        )
        for entry in document["measurements"]
    ]
