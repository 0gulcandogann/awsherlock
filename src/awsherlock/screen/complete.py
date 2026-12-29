"""What the menu above the prompt offers: commands first, then what a command can take."""

from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
import difflib
from functools import lru_cache
from pathlib import Path

from awsherlock.aws.sdk import boto3, botocore_session
from awsherlock.scanner import DEFAULT_SERVICES, SERVICES

MOST = 60
_FILES = {"/open": True, "/diff": True, "/load": True, "/cicd": False}  # Whether files count.


@dataclass(frozen=True)
class Entry:
    line: str  # What the prompt says once this is chosen.
    name: str
    about: str = ""
    partial: bool = False  # A folder: there is more to choose inside it.


def _in_order(letters: str, name: str) -> bool:
    rest = iter(name)
    return all(letter in rest for letter in letters)


def commands(typed: str, known: Sequence[tuple[str, str]]) -> tuple[list[Entry], bool]:
    """Matching commands, and whether the first one is sure enough to be preselected."""
    word = typed[1:].lower()
    ways: tuple[Callable[[str, str], bool], ...] = (
        lambda name, about: name[1:].startswith(word),
        lambda name, about: word in name,
        lambda name, about: len(word) > 1 and _in_order(word, name[1:]),
        lambda name, about: len(word) > 2 and word in about.lower(),
    )
    for sure, matches in zip((True, True, True, False), ways):
        found = [Entry(name, name, about) for name, about in known if matches(name, about)]
        if found:
            return found, sure
    return [], False


def closest(name: str, known: Iterable[str]) -> str | None:
    return next(iter(difflib.get_close_matches(name.lower(), list(known), 1, 0.6)), None)


@lru_cache(maxsize=1)
def regions() -> tuple[tuple[str, str], ...]:
    """Regions with the places they are in, both from the AWS SDK."""
    places = {
        name: entry.get("description", "")
        for partition in botocore_session.Session().get_data("endpoints")["partitions"]
        for name, entry in partition["regions"].items()
    }
    names = sorted(boto3.Session().get_available_regions("ec2"))
    return tuple((name, places.get(name, "")) for name in names)


def _listed(command: str, value: str, choices: Iterable[tuple[str, str]]) -> list[Entry]:
    """Complete the last name of a list separated by commas."""
    before, comma, last = value.rpartition(",")
    used = {name.strip() for name in before.split(",")}
    start = f"{command} {before}{comma}"
    return [
        Entry(f"{start}{name}", name, about)
        for name, about in choices
        if name.startswith(last.strip().lower()) and name not in used and name != last
    ]


def paths(command: str, value: str, *, files: bool) -> list[Entry]:
    """Folders, and saved JSON files where the command reads one."""
    if value.startswith(("\\\\", "//", '"', "'")):  # A network share could block the page.
        return []
    cut = max(value.rfind("/"), value.rfind("\\")) + 1
    folder, start = value[:cut], value[cut:].lower()
    found = []
    try:
        for path in Path(folder or ".").expanduser().iterdir():
            name = path.name
            if not name.lower().startswith(start) or (name.startswith(".") and not start):
                continue
            if path.is_dir():
                found.append(Entry(f"{command} {folder}{name}/", f"{name}/", "folder", files))
            elif files and path.suffix.lower() == ".json":
                found.append(Entry(f"{command} {folder}{name}", name))
    except OSError:
        return []
    found.sort(key=lambda entry: (entry.about == "folder", entry.name.lower()))
    return found[:MOST]


def values(command: str, value: str, known: dict[str, list[tuple[str, str]]]) -> list[Entry]:
    """What a command can take. The page passes what only it knows, such as finding numbers."""
    if command in _FILES:
        return paths(command, value, files=_FILES[command])
    if command == "/scan":
        kinds = {name: "in a plain /scan" for name in DEFAULT_SERVICES}
        return _listed(command, value, [(name, kinds.get(name, "on request")) for name in SERVICES])
    if command == "/region":
        return _listed(command, value, regions())
    return [
        Entry(f"{command} {name}", name.rstrip(), about, name.endswith(" "))  # More is to follow.
        for name, about in known.get(command, [])
        if name.lower().startswith(value.lower()) and name.lower() != value.lower()
    ][:MOST]
