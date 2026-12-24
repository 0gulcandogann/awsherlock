"""The lines typed before, kept on this computer so that the up arrow finds them next time."""

import json
import os

from awsherlock.screen import night

MOST = 300
OFF = "AWSHERLOCK_NO_HISTORY"


def _file():
    return night.SETTINGS.with_name("history.jsonl")


def lines() -> list[str]:
    if os.environ.get(OFF):
        return []
    try:
        text = _file().read_text(encoding="utf-8")
    except (OSError, ValueError):
        return []
    found = []
    for row in text.splitlines()[-MOST:]:
        try:
            line = json.loads(row)
        except ValueError:
            continue
        if isinstance(line, str) and line:
            found.append(line)
    return found


def add(line: str) -> None:
    """Readable only by its owner. A history that cannot be written is simply not kept."""
    if os.environ.get(OFF):
        return
    path = _file()
    try:
        path.parent.mkdir(exist_ok=True)
        flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND
        with os.fdopen(os.open(path, flags, 0o600), "a", encoding="utf-8") as output:
            output.write(json.dumps(line, ensure_ascii=False) + "\n")
        if path.stat().st_size > 200_000:
            kept = "".join(json.dumps(old, ensure_ascii=False) + "\n" for old in lines())
            path.write_text(kept, encoding="utf-8")
    except OSError:
        pass
