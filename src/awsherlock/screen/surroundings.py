"""What the terminal around the screen looks like: its background, and how many colors it shows."""

from collections.abc import Callable, MutableMapping
import os
import re
import sys
from time import monotonic

# The background, then the question every terminal answers. Its answer ends the waiting.
_QUESTION = "\x1b]11;?\x1b\\\x1b[c"
_BACKGROUND = re.compile(
    r"\x1b\]11;rgba?:([0-9a-f]{1,4})/([0-9a-f]{1,4})/([0-9a-f]{1,4})", re.IGNORECASE
)
_LAST = re.compile(r"\x1b\[\?[\d;]*c")
_PATIENCE = 0.5  # Seconds. Only a terminal that answers nothing takes that long.
_LATE = 0.1  # A layer in between, as on Windows, can answer the last question first.


def background(answer: str) -> str | None:
    """The color in the answer of a terminal, such as #15111C."""
    found = _BACKGROUND.search(answer)
    if found is None:
        return None
    parts = [round(int(part, 16) * 255 / (16 ** len(part) - 1)) for part in found.groups()]
    return "#" + "".join(f"{part:02X}" for part in parts)


def _collect(read: Callable[[float], str]) -> str:
    answer, end, last = "", monotonic() + _PATIENCE, False
    while (left := end - monotonic()) > 0:
        answer += read(left)
        if not last and _LAST.search(answer):
            last, end = True, min(end, monotonic() + _LATE)
        if last and _BACKGROUND.search(answer):
            break
    return answer


def _ask_windows() -> str:
    import msvcrt
    from time import sleep

    from textual.drivers.win32 import enable_application_mode

    def read(_: float) -> str:
        if msvcrt.kbhit():
            return msvcrt.getwch()
        sleep(0.002)
        return ""

    restore = enable_application_mode()
    try:
        sys.__stdout__.write(_QUESTION)
        sys.__stdout__.flush()
        return _collect(read)
    finally:
        restore()


def _ask_posix() -> str:
    from select import select
    import termios
    import tty

    source, target = sys.__stdin__.fileno(), sys.__stderr__.fileno()  # As Textual does.

    def read(left: float) -> str:
        ready, _, _ = select([source], [], [], left)
        return os.read(source, 1024).decode("latin-1") if ready else ""

    before = termios.tcgetattr(source)
    try:
        tty.setcbreak(source)
        os.write(target, _QUESTION.encode())
        return _collect(read)
    finally:
        termios.tcsetattr(source, termios.TCSAFLUSH, before)


def ask() -> str | None:
    """The background of this terminal, or None when it does not say."""
    try:
        streams = (sys.__stdin__, sys.__stdout__, sys.__stderr__)
        if os.environ.get("TERM") == "dumb" or not all(s and s.isatty() for s in streams):
            return None
        return background(_ask_windows() if sys.platform == "win32" else _ask_posix())
    except Exception:  # Only a color. The screen has its own.
        return None


def name_all_colors(environ: MutableMapping[str, str]) -> None:
    """WSL does not pass on that the terminal of Windows shows every color."""
    if (
        environ.get("WSL_DISTRO_NAME")
        and environ.get("TERM") == "xterm-256color"
        and not environ.get("COLORTERM")
        and "TMUX" not in environ
    ):
        environ["COLORTERM"] = "truecolor"
