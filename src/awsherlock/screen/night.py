"""The dark theme: recolor finished lines, so text already on the page changes too."""

from functools import lru_cache
import json
from pathlib import Path

from rich.color import Color as RichColor
from rich.segment import Segment
from rich.style import Style
from textual.color import Color
from textual.filter import LineFilter

from awsherlock.screen.theme import NIGHT


def _rgb(value: str) -> tuple[int, int, int]:
    return tuple(Color.parse(value).rgb)


_PARTNERS = {_rgb(light): _rgb(dark) for light, dark in NIGHT.items()}


@lru_cache(maxsize=4096)
def _color(color: RichColor | None) -> RichColor | None:
    if color is None or color.triplet is None:
        return color
    light = tuple(color.triplet)
    if light not in _PARTNERS:  # Textual blends a few colors itself; take the closest partner.
        light = min(_PARTNERS, key=lambda known: sum((a - b) ** 2 for a, b in zip(known, light)))
    return RichColor.from_rgb(*_PARTNERS[light])


@lru_cache(maxsize=4096)
def recolor(style: Style) -> Style:
    return style + Style(color=_color(style.color), bgcolor=_color(style.bgcolor))


class Night(LineFilter):
    def apply(self, segments: list[Segment], background: Color) -> list[Segment]:
        return [
            Segment(text, recolor(style) if style else style, control)
            for text, style, control in segments
        ]


SETTINGS = Path.home() / ".awsherlock" / "screen.json"


def _settings() -> dict:
    """What was chosen before. Anything unreadable means nothing."""
    try:
        found = json.loads(SETTINGS.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return found if isinstance(found, dict) else {}


def setting(name: str) -> object:
    return _settings().get(name)


def write_setting(name: str, value: object) -> bool:
    try:
        SETTINGS.parent.mkdir(exist_ok=True)
        SETTINGS.write_text(json.dumps({**_settings(), name: value}), encoding="utf-8")
    except OSError:
        return False
    return True


def remembered() -> bool:
    """Whether the dark theme was chosen last time."""
    return setting("theme") == "dark"


def remember(dark: bool) -> bool:
    return write_setting("theme", "dark" if dark else "light")
