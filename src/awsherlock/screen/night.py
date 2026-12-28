"""Light, dark and the terminal's own background: recolor finished lines.

Text already on the page changes too. The purple and the orange stay AWSherlock's own.
"""

from dataclasses import dataclass, replace
from functools import lru_cache
import json
from pathlib import Path
import re

from rich.color import Color as RichColor
from rich.segment import Segment
from rich.style import Style
from textual.color import Color
from textual.filter import LineFilter

from awsherlock.screen.theme import (
    ALERT,
    HAIRLINE,
    INK,
    LENS,
    MUTED,
    NIGHT,
    PAPER,
    PURPLE,
    RAISED,
)

RGB = tuple[int, int, int]
_READABLE = 4.5  # The contrast WCAG asks for.


def _rgb(value: str) -> RGB:
    return tuple(Color.parse(value).rgb)


def _hex(color: RGB) -> str:
    return "#%02X%02X%02X" % color


def _mix(a: str, b: str, share: float) -> str:
    return _hex(tuple(round(x + (y - x) * share) for x, y in zip(_rgb(a), _rgb(b))))


def contrast(a: str, b: str) -> float:
    def light(value: str) -> float:
        parts = [part / 255 for part in _rgb(value)]
        linear = [p / 12.92 if p <= 0.04045 else ((p + 0.055) / 1.055) ** 2.4 for p in parts]
        return 0.2126 * linear[0] + 0.7152 * linear[1] + 0.0722 * linear[2]

    high, low = sorted((light(a), light(b)), reverse=True)
    return (high + 0.05) / (low + 0.05)


def _readable(color: str, paper: str, ink: str) -> str:
    """The color itself, or as little ink in it as makes it readable."""
    mixed = (_mix(color, ink, step / 20) for step in range(21))
    return next((made for made in mixed if contrast(made, paper) >= _READABLE), ink)


@dataclass(frozen=True)
class Look:
    """Every color of the page. The first of each pair is the one in theme.py."""

    night: bool
    partners: tuple[tuple[str, str], ...]
    own: bool = False  # The terminal's own background shows, nothing is painted over it.

    @property
    def paper(self) -> str:
        return dict(self.partners)[PAPER]

    @property
    def lens(self) -> str:
        return dict(self.partners)[LENS]


LIGHT = Look(False, tuple((color, color) for color in NIGHT))
DARK = Look(True, tuple(NIGHT.items()))


def look(choice: str, terminal: str | None = None, *, few: bool = False) -> Look:
    """The colors for light, dark or auto in a terminal with this background.

    A background that is too dark for the light theme, or too light for the dark one, is not used.
    With 256 colors the pale ink of the dark theme would turn pink, so it is a gray there.
    """
    if few:
        chosen = look(choice, terminal)
        colors = dict(chosen.partners)
        if chosen.night and colors[INK] == NIGHT[INK]:
            colors[INK] = "#EEEEEE"
        return replace(chosen, partners=tuple(colors.items()))
    if terminal is None:
        return DARK if choice == "dark" else LIGHT
    dark = contrast(NIGHT[INK], terminal) > contrast(INK, terminal)
    if choice != "auto" and dark != (choice == "dark"):
        return DARK if choice == "dark" else LIGHT
    colors = dict((DARK if dark else LIGHT).partners)
    ink = _readable(colors[INK], terminal, "#FFFFFF" if dark else "#000000")
    red, green, blue = _rgb(terminal)
    colors |= {
        PAPER: terminal,
        LENS: _hex((red, green, blue - 1 if blue else 1)),
        INK: ink,
        MUTED: _readable(_mix(terminal, ink, 0.64), terminal, ink),
        HAIRLINE: _mix(terminal, ink, 0.17),
        RAISED: _mix(terminal, colors[PURPLE], 0.09),
        PURPLE: _readable(colors[PURPLE], terminal, ink),
        ALERT: _readable(colors[ALERT], terminal, ink),
    }
    return Look(dark, tuple(colors.items()), own=True)


class Recolor(LineFilter):
    """Give every color of theme.py its partner in a look."""

    def __init__(self, look: Look) -> None:
        super().__init__()
        self._partners = {_rgb(known): _rgb(partner) for known, partner in look.partners}
        self._styled = lru_cache(maxsize=4096)(self._style)

    def _color(self, color: RichColor | None) -> RichColor | None:
        if color is None or color.triplet is None:
            return color
        known = tuple(color.triplet)
        if known not in self._partners:  # Textual blends a few colors itself; take the closest.
            known = min(
                self._partners, key=lambda other: sum((a - b) ** 2 for a, b in zip(other, known))
            )
        return RichColor.from_rgb(*self._partners[known])

    def _style(self, style: Style) -> Style:
        return style + Style(color=self._color(style.color), bgcolor=self._color(style.bgcolor))

    def apply(self, segments: list[Segment], background: Color) -> list[Segment]:
        return [
            Segment(text, self._styled(style) if style else style, control)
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


def choice() -> str:
    """The theme chosen last time: dark, light, or auto, which matches the terminal."""
    chosen = setting("theme")
    return chosen if chosen in ("dark", "light") else "auto"


def is_color(value: object) -> bool:
    return isinstance(value, str) and re.fullmatch(r"#[0-9A-Fa-f]{6}", value) is not None


def told() -> str | None:
    """The background somebody typed, for terminals that do not tell it themselves."""
    color = setting("background")
    return color if is_color(color) else None


def remember(chosen: str) -> bool:
    return write_setting("theme", chosen)
