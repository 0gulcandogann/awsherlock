"""The few lines that are printed without the screen, on whatever background a terminal has."""

from collections.abc import Iterable
from functools import lru_cache

from rich.console import Console as RichConsole, ConsoleOptions, RenderableType, RenderResult
from rich.segment import Segment
from rich.style import Style
from rich.text import Text

from awsherlock.branding import terminal_text
from awsherlock.screen import theme

# The screen paints its own background. Here it can be dark or light, so ink is the terminal's own
# color, and the others are readable on both.
_COLORS = {
    theme.PURPLE: "#9A62F5",
    theme.ORANGE: "#D9691E",
    theme.ALERT: "#E0446C",
    theme.MUTED: "#857B92",
    theme.HAIRLINE: "#857B92",
}
_INSTEAD = str.maketrans(  # For terminals and files that cannot hold the signs.
    {"●": "*", "⠶": ":", "–": "-", "…": ".", "✓": "+", "→": ">", "·": "-"}
    | {bar: str(height) for height, bar in enumerate("▁▂▃▄▅▆▇█", start=1)}
)
_WIDTH_OF_A_FILE = 120


@lru_cache(maxsize=512)
def _style(style: Style) -> Style:
    color = style.color.triplet.hex.upper() if style.color and style.color.triplet else None
    if color is None or color in _COLORS.values():
        return style
    plain = style.without_color
    return plain + Style(color=_COLORS[color]) if color in _COLORS else plain


class Console(RichConsole):
    """The colors of the screen on any background, and only signs the terminal can show."""

    def __init__(self, **options: object) -> None:
        options.setdefault("highlight", False)
        super().__init__(**options)
        if not self.is_terminal and "COLUMNS" not in self._environ and "width" not in options:
            self.width = _WIDTH_OF_A_FILE

    def _safe(self, text: str) -> str:
        try:
            text.encode(self.encoding)
        except (LookupError, UnicodeEncodeError):
            return text.translate(_INSTEAD).encode("ascii", "replace").decode("ascii")
        return text

    def render(
        self, renderable: RenderableType, options: ConsoleOptions | None = None
    ) -> Iterable[Segment]:
        for text, style, control in super().render(renderable, options):
            yield Segment(self._safe(text), _style(style) if style else style, control)


class Indented:
    """A page two columns from the edge. No line ends with spaces, also not in a file."""

    def __init__(self, body: RenderableType) -> None:
        self.body = body

    def __rich_console__(self, console: RichConsole, options: ConsoleOptions) -> RenderResult:
        area = options.update(width=max(1, options.max_width - 4), height=None)
        for row in console.render_lines(self.body, area, pad=False):
            while row and not row[-1].text.strip():
                row.pop()
            if row:
                yield Segment("  ")
                yield from row[:-1]
                yield Segment(row[-1].text.rstrip(), row[-1].style)
            yield Segment.line()


def _line(text: Text, *, err: bool) -> None:
    """In line with the pages, also where it wraps."""
    Console(stderr=err).print(Indented(text), end="")


def note(value: str, *, err: bool = False) -> None:
    """Something to know that is neither a result nor a problem."""
    _line(Text(terminal_text(value, multiline=True), style=theme.MUTED), err=err)


def _worded(word: str, ink: str, value: str) -> Text:
    return Text.assemble((f"{word}  ", f"bold {ink}"), terminal_text(value, multiline=True))


def problem(value: str, command: tuple[str, str] | None = None) -> None:
    """Why a command stops, and a command that helps. It carries a word, not only a color."""
    text = _worded("Problem", theme.ALERT, value)
    if command is not None:
        first, then = command
        text.append(f"\n{terminal_text(first)}", style=theme.PURPLE).append(
            f"  {then}", theme.MUTED
        )
    _line(text, err=True)


def done(value: str, *, err: bool = False) -> None:
    _line(_worded("Done", theme.PURPLE, value), err=err)
