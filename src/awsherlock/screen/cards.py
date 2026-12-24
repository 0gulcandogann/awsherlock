"""Boxes drawn from the same dots as the particles behind them.

The dots change from orange to purple where AWS meets SHERLOCK in the title. Inside a box is a
paper of its own (theme.LENS) that looks the same but keeps the particles out.
"""

from rich.cells import cell_len
from rich.console import Console, ConsoleOptions, Group, RenderableType, RenderResult
from rich.segment import Segment
from rich.style import Style
from rich.text import Text
from textual.widgets import Static

from awsherlock.screen.hero import LARGE
from awsherlock.screen.theme import HAIRLINE, INK, LENS, MUTED, ORANGE, PURPLE

DOTS = "⠶"  # Marks what is chosen, and fills meters.
_MEETING = (LARGE.start + LARGE.end) / 2 / LARGE.width  # Where the title changes its color.
_LINE = Segment.line()


def two_inks(text: str) -> Text:
    """Orange, then purple, in the proportion of the title."""
    line = Text(text, style=PURPLE, no_wrap=True, end="")
    line.stylize(ORANGE, 0, round(len(text) * _MEETING))
    return line


def lid(width: int, title: str = "") -> Text:
    """The upper line of a box, with its name in the line."""
    line = two_inks("⡎" + "⠉" * (width - 2) + "⢱")
    if title:
        name = Text(f" {title} ", style=f"bold {INK}")
        line = Text.assemble(line[:2], name, line[2 + len(name) :], no_wrap=True, end="")
    return line


def base(width: int) -> Text:
    return two_inks("⢇" + "⣀" * (width - 2) + "⡸")


class Rim(Static):
    """One side of a box around widgets, as long as the space it gets."""

    def __init__(self, side: str, **options: str) -> None:
        super().__init__(**options)
        self.side = side

    def render(self) -> Text:
        width, height = self.size
        if self.side in ("top", "bottom"):
            draw = lid if self.side == "top" else base
            return draw(width) if width > 2 else Text()
        dot, ink = ("⡇", ORANGE) if self.side == "left" else ("⢸", PURPLE)
        return Text("\n".join(dot * height), style=ink)


class Card:
    """A few facts in a box with their name in the upper line."""

    def __init__(self, title: str, *lines: RenderableType) -> None:
        self.title, self.lines = title, lines

    def __rich_console__(self, console: Console, options: ConsoleOptions) -> RenderResult:
        width = options.max_width
        yield lid(width, self.title)
        yield _LINE
        paper = Style.parse(f"on {LENS}")
        space = Segment("  ", paper)
        area = options.update(width=max(1, width - 6), height=None)
        for row in console.render_lines(Group(*self.lines), area, style=paper, pad=True):
            left, right = Segment("⡇", Style.parse(ORANGE)), Segment("⢸", Style.parse(PURPLE))
            yield from (left, space, *row, space, right, _LINE)
        yield base(width)
        yield _LINE


def stack(*cards: Card) -> Group:
    """Cards below each other with a free line between them."""
    return Group(*(part for card in cards for part in (card, Text())))


class Asked:
    """What a person typed, with a dotted line below."""

    def __init__(self, text: str) -> None:
        self.text = text

    def __rich_console__(self, console: Console, options: ConsoleOptions) -> RenderResult:
        words = Text(self.text, style=f"bold {PURPLE}", overflow="fold")
        room = max(1, options.max_width - 3)
        lines = words.wrap(console, room)
        for index, line in enumerate(lines):
            line.rstrip()
            yield Text.assemble((DOTS * 2 + " " if index == 0 else "   ", ORANGE), line, end="")
            yield _LINE
        yield two_inks("⠉" * (3 + max(cell_len(line.plain) for line in lines)))
        yield _LINE


def meter(share: float, width: int, ink: str) -> Text:
    """A dotted bar. Anything above zero shows at least one step."""
    filled = max(1, round(width * share)) if share > 0 else 0
    return Text.assemble((DOTS * filled, ink), (DOTS * (width - filled), HAIRLINE))


def scope(labels: list[tuple[str, str]], width: int) -> Text:
    """Where you are, in one line. A click does what the command of that label does."""
    room = width - sum(cell_len(text) + 5 for text, _ in labels[1:]) - 2
    line = Text(no_wrap=True)
    for index, (text, action) in enumerate(labels):
        if index == 0 and cell_len(text) > room:
            text = text[: max(1, room - 1)] + "…"
        click = Style(meta={"@click": f"app.{action}"})
        line.append("   " if index else "")
        line.append(f"{DOTS} ", style=(ORANGE, PURPLE)[index] if index < 2 else HAIRLINE)
        line.append(text, style=Style.parse(INK if index == 0 else MUTED) + click)
    return line
