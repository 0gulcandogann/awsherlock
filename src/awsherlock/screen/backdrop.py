"""Paint the particles behind everything: only into empty cells, never next to text.

Textual draws the page. Between its updates, frame() writes just the dots that changed straight
to the terminal, which is what makes a smooth motion affordable.
"""

from collections.abc import Callable, Mapping, Sequence
from functools import lru_cache

from rich.cells import cell_len
from rich.color import Color, ColorSystem
from rich.console import Console, ConsoleOptions, RenderResult
from rich.segment import Segment
from rich.style import Style
from textual._compositor import Compositor
from textual.geometry import Region
from textual.screen import Screen
from textual.strip import Strip

from awsherlock.screen import night
from awsherlock.screen.hero import LARGE, SMALL, Field, Wordmark, pens

CLEAR = 2  # Empty columns kept on both sides of text.
# How faint the particles are, in percent, and how fast they flow, in screen heights a second.
HOME, WORKING, QUIET = (0, 0.08), (55, 0.14), (70, 0.025)
_FAINT_STEP = 5
_VANISH = 0.5  # Seconds until the words are gone.
_FREE, _TEXT, _RAISED = 0, 1, 2
Paint = Callable[[int, dict[int, Strip | None], tuple[int, int]], None]


@lru_cache(maxsize=8192)
def _codes(color: tuple[int, int, int], system: ColorSystem, foreground: bool) -> str:
    """Terminal codes of a color."""
    return ";".join(Color.from_rgb(*color).downgrade(system).get_ansi_codes(foreground))


@lru_cache(maxsize=8192)
def _style(pen: tuple) -> Style:
    return Style(color=Color.from_rgb(*pen[0]), bgcolor=Color.from_rgb(*pen[1]))


def _triplet(value: str) -> tuple[int, int, int]:
    return tuple(Color.parse(value).triplet)


def _gray(pen: tuple) -> tuple:
    return tuple((round(0.3 * r + 0.59 * g + 0.11 * b),) * 3 for r, g, b in pen)


@lru_cache(maxsize=8192)
def _behind(style: Style, back: Color) -> Style:
    return style + Style(bgcolor=back)


class Raw:
    """Finished terminal codes, passed through Rich untouched."""

    def __init__(self, text: str) -> None:
        self.text = text

    def __rich_console__(self, console: Console, options: ConsoleOptions) -> RenderResult:
        yield Segment(self.text)


class Backdrop:
    """What is behind the page now, what the terminal already shows, and where text is."""

    def __init__(self) -> None:
        self.flow = 0.0
        self.mood = HOME
        self.faint, self.speed = map(float, HOME)
        self.gone = 0.0  # The words: 0 is all there, 1 is gone.
        self.look = night.LIGHT
        self.colorless = False
        self.few = False  # A terminal with 256 colors or fewer.
        self.field: Field | None = None
        self.mark: Wordmark | None = None
        self.place = (0, 0)
        self._rows: list[list[int]] = []
        self._shown: list[list[int]] = []
        self._used: list[bytearray] = []
        self._open: list[bytearray] = []
        self._touched: set[int] = set()

    def fit(self, width: int, rows: int, home: Region) -> None:
        """Center the words in the space the page leaves for them."""
        fitting = [mark for mark in (LARGE, SMALL) if mark.width + 4 <= width]
        fitting = [mark for mark in fitting if len(mark.rows) <= home.height]
        self.mark = fitting[0] if fitting else None
        shape = self.mark or SMALL
        left = (width - shape.width) // 2
        top = home.y + (home.height - len(shape.rows)) // 2
        self.place = left, top
        center = left + (shape.start + shape.end) / 2
        self.field = Field(width, rows, center, top + len(shape.rows) / 2)
        self._shown = [[0] * width for _ in range(rows)]
        self._used = [bytearray([_RAISED]) * width for _ in range(rows)]  # Until it is painted.
        self._open = [bytearray(width) for _ in range(rows)]
        self._touched.clear()
        self.draw()

    @property
    def pens(self) -> tuple:
        faint = round(self.faint / _FAINT_STEP) * _FAINT_STEP
        chosen = pens(self.look.night, faint, self.look.paper, self.few)
        return tuple(map(_gray, chosen)) if self.colorless else chosen

    def advance(self, seconds: float) -> None:
        """Move on by this much time and ease toward the current mood."""
        share = min(1.0, seconds * 4)
        self.faint += (self.mood[0] - self.faint) * share
        self.speed += (self.mood[1] - self.speed) * share
        if abs(self.mood[0] - self.faint) < 1:
            self.faint = float(self.mood[0])
        change = seconds / _VANISH
        self.gone = max(0.0, self.gone - change) if self.mood is HOME else self.gone + change
        self.gone = min(1.0, self.gone)
        self.flow += self.speed * seconds
        self.draw()

    def settle(self) -> None:
        """Take on the current mood at once, without any motion."""
        self.faint, self.speed = map(float, self.mood)
        self.gone = 0.0 if self.mood is HOME else 1.0
        self.draw()

    def draw(self) -> None:
        if self.field is None:
            return
        rows = self.field.frame(self.flow)
        if self.mark is not None and self.gone < 1:
            left, top = self.place
            for y in range(len(self.mark.rows)):
                if not 0 <= top + y < len(rows):
                    continue
                row = rows[top + y]
                for x in range(self.mark.width):
                    cell = self.mark.cell(x, y, self.flow, self.gone)
                    if cell is not None and 0 <= left + x < len(row):
                        row[left + x] = cell
        self._rows = rows

    # Textual's own updates

    def paint(self, y: int, line: dict[int, Strip | None], span: tuple[int, int]) -> None:
        """Finish one screen line: particles into its empty cells, then what is behind it."""
        self._fill(y, line, _triplet(self.look.paper), span)
        self._lay(line)

    def _lay(self, line: dict[int, Strip | None]) -> None:
        """Boxes had a paper of their own to keep particles out. Now it is the same paper.

        In the terminal's own colors that is no color at all, so its background shows.
        """
        paper = _triplet(self.look.paper)
        papers = {paper, _triplet(self.look.lens)}
        back = Color.default() if self.own else Color.from_rgb(*paper)
        for start, strip in line.items():
            if strip is None:
                continue
            made = [
                (
                    Segment(text, _behind(style, back), control)
                    if style and style.bgcolor and tuple(style.bgcolor.triplet or ()) in papers
                    else Segment(text, style, control)
                )
                for text, style, control in strip
            ]
            line[start] = Strip(made, strip.cell_length)

    @property
    def own(self) -> bool:
        return self.look.own and not self.colorless

    def _fill(
        self, y: int, line: dict[int, Strip | None], paper: tuple, span: tuple[int, int]
    ) -> None:
        """Particles go into the empty paper cells of a line.

        Only the columns in span were really drawn. The others look empty even if they have text.
        """
        if y >= len(self._rows):
            return
        known = self._used[y]
        used = bytearray(known)
        for start, strip in line.items():
            x = start
            for text, style, _ in strip or ():
                back = style.bgcolor if style and not style.reverse else None
                on_paper = back is not None and tuple(back.triplet or ()) == paper
                kind = _TEXT if on_paper else _RAISED
                if text.isspace():
                    used[x : x + len(text)] = bytes([_FREE if on_paper else _RAISED]) * len(text)
                    x += len(text)
                    continue
                for letter in text:
                    size = 1 if letter.isascii() else cell_len(letter)
                    used[x : x + size] = (
                        bytes([_FREE if on_paper and letter == " " else kind]) * size
                    )
                    x += size
        width = self.field.width
        first, last = max(0, span[0]), min(width, span[1])
        known[first:last] = used[first:last]
        used = known
        free = bytearray(value == _FREE for value in used)
        for x, value in enumerate(used):
            if value == _TEXT:
                low = max(0, x - CLEAR)
                free[low : x + CLEAR + 1] = bytes(len(free[low : x + CLEAR + 1]))
        self._open[y] = free
        self._touched.add(y)

        row, inks = self._rows[y], self.pens
        for start, strip in line.items():
            if strip is None:
                continue
            x, made, changed = start, [], False
            for segment in strip:
                text, style, control = segment
                size = cell_len(text)
                if size != len(text) or not any(free[x : x + size]):
                    made.append(segment)
                    x += size
                    continue
                for index, letter in enumerate(text):
                    column = x + index
                    cell = row[column] if column < width and free[column] else 0
                    if cell:
                        ink = _style(inks[cell >> 16])
                        made.append(Segment(chr(cell & 0xFFFF), (style or Style()) + ink, control))
                        changed = True
                    else:
                        made.append(Segment(letter, style, control))
                x += size
            if changed:
                line[start] = Strip(made, strip.cell_length).simplify()

    # Frames between those updates

    def update(self, system: ColorSystem) -> str:
        """Terminal codes for every dot that differs from what is on the screen now."""
        inks, paper = self.pens, _triplet(self.look.paper)
        if self.colorless:
            paper = _gray((paper,))[0]
        fresh = inks != getattr(self, "_inks", None)
        self._inks = inks
        out: list[str] = []
        ink = back = None
        blank = "49" if self.own else _codes(paper, system, False)
        for y, row in enumerate(self._rows):
            used, free, shown = self._used[y], self._open[y], self._shown[y]
            all_of_it = fresh or y in self._touched
            wanted = [cell if spot else 0 for cell, spot in zip(row, free)]
            if not all_of_it and wanted == shown:
                continue
            at = -1
            for x, (cell, old, kind) in enumerate(zip(wanted, shown, used)):
                if kind or (cell == old and not all_of_it):
                    continue
                if x != at:
                    out.append(f"\x1b[{y + 1};{x + 1}H")
                at = x + 1
                if cell:
                    front, behind = inks[cell >> 16]
                    code = _codes(front, system, True)
                    under = blank if behind == paper else _codes(behind, system, False)
                    if code != ink:
                        out.append(f"\x1b[{code}m")
                        ink = code
                else:
                    under = blank
                if under != back:
                    out.append(f"\x1b[{under}m")
                    back = under
                out.append(chr(cell & 0xFFFF) if cell else " ")
            self._shown[y] = wanted
        self._touched.clear()
        # Start plain, so nothing left over from Textual's last write shows through.
        return "\x1b[0m" + "".join(out) + "\x1b[0m" if out else ""


class _FieldCompositor(Compositor):
    """Textual's compositor with one more step. Private API; pyproject pins the version."""

    def __init__(self, paint: Paint) -> None:
        super().__init__()
        self._paint = paint

    def _render_chops(
        self, crop: Region, is_rendered_line: Callable[[int], bool]
    ) -> Sequence[Mapping[int, Strip]]:
        chops = super()._render_chops(crop, is_rendered_line)
        for y, line in enumerate(chops):
            if is_rendered_line(y):
                self._paint(y, line, crop.column_span)
        return chops


class HarnessScreen(Screen):
    def __init__(self, paint: Paint) -> None:
        super().__init__(id="_default")
        self._compositor = _FieldCompositor(paint)
