"""Paint the particles behind everything: only into empty cells, never next to text."""

from collections.abc import Callable, Mapping, Sequence

from rich.segment import Segment
from rich.style import Style
from textual._compositor import Compositor
from textual.geometry import Region
from textual.screen import Screen
from textual.strip import Strip

from awsherlock.screen.hero import LARGE, SMALL, Field, Wordmark, fade

CLEAR = 2  # Empty columns kept on both sides of text.
QUIET, WORKING, HOME = 3, 2, 0  # How faint the particles are.


class Backdrop:
    """What is behind the page now. Rows keep their last picture until they are redrawn."""

    def __init__(self) -> None:
        self.step = 0
        self.faint = HOME
        self.field: Field | None = None
        self.mark: Wordmark | None = None  # Drawn here only while it is large.
        self.place = (0, 0)
        self._rows: dict[int, list[tuple[str, Style]]] = {}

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
        self.draw(range(rows))

    def draw(self, lines: Sequence[int]) -> None:
        field = self.field
        if field is None:
            return
        loose = field.loose(self.step)
        for y in lines:
            row = field.row(y, self.step, loose.get(y, {}), self.faint)
            left, top = self.place
            if self.mark is not None and top <= y < top + len(self.mark.rows):
                for x in range(self.mark.width):
                    if not 0 <= left + x < field.width:
                        continue
                    letter = self.mark.cell(x, y - top, self.step)
                    behind, style = row[left + x]
                    # Quieter between the letters, so the words stay in front.
                    row[left + x] = letter or (behind, fade(style, 1))
            self._rows[y] = row

    def paint(self, y: int, line: dict[int, Strip | None], paper: tuple, recolor: Callable) -> None:
        """Fill the empty paper cells of one finished screen line."""
        row = self._rows.get(y)
        if row is None:
            return
        open_cells = bytearray(b"\x01") * len(row)
        for start, strip in line.items():
            x = start
            for text, style, _ in strip or ():
                size = len(text)
                back = style.bgcolor if style and not style.reverse else None
                on_paper = back is not None and tuple(back.triplet or ()) == paper
                if not on_paper or not text.isspace():
                    for index, letter in enumerate(text):
                        if not on_paper or letter != " ":
                            low = max(0, x + index - (CLEAR if on_paper else 0))
                            high = x + index + 1 + (CLEAR if on_paper else 0)
                            open_cells[low:high] = bytes(len(open_cells[low:high]))
                x += size
        for start, strip in line.items():
            if strip is None:
                continue
            x, made, touched = start, [], False
            for segment in strip:
                text, style, control = segment
                for index, letter in enumerate(text):
                    column = x + index
                    if column < len(row) and open_cells[column] and row[column][0] != " ":
                        shape, ink = row[column]
                        base = style or Style.null()
                        made.append(Segment(shape, base + recolor(ink), control))
                        touched = True
                    else:
                        made.append(Segment(letter, style, control))
                x += len(text)
            if touched:
                line[start] = Strip(made, strip.cell_length).simplify()


class _FieldCompositor(Compositor):
    """Textual's compositor with one more step. Private API; pyproject pins the version."""

    def __init__(self, paint: Callable[[int, dict[int, Strip | None]], None]) -> None:
        super().__init__()
        self._paint = paint

    def _render_chops(
        self, crop: Region, is_rendered_line: Callable[[int], bool]
    ) -> Sequence[Mapping[int, Strip]]:
        chops = super()._render_chops(crop, is_rendered_line)
        for y, line in enumerate(chops):
            if is_rendered_line(y):
                self._paint(y, line)
        return chops


class HarnessScreen(Screen):
    def __init__(self, paint: Callable[[int, dict[int, Strip | None]], None]) -> None:
        super().__init__(id="_default")
        self._compositor = _FieldCompositor(paint)
