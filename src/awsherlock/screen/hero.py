"""The opening picture: an orange cloud carries AWS, a purple one SHERLOCK, and they
collide in the S both words share. Everything is drawn from braille dots and blocks.

The words stand still while the dots flow into the S. The motion repeats every STEPS frames.
"""

import math
import random
from dataclasses import dataclass
from functools import lru_cache

from rich.color import Color
from rich.style import Style

from awsherlock.branding import ASCII_WORDMARK, BANNER
from awsherlock.screen.theme import NIGHT, ORANGE, PAPER, PURPLE

RGB = tuple[int, int, int]


def _rgb(value: str) -> RGB:
    return int(value[1:3], 16), int(value[3:5], 16), int(value[5:7], 16)


_PAPER, _ORANGE, _PURPLE = _rgb(PAPER), _rgb(ORANGE), _rgb(PURPLE)
# Pale, middle and strong tones of each cloud, like two inks on uncoated paper.
_TONES = {
    "orange": tuple(map(_rgb, ("#F0C9AC", "#E98C52", "#D9651E"))),
    "purple": tuple(map(_rgb, ("#CDB2E6", "#9A4BDD", "#6A08B6"))),
}
STEPS = 96
FRAMES_PER_SECOND = 8
_WAVE = tuple(math.sin(2 * math.pi * step / STEPS) for step in range(STEPS))
_FLOW = 3  # Waves that reach the S in one loop.
_SWING = 0.55  # How strongly a wave thins and thickens the cloud.
_NIGHT_TONES = {
    "orange": tuple(map(_rgb, ("#5C3823", "#A85A2C", "#EE8745"))),
    "purple": tuple(map(_rgb, ("#41295F", "#7A48BA", "#B07AFF"))),
}
_BAYER = ((0, 4), (6, 2), (1, 5), (7, 3))
_BITS = ((0x01, 0x08), (0x02, 0x10), (0x04, 0x20), (0x40, 0x80))

# Each wordmark with the columns of the shared S.
_LARGE = tuple(row[54:].rstrip() for row in BANNER.splitlines()[8:14])
_SMALL = tuple(ASCII_WORDMARK.replace("#", "█").splitlines())
_WORDMARKS = ((_LARGE, 18, 26), (_SMALL, 12, 17))


def _mix(a: RGB, b: RGB, amount: float) -> RGB:
    amount = max(0.0, min(1.0, amount))
    return tuple(round(x + (y - x) * amount) for x, y in zip(a, b))


def _mean(colors: list[RGB]) -> RGB:
    return tuple(sum(channel) // len(colors) for channel in zip(*colors))


_RANDOM = random.Random(5)
_LATTICE = [_RANDOM.random() for _ in range(4096)]


def _noise(x: float, y: float) -> float:
    i, j = math.floor(x), math.floor(y)

    def corner(a: int, b: int) -> float:
        return _LATTICE[(a * 73 + b * 179 + ((a * b) & 63) * 7) & 4095]

    fx, fy = x - i, y - j
    fx, fy = fx * fx * (3 - 2 * fx), fy * fy * (3 - 2 * fy)
    top = corner(i, j) + (corner(i + 1, j) - corner(i, j)) * fx
    bottom = corner(i, j + 1) + (corner(i + 1, j + 1) - corner(i, j + 1)) * fx
    return top + (bottom - top) * fy


def _texture(x: float, y: float) -> float:
    return (
        _noise(x, y) * 0.5
        + _noise(x * 2.1 + 7, y * 2.1 + 3) * 0.28
        + _noise(x * 4.3 + 1, y * 4.3 + 9) * 0.22
    )


def _clouds(
    width: int, height: int, center: float, rnd: random.Random
) -> list[list[tuple[float, int, RGB, float] | None]]:
    """Dots as (need, phase, color, density); a dot is lit while its wave is above need.

    A swirl folds the two clouds into each other.
    """
    middle = height / 2
    dots = []
    for y in range(height):
        line: list[tuple[float, int, RGB, float] | None] = []
        for x in range(width):
            dx, dy = (x - center) / height, (y - middle) / height * 1.15
            clash = math.exp(-math.hypot(dx * 0.75, dy) * 2.0)  # 1 at the shared S
            angle = 4.2 * clash
            u = dx * math.cos(angle) - dy * math.sin(angle)
            v = dx * math.sin(angle) + dy * math.cos(angle)
            grain = _texture(u * 3.1 + 11, v * 4.2 + 5)
            path = 0.16 * math.sin(u * 2.0 + 0.6) + 0.05 * math.sin(u * 5 + 1)
            reach = 0.06 + 0.44 * (1 - 0.5 * min(1.0, abs(u) * height / width)) + 0.2 * clash
            edge = min(1.0, (min(y, height - 1 - y) + 1) / 7)  # Dissolve before the border.
            depth = (1 - abs(v - path) / reach + (grain - 0.5) * 1.5) - (1 - edge) * 0.9
            blend = (rnd.random() - 0.5) * 1.1 * clash
            tones = _TONES["orange" if u + (grain - 0.5) * 0.7 + blend < 0 else "purple"]
            if depth <= 0:
                spark = depth > -0.7 and rnd.random() < 0.035 + 0.12 * clash
                color = _mix(tones[1], tones[2], rnd.random())
                line.append((-0.3, rnd.randrange(STEPS), color, 0.0) if spark else None)
                continue
            density = min(1.0, depth * 0.95) * (0.35 + grain * 1.05)
            threshold = (_BAYER[y % 4][x % 2] + rnd.random()) / 8
            need = (threshold / density - 1) / _SWING
            phase = round((abs(u) * 0.9 + grain * 1.6) * STEPS) % STEPS  # Runs toward the S.
            streak = max(0.0, (_texture(u * 2.2 + 40, v * 9 + 2) - 0.58) * 4.5)
            color = _mix(_mix(tones[0], tones[1], density * 1.25), tones[2], streak)
            line.append((need, phase, color, density))
        dots.append(line)
    return dots


@dataclass(frozen=True)
class _Cell:
    """One character. Fixed text, or braille dots of which some follow a wave."""

    style: Style
    text: str = ""
    bits: int = 0
    waves: tuple[tuple[int, float, int], ...] = ()  # (bit, need, phase)
    glint: int | None = None
    open: bool = True  # Particles may pass here.


def _split(dots: list[tuple[int, float, int]]) -> tuple[int, tuple[tuple[int, float, int], ...]]:
    """Separate dots that are always lit from those that change; drop the rest."""
    bits = sum(bit for bit, need, _ in dots if need < -1)
    return bits, tuple(dot for dot in dots if -1 <= dot[1] < 1)


@lru_cache(maxsize=4)
def _scene(width: int, rows: int) -> tuple[list[list[_Cell]], float, float] | None:
    """Everything that does not change between frames, and the center of the shared S."""
    fitting = [mark for mark in _WORDMARKS if max(map(len, mark[0])) + 2 <= width]
    if not fitting or rows < len(fitting[-1][0]) + 2:
        return None
    word, start, end = next((mark for mark in fitting if rows >= len(mark[0]) + 2), fitting[-1])
    size = max(map(len, word))
    left, top = (width - size) // 2, (rows - len(word)) // 2
    center = (left + (start + end) / 2) * 2
    rnd = random.Random(3)
    dots = _clouds(width * 2, rows * 4, center, rnd)

    scene = []
    for row in range(rows):
        line = []
        inside = 0 <= row - top < len(word)
        for column in range(width):
            cell = [dots[row * 4 + j][column * 2 + i] for j in range(4) for i in range(2)]
            place = column - left
            letter = word[row - top].ljust(size)[place] if inside and 0 <= place < size else None
            body = [dot[2] for dot in cell if dot and dot[3] > 0.55]
            back = _mix(_mean(body), _PAPER, 0.62) if len(body) >= 6 else None
            if letter == "█":
                line.append(_letter(place, start, end, rnd))
                continue
            if letter not in (None, " "):
                ink = _ORANGE if place < (start + end) / 2 else _PURPLE
                line.append(_Cell(_style(_mix(ink, _PAPER, 0.35), back), letter, open=False))
                continue
            seen = [
                (_BITS[index // 2][index % 2], dot)
                for index, dot in enumerate(cell)
                if dot and dot[0] < 1
            ]
            # Quieter between the letters, so the words stay in front.
            inks = [_mix(dot[2], _PAPER, 0.45) if letter else dot[2] for _, dot in seen]
            bits, waves = _split([(bit, dot[0], dot[1]) for bit, dot in seen])
            style = _style(_mean(inks) if inks else _PAPER, back)
            line.append(_Cell(style, bits=bits, waves=waves, open=letter is None))
        scene.append(line)
    return scene, center, rows * 2


def _letter(place: int, start: int, end: int, rnd: random.Random) -> _Cell:
    """Solid ink, except in the shared S, where purple dots take over the orange."""
    if not start <= place < end:
        ink = _ORANGE if place < start else _PURPLE
        return _Cell(_style(ink, None), "█", glint=rnd.randrange(STEPS), open=False)
    share = (place - start + 0.5) / (end - start)
    bits, waves = _split(
        [(1 << bit, (rnd.random() - share) / 0.25, rnd.randrange(STEPS)) for bit in range(8)]
    )
    return _Cell(_style(_PURPLE, _ORANGE), bits=bits, waves=waves, open=False)


@lru_cache(maxsize=4)
def _particles(width: int) -> tuple[tuple[float, float, float, int, Style], ...]:
    """Loose dots as (start, angle, reach, speed, style): orange from the left, purple right."""
    rnd = random.Random(11)
    made = []
    for index in range(width // 2):
        purple = index % 2
        tones = _TONES["purple" if purple else "orange"]
        angle = (0 if purple else math.pi) + rnd.uniform(-0.45, 0.45)
        style = _style(_mix(tones[1], tones[2], rnd.random()), None)
        made.append((rnd.random(), angle, rnd.uniform(0.7, 1.15), rnd.choice((1, 1, 2)), style))
    return tuple(made)


def _flying(width: int, rows: int, step: int, center: float, middle: float) -> dict:
    """Where the loose dots are now, by cell: they spiral into the S and start again."""
    cells: dict[tuple[int, int], tuple[int, Style]] = {}
    for start, angle, reach, speed, style in _particles(width):
        progress = (start + step * speed / STEPS) % 1
        distance = reach * (1 - progress)
        turned = angle + 2.6 * progress**2
        x = int(center + math.cos(turned) * distance * width)
        y = int(middle + math.sin(turned) * distance * rows * 4)
        if 0 <= x < width * 2 and 0 <= y < rows * 4:
            place = y // 4, x // 2
            bits = cells.get(place, (0, style))[0] | _BITS[y % 4][x % 2]
            cells[place] = bits, style
    return cells


Frame = list[list[tuple[str, Style]]]


@lru_cache(maxsize=256)
def _blank(style: Style) -> Style:
    return Style(bgcolor=style.bgcolor)


def frame(width: int, rows: int, step: int = 0) -> Frame:
    """Draw one frame as rows of characters. The same size and step always look the same."""
    scene = _scene(width, rows)
    if scene is None:
        orange, purple = Style(color=ORANGE, bold=True), Style(color=PURPLE, bold=True)
        return [[(letter, orange if n < 3 else purple) for n, letter in enumerate("AWSHERLOCK")]]
    cells, center, middle = scene
    flying = _flying(width, rows, step, center, middle)
    drawn = []
    for row, line in enumerate(cells):
        letters = []
        for column, cell in enumerate(line):
            if cell.text:
                glint = cell.glint is not None and _WAVE[(cell.glint + step) % STEPS] > 0.995
                letters.append(("▓" if glint else cell.text, cell.style))
                continue
            bits, style = cell.bits, cell.style
            for bit, need, phase in cell.waves:
                if _WAVE[(phase + step * _FLOW) % STEPS] > need:
                    bits |= bit
            if cell.open and (row, column) in flying:
                more, ink = flying[row, column]
                bits, style = bits | more, style + ink
            if bits:
                letters.append((chr(0x2800 + bits), style))
            else:
                letters.append((" ", _blank(style)))
        drawn.append(letters)
    return drawn


def changes(before: Frame, after: Frame) -> list[tuple[int, int, int]]:
    """Find what to redraw as (column, row, width), one span per row.

    Textual rewrites a row from its start for every span, so several would cost more.
    """
    spans = []
    for row, (old, new) in enumerate(zip(before, after)):
        moved = [column for column, (a, b) in enumerate(zip(old, new)) if a != b]
        if moved:
            spans.append((moved[0], row, moved[-1] + 1 - moved[0]))
    return spans


def _inks(tones: dict[str, tuple[RGB, ...]], paper: RGB) -> list[RGB]:
    """A few tones per cloud. Neighbors that share one need no new color code."""
    made = []
    for pale, middle, strong in tones.values():
        for tone in (pale, _mix(pale, middle, 0.5), middle, _mix(middle, strong, 0.5), strong):
            made += [tone, _mix(tone, paper, 0.45), _mix(tone, paper, 0.62)]
    return made


_CLOUD_INKS = _inks(_TONES, _PAPER)
_INKS = (*_CLOUD_INKS, _ORANGE, _PURPLE, _PAPER)
# What each cloud ink becomes at night, tone for tone.
NIGHT_INKS = dict(zip(_CLOUD_INKS, _inks(_NIGHT_TONES, _rgb(NIGHT[PAPER]))))


@lru_cache(maxsize=4096)
def _style(ink: RGB, back: RGB | None) -> Style:
    def nearest(color: RGB) -> Color:
        return Color.from_rgb(
            *min(_INKS, key=lambda tone: sum((a - b) ** 2 for a, b in zip(tone, color)))
        )

    return Style(color=nearest(ink), bgcolor=nearest(back) if back is not None else None)
