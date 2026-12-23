"""The particles behind the screen: an orange cloud and a purple one meet in the S that AWS and
SHERLOCK share. Everything is drawn from braille dots and blocks.

The dots flow into the S. The motion repeats every STEPS frames.
"""

from dataclasses import dataclass
from functools import lru_cache
import math
import random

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


@lru_cache(maxsize=4)
def _clouds(
    width: int, height: int, center: float, middle: float
) -> list[list[tuple[float, int, RGB, float] | None]]:
    """Dots as (need, phase, color, density); a dot is lit while its wave is above need.

    A swirl folds the two clouds into each other. Shape and texture are sampled for blocks of
    two by two dots, which is fast enough for a whole terminal and looks the same.
    """
    rnd = random.Random(3)
    dots: list[list[tuple[float, int, RGB, float] | None]] = [[None] * width for _ in range(height)]
    for top in range(0, height, 2):
        for left in range(0, width, 2):
            dx, dy = (left - center) / height, (top - middle) / height * 1.15
            clash = math.exp(-math.hypot(dx * 0.75, dy) * 2.0)  # 1 at the shared S
            angle = 4.2 * clash
            u = dx * math.cos(angle) - dy * math.sin(angle)
            v = dx * math.sin(angle) + dy * math.cos(angle)
            grain = _texture(u * 3.1 + 11, v * 4.2 + 5)
            path = 0.16 * math.sin(u * 2.0 + 0.6) + 0.05 * math.sin(u * 5 + 1)
            reach = 0.06 + 0.44 * (1 - 0.5 * min(1.0, abs(u) * height / width)) + 0.2 * clash
            depth = 1 - abs(v - path) / reach + (grain - 0.5) * 1.5
            density = min(1.0, depth * 0.95) * (0.35 + grain * 1.05)
            phase = round((abs(u) * 0.9 + grain * 1.6) * STEPS) % STEPS  # Runs toward the S.
            streak = 0.0
            if depth > 0:
                streak = max(0.0, (_texture(u * 2.2 + 40, v * 9 + 2) - 0.58) * 4.5)
            loose = 0.03 + 0.1 * clash if depth > -0.7 else 0.012
            for y in range(top, min(top + 2, height)):
                for x in range(left, min(left + 2, width)):
                    blend = (rnd.random() - 0.5) * 1.1 * clash
                    side = "orange" if u + (grain - 0.5) * 0.7 + blend < 0 else "purple"
                    tones = _TONES[side]
                    if depth <= 0:
                        if rnd.random() < loose:
                            color = _mix(tones[1], tones[2], rnd.random())
                            dots[y][x] = (-0.3, rnd.randrange(STEPS), color, 0.0)
                        continue
                    threshold = (_BAYER[y % 4][x % 2] + rnd.random()) / 8
                    need = (threshold / density - 1) / _SWING
                    color = _mix(_mix(tones[0], tones[1], density * 1.25), tones[2], streak)
                    dots[y][x] = (need, phase, color, density)
    return dots


@dataclass(frozen=True)
class _Cell:
    """Braille dots of one character: some always lit, some following a wave."""

    style: Style
    bits: int = 0
    waves: tuple[tuple[int, float, int], ...] = ()  # (bit, need, phase)

    def lit(self, step: int) -> int:
        bits = self.bits
        for bit, need, phase in self.waves:
            if _WAVE[(phase + step * _FLOW) % STEPS] > need:
                bits |= bit
        return bits


def _split(dots: list[tuple[int, float, int]]) -> tuple[int, tuple[tuple[int, float, int], ...]]:
    """Separate dots that are always lit from those that change; drop the rest."""
    bits = sum(bit for bit, need, _ in dots if need < -1)
    return bits, tuple(dot for dot in dots if -1 <= dot[1] < 1)


@lru_cache(maxsize=4)
def _cells(width: int, rows: int, center: float, middle: float) -> list[list[_Cell]]:
    dots = _clouds(width * 2, rows * 4, center, middle)
    cells = []
    for row in range(rows):
        line = []
        for column in range(width):
            cell = [dots[row * 4 + j][column * 2 + i] for j in range(4) for i in range(2)]
            body = [dot[2] for dot in cell if dot and dot[3] > 0.55]
            back = _mix(_mean(body), _PAPER, 0.62) if len(body) >= 6 else None
            seen = [
                (_BITS[index // 2][index % 2], dot)
                for index, dot in enumerate(cell)
                if dot and dot[0] < 1
            ]
            bits, waves = _split([(bit, dot[0], dot[1]) for bit, dot in seen])
            ink = _mean([dot[2] for _, dot in seen]) if seen else _PAPER
            line.append(_Cell(_style(ink, back), bits, waves))
        cells.append(line)
    return cells


@lru_cache(maxsize=4)
def _particles(count: int) -> tuple[tuple[float, float, float, int, Style], ...]:
    """Loose dots as (start, angle, reach, speed, style): orange from the left, purple right."""
    rnd = random.Random(11)
    made = []
    for index in range(count):
        purple = index % 2
        tones = _TONES["purple" if purple else "orange"]
        angle = (0 if purple else math.pi) + rnd.uniform(-0.9, 0.9)
        style = _style(_mix(tones[1], tones[2], rnd.random()), None)
        made.append((rnd.random(), angle, rnd.uniform(0.6, 1.2), rnd.choice((1, 1, 2)), style))
    return tuple(made)


@dataclass(frozen=True)
class Wordmark:
    rows: tuple[str, ...]
    start: int  # The columns of the shared S.
    end: int

    @property
    def width(self) -> int:
        return max(map(len, self.rows))

    def cell(self, x: int, y: int, step: int) -> tuple[str, Style] | None:
        """One character of the words, or None between the letters."""
        row = self.rows[y]
        letter = row[x] if x < len(row) else " "
        if letter == " ":
            return None
        shared = self.start <= x < self.end
        orange = x < (self.start + self.end) / 2
        if letter != "█":
            return letter, _style(_mix(_ORANGE if orange else _PURPLE, _PAPER, 0.35), None)
        seed = (x * 37 + y * 59) % STEPS
        if not shared:
            glint = _WAVE[(seed + step) % STEPS] > 0.995
            return "▓" if glint else "█", _style(_ORANGE if orange else _PURPLE, None)
        # Purple dots take over the orange from left to right, and never quite settle.
        share = (x - self.start + 0.5) / (self.end - self.start)
        bits = 0
        for bit in range(8):
            value = _LATTICE[(seed * 8 + bit) & 4095]
            if value < share + 0.12 * _WAVE[(seed + bit * 11 + step) % STEPS]:
                bits |= 1 << bit
        return chr(0x2800 + bits) if bits else " ", _style(_PURPLE, _ORANGE)


LARGE, SMALL = (Wordmark(*mark) for mark in _WORDMARKS)


def tiny_wordmark() -> list[list[tuple[str, Style]]]:
    """The words in three rows of half blocks, for the corner of a conversation."""
    rows = [row.ljust(SMALL.width) for row in SMALL.rows] + [" " * SMALL.width]
    lines = []
    for upper, lower in zip(rows[::2], rows[1::2]):
        line = []
        for x, pair in enumerate(zip(upper, lower)):
            shape = {"██": "█", "█ ": "▀", " █": "▄"}.get("".join(pair), " ")
            ink = _ORANGE if x < (SMALL.start + SMALL.end) / 2 else _PURPLE
            line.append((shape, _style(ink, None)))
        lines.append(line)
    return lines


class Field:
    """The particles for one terminal size, drawn row by row."""

    def __init__(self, width: int, rows: int, center: float, middle: float) -> None:
        """Center and middle are the character position where the clouds meet."""
        self.width, self.rows = width, rows
        self._center, self._middle = center * 2, middle * 4
        self._lines = _cells(width, rows, self._center, self._middle)
        self._loose = _particles(max(20, width * rows // 60))

    def loose(self, step: int) -> dict[int, dict[int, tuple[int, Style]]]:
        """Where the loose dots are now: they spiral into the S and start again."""
        found: dict[int, dict[int, tuple[int, Style]]] = {}
        for start, angle, reach, speed, style in self._loose:
            progress = (start + step * speed / STEPS) % 1
            distance = reach * (1 - progress)
            turned = angle + 2.6 * progress**2
            x = int(self._center + math.cos(turned) * distance * self.width)
            y = int(self._middle + math.sin(turned) * distance * self.rows * 3)
            if 0 <= x < self.width * 2 and 0 <= y < self.rows * 4:
                line = found.setdefault(y // 4, {})
                bits = line.get(x // 2, (0, style))[0] | _BITS[y % 4][x % 2]
                line[x // 2] = bits, style
        return found

    def row(
        self, y: int, step: int, loose: dict[int, tuple[int, Style]], faint: int
    ) -> list[tuple[str, Style]]:
        """One line of characters. Faint 0 is full strength, 3 is barely there."""
        line = []
        for x, cell in enumerate(self._lines[y]):
            bits, style = cell.lit(step), cell.style
            if x in loose:
                bits, style = bits | loose[x][0], loose[x][1]
            line.append((chr(0x2800 + bits) if bits else " ", fade(style, faint)))
        return line


_FADES = (0.45, 0.62, 0.82)


def _inks(tones: dict[str, tuple[RGB, ...]], paper: RGB) -> list[RGB]:
    """A few tones per cloud, each followed by its fainter versions."""
    made = []
    for pale, middle, strong in tones.values():
        for tone in (pale, _mix(pale, middle, 0.5), middle, _mix(middle, strong, 0.5), strong):
            made += [tone, *(_mix(tone, paper, amount) for amount in _FADES)]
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


_NEXT_FADE = {
    ink: _CLOUD_INKS[index + (index % 4 < 3)] for index, ink in reversed([*enumerate(_CLOUD_INKS)])
}


@lru_cache(maxsize=4096)
def fade(style: Style, faint: int) -> Style:
    """Step a cloud ink toward the paper. Faint dots lose the glow behind them."""
    if not faint or style.color is None:
        return style
    ink = tuple(style.color.triplet)
    for _ in range(faint):
        ink = _NEXT_FADE.get(ink, ink)
    back = style.bgcolor if faint < 2 else None
    return Style(color=Color.from_rgb(*ink), bgcolor=back)
