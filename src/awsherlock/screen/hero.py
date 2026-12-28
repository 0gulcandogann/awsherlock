"""The particles behind the screen: an orange cloud and a purple one meet in the S that AWS and
SHERLOCK share. Everything is drawn from braille dots and blocks.

Both clouds are a texture that slides along the arms of one swirl. A frame depends only on how
far the flow has come, so it can move at any speed and never jumps. A cell is one integer, the
pen in the high half and the character in the low half; 0 is an empty cell.
"""

from dataclasses import dataclass
from functools import lru_cache
import math
import random

from awsherlock.screen.drawing import ASCII_WORDMARK, BANNER
from awsherlock.screen.theme import NIGHT, ORANGE, PAPER, PURPLE

RGB = tuple[int, int, int]
Pen = tuple[RGB, RGB]  # Ink and what is behind it.

_BAYER = ((0, 4), (6, 2), (1, 5), (7, 3))
_BITS = ((0x01, 0x08), (0x02, 0x10), (0x04, 0x20), (0x40, 0x80))

# Lengths are in screen heights: u runs along the arms of the swirl, v across them.
_TWIST = 4.2
_ALONG, _U_STEP = 1024, 0.0025  # The texture repeats along the flow after 2.56 heights.
_ACROSS, _V_STEP = 176, 0.02
_GRAINS = 64
_DEPTHS, _SIDES = 48, 8
_LEVELS = 16
_VARIANTS = 16

# Pens: clouds by side, tone and glow, then sparks by side and strength, then the words.
_TONE_COUNT, _GLOWS, _SPARK_TONES = 6, 4, 3
_SPARKS = 2 * _TONE_COUNT * _GLOWS
_WORDS = _SPARKS + 2 * _SPARK_TONES
_SOLID, _SHADE, _SHARED = _WORDS, _WORDS + 2, _WORDS + 4


def _rgb(value: str) -> RGB:
    return int(value[1:3], 16), int(value[3:5], 16), int(value[5:7], 16)


def _mix(a: RGB, b: RGB, amount: float) -> RGB:
    amount = max(0.0, min(1.0, amount))
    return tuple(round(x + (y - x) * amount) for x, y in zip(a, b))


# Pale, middle and strong tones of the orange and the purple cloud, by day and by night.
_TONES = (
    (("#F0C9AC", "#E98C52", "#D9651E"), ("#CDB2E6", "#9A4BDD", "#6A08B6")),
    (("#5C3823", "#A85A2C", "#EE8745"), ("#41295F", "#7A48BA", "#B07AFF")),
)


# The same clouds where a terminal has only 256 colors. The closest color to a pale orange is a
# yellow there and to a pale purple a pink, so each cloud chooses from tones of its own.
_FEW = (
    (
        ("#D75F00", "#D7875F", "#D7AF87", "#FFD7AF"),
        ("#5F00AF", "#8700D7", "#875FD7", "#AF87D7", "#D7AFFF", "#D7D7FF"),
    ),
    (
        ("#FF875F", "#D7875F", "#AF5F00", "#875F5F", "#444444"),
        ("#AF87FF", "#875FD7", "#5F5FAF", "#5F5F87", "#444444"),
    ),
)


def _closest(color: RGB, tones: tuple[str, ...]) -> RGB:
    return min(map(_rgb, tones), key=lambda tone: sum((a - b) ** 2 for a, b in zip(tone, color)))


@lru_cache(maxsize=64)
def pens(night: bool, faint: int, paper: str | None = None, few: bool = False) -> tuple[Pen, ...]:
    """Every pen, mixed into the paper by faint percent. Few is a terminal with 256 colors."""
    paper = _rgb(paper or (NIGHT[PAPER] if night else PAPER))
    share = faint / 100
    made: list[Pen] = []
    ramps = []
    for tones in _TONES[night]:
        pale, middle, strong = map(_rgb, tones)
        ramps.append(
            [
                (
                    _mix(pale, middle, place * 2)
                    if place < 0.5
                    else _mix(middle, strong, place * 2 - 1)
                )
                for place in (index / (_TONE_COUNT - 1) for index in range(_TONE_COUNT))
            ]
        )

    def faded(tone: RGB, side: int) -> RGB:
        mixed = _mix(tone, paper, share)
        return _closest(mixed, _FEW[night][side]) if few and share < 1 else mixed

    for side, ramp in enumerate(ramps):
        for tone in ramp:
            for glow in range(_GLOWS):
                # The glow goes first, so nothing blocky is left behind an answer.
                strength = 0 if few else glow * 0.11 * max(0.0, 1 - 2 * share)
                made.append((faded(tone, side), _mix(paper, tone, strength)))
    for side, ramp in enumerate(ramps):
        for tone in (ramp[1], ramp[3], ramp[5]):
            made.append((faded(tone, side), paper))
    orange, purple = (_rgb(NIGHT[value] if night else value) for value in (ORANGE, PURPLE))
    made += [(orange, paper), (purple, paper)]
    made += [(_mix(orange, paper, 0.35), paper), (_mix(purple, paper, 0.35), paper)]
    made.append((purple, orange))
    return tuple(made)


def _noise(rnd: random.Random, along: int, across: float) -> list[list[float]]:
    """Smooth noise with so many bumps along the flow, where it joins up with itself."""
    lattice = [
        [rnd.random() for _ in range(along)] for _ in range(int(_ACROSS * _V_STEP * across) + 2)
    ]
    columns = []
    for x in range(_ALONG):
        place = x * along / _ALONG
        left = int(place)
        share = place - left
        columns.append((left, (left + 1) % along, share * share * (3 - 2 * share)))
    rows = []
    for y in range(_ACROSS):
        place = y * _V_STEP * across
        top = int(place)
        share = place - top
        share = share * share * (3 - 2 * share)
        line = [a + (b - a) * share for a, b in zip(lattice[top], lattice[top + 1])]
        rows.append([line[a] + (line[b] - line[a]) * part for a, b, part in columns])
    return rows


@lru_cache(maxsize=1)
def _texture() -> bytes:
    """Rows across the flow, each written twice so that a shifted read needs no wrapping."""
    rnd = random.Random(5)
    layers = [(8, 4.2, 0.44), (17, 8.8, 0.24), (34, 18.0, 0.14), (6, 13.0, 0.28)]  # Last: threads.
    noises = [(_noise(rnd, along, across), weight) for along, across, weight in layers]
    made = bytearray()
    for y in range(_ACROSS):
        lines = [[value * weight for value in noise[y]] for noise, weight in noises]
        row = bytes(
            max(0, min(_GRAINS - 1, int((sum(values) - 0.57) * 1.15 * _GRAINS + _GRAINS / 2)))
            for values in zip(*lines)
        )
        made += row + row
    return bytes(made)


@lru_cache(maxsize=1)
def _densities() -> bytes:
    """Side and density of a spot, from its depth in the cloud, its place and the grain."""
    made = bytearray()
    for depth in range(_DEPTHS):
        for side in range(_SIDES):
            for grain in range(_GRAINS):
                value = grain / (_GRAINS - 1)
                inside = depth / (_DEPTHS - 1) * 1.8 - 0.8 + (value - 0.5) * 1.5
                density = max(0.0, min(1.0, inside * 0.9) * (0.2 + value * 0.95))
                purple = (side + 0.5) / _SIDES - 0.5 + (value - 0.5) * 0.7 >= 0
                level = min(_LEVELS - 1, round(density * (_LEVELS - 1)))
                made.append(purple * _LEVELS + level)
    return bytes(made)


@lru_cache(maxsize=1)
def _cells() -> list[int]:
    """The finished cell for a dither variant and the densities of its upper and lower half."""
    rnd = random.Random(3)
    made = []
    for _ in range(_VARIANTS):
        limits = [[(_BAYER[y][x] + rnd.random()) / 8 for x in range(2)] for y in range(4)]
        halves = [
            [
                sum(
                    _BITS[y][x]
                    for y in rows
                    for x in range(2)
                    if level / (_LEVELS - 1) > limits[y][x]
                )
                for level in range(_LEVELS)
            ]
            for rows in ((0, 1), (2, 3))
        ]
        for upper in range(2 * _LEVELS):
            for lower in range(2 * _LEVELS):
                a, b = upper % _LEVELS, lower % _LEVELS
                bits = halves[0][a] | halves[1][b]
                side = (upper if a >= b else lower) // _LEVELS
                tone = min(_TONE_COUNT - 1, (a + b) * _TONE_COUNT // (2 * _LEVELS - 5))
                glow = max(0, min(_GLOWS - 1, (min(a, b) - 6) // 2))
                pen = (side * _TONE_COUNT + tone) * _GLOWS + glow
                made.append(pen << 16 | 0x2800 + bits if bits else 0)
    return made


@dataclass(frozen=True)
class Wordmark:
    rows: tuple[str, ...]
    start: int  # The columns of the shared S.
    end: int

    @property
    def width(self) -> int:
        return max(map(len, self.rows))

    def cell(self, x: int, y: int, flow: float, gone: float) -> int | None:
        """One character of the words, or None between the letters.

        While the words go away, each letter crumbles into dots at its own moment.
        """
        row = self.rows[y]
        letter = row[x] if x < len(row) else " "
        if letter == " ":
            return None
        seed = (x * 37 + y * 59) % 97 / 97
        left = 1 - (gone * 1.7 - seed * 0.7)
        if left <= 0:
            return None
        purple = x >= (self.start + self.end) / 2
        if left < 1:
            bits = sum(1 << bit for bit in range(8) if (seed * 31 + bit * 0.37) % 1 < left)
            return (_SOLID + purple) << 16 | 0x2800 + bits if bits else None
        if letter != "█":
            return (_SHADE + purple) << 16 | ord(letter)
        if not self.start <= x < self.end:
            return (_SOLID + purple) << 16 | ord(letter)
        # Purple dots take over the orange from left to right, and never quite settle.
        share = (x - self.start + 0.5) / (self.end - self.start)
        bits = 0
        for bit in range(8):
            wave = math.sin(flow * 14 + seed * 40 + bit * 2.4)
            if (seed * 53 + bit * 0.618) % 1 < share + 0.12 * wave:
                bits |= 1 << bit
        return _SHARED << 16 | 0x2800 + bits


# Each wordmark with the columns of the shared S.
LARGE = Wordmark(tuple(row[54:].rstrip() for row in BANNER.splitlines()[8:14]), 18, 26)
SMALL = Wordmark(tuple(ASCII_WORDMARK.replace("#", "█").splitlines()), 12, 17)


class Field:
    """The particles for one terminal size."""

    def __init__(self, width: int, rows: int, center: float, middle: float) -> None:
        """Center and middle are the character position where the clouds meet."""
        self.width, self.rows = width, rows
        self._center, self._middle = center * 2, middle * 4
        self._height = rows * 4
        self._lines = [self._line(y) for y in range(rows)]
        rnd = random.Random(11)
        far = max(center, width - center) * 2 / self._height
        self._sparks = [
            (
                rnd.random(),
                -1 if index % 2 else 1,
                rnd.uniform(0.75, 1.1) * far,
                rnd.uniform(-0.7, 0.7),
                rnd.uniform(0.6, 1.7),
            )
            for index in range(max(20, width * rows // 9))
        ]

    def _line(self, y: int) -> tuple[int, list[tuple[int, int, int, int, int]]]:
        """Where each cell of a row reads the texture; the first number is its left end."""
        rnd = random.Random(y)
        cells = []
        for x in range(self.width):
            spots = []
            for half in (1, 3):
                dx = (x * 2 + 1 - self._center) / self._height
                dy = (y * 4 + half - self._middle) / self._height * 1.15
                clash = math.exp(-math.hypot(dx, dy) * 1.8)  # 1 where the clouds meet.
                sin, cos = math.sin(_TWIST * clash), math.cos(_TWIST * clash)
                u, v = dx * cos - dy * sin, dx * sin + dy * cos
                path = 0.16 * math.sin(u * 2.0 + 0.6) + 0.05 * math.sin(u * 5 + 1)
                reach = 0.06 + 0.44 * (1 - 0.5 * min(1.0, abs(u) * self._height / self.width / 2))
                depth = 1 - abs(v - path) / (reach + 0.2 * clash)
                blend = (rnd.random() - 0.5) * 1.1 * clash
                depth_index = max(0, min(_DEPTHS - 1, round((depth + 0.8) / 1.8 * (_DEPTHS - 1))))
                side = max(0, min(_SIDES - 1, int((u + blend + 0.5) * _SIDES)))
                across = v + 0.35 * math.tanh(3 * u)  # So the two arms do not mirror each other.
                row = max(0, min(_ACROSS - 1, int(across / _V_STEP + _ACROSS / 2)))
                along = int(abs(u) / _U_STEP + rnd.random()) % _ALONG
                spots += [(depth_index * _SIDES + side) * _GRAINS, row * 2 * _ALONG + along]
            cells.append((rnd.randrange(_VARIANTS) * 4 * _LEVELS**2, *spots))
        limit = 3 * _SIDES * _GRAINS  # Never a dot this far outside the clouds.
        used = [x for x, cell in enumerate(cells) if max(cell[1], cell[3]) >= limit]
        if not used:
            return 0, []
        return used[0], cells[used[0] : used[-1] + 1]

    def frame(self, flow: float) -> list[list[int]]:
        """All rows after the flow has come this many screen heights."""
        texture, densities, finished = _texture(), _densities(), _cells()
        shift = int(flow / _U_STEP) % _ALONG
        double = 2 * _LEVELS
        frame = []
        for left, cells in self._lines:
            row = [
                finished[
                    variant
                    + densities[upper + texture[a + shift]] * double
                    + densities[lower + texture[b + shift]]
                ]
                for variant, upper, a, lower, b in cells
            ]
            frame.append([0] * left + row + [0] * (self.width - left - len(row)))
        self._add_sparks(frame, flow)
        return frame

    def _add_sparks(self, frame: list[list[int]], flow: float) -> None:
        """Loose dots ride the same swirl: they drift in, speed up and fade in the S."""
        exp, sin, cos, hypot = math.exp, math.sin, math.cos, math.hypot
        width, height = self.width * 2, self._height
        for start, side, far, v, speed in self._sparks:
            left = 1 - (start + flow * speed / far) % 1
            u = side * far * left**1.25
            across = v * (0.25 + 0.75 * left)
            angle = _TWIST * exp(-hypot(u, across) * 1.8)
            x = int(self._center + (u * cos(angle) + across * sin(angle)) * height)
            if not 0 <= x < width:
                continue
            y = int(self._middle + (across * cos(angle) - u * sin(angle)) * height / 1.15)
            if not 0 <= y < height:
                continue
            tone = min(_SPARK_TONES - 1, int(min(1 - left, left * 1.5) * 45))
            pen = _SPARKS + (side > 0) * _SPARK_TONES + tone
            row = frame[y // 4]
            bit, cloud = _BITS[y % 4][x % 2], row[x // 2]
            # Inside a cloud a dot takes its color, so it never tears a hole.
            row[x // 2] = cloud | bit if cloud else pen << 16 | 0x2800 + bit
