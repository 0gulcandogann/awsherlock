"""The opening picture: an orange cloud carries AWS, a purple one SHERLOCK, and they
collide in the S both words share. Everything is drawn from braille dots and blocks."""

from functools import lru_cache
import math
import random

from rich.color import Color
from rich.style import Style
from rich.text import Text

from awsherlock.branding import ASCII_WORDMARK, BANNER
from awsherlock.screen.theme import ORANGE, PAPER, PURPLE

RGB = tuple[int, int, int]


def _rgb(value: str) -> RGB:
    return int(value[1:3], 16), int(value[3:5], 16), int(value[5:7], 16)


_PAPER, _ORANGE, _PURPLE = _rgb(PAPER), _rgb(ORANGE), _rgb(PURPLE)
# Pale, middle and strong tones of each cloud, like two inks on uncoated paper.
_TONES = {
    "orange": tuple(map(_rgb, ("#F0C9AC", "#E98C52", "#D9651E"))),
    "purple": tuple(map(_rgb, ("#CDB2E6", "#9A4BDD", "#6A08B6"))),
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
) -> list[list[tuple[bool, RGB, float] | None]]:
    """Dots as (lit, color, density). A swirl folds the two clouds into each other."""
    middle = height / 2
    dots = []
    for y in range(height):
        line: list[tuple[bool, RGB, float] | None] = []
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
                line.append((True, _mix(tones[1], tones[2], rnd.random()), 0.0) if spark else None)
                continue
            density = min(1.0, depth * 0.95) * (0.35 + grain * 1.05)
            lit = density > (_BAYER[y % 4][x % 2] + rnd.random()) / 8
            streak = max(0.0, (_texture(u * 2.2 + 40, v * 9 + 2) - 0.58) * 4.5)
            color = _mix(_mix(tones[0], tones[1], density * 1.25), tones[2], streak)
            line.append((lit, color, density))
        dots.append(line)
    return dots


@lru_cache(maxsize=8)
def hero(width: int, rows: int) -> Text:
    """Draw the scene for this size. The same size always gives the same picture."""
    fitting = [mark for mark in _WORDMARKS if max(map(len, mark[0])) + 2 <= width]
    if not fitting or rows < len(fitting[-1][0]) + 2:
        plain = Text("AWS", Style(color=ORANGE, bold=True))
        return plain.append("HERLOCK", Style(color=PURPLE, bold=True))
    word, start, end = next((mark for mark in fitting if rows >= len(mark[0]) + 2), fitting[-1])
    size = max(map(len, word))
    left, top = (width - size) // 2, (rows - len(word)) // 2
    rnd = random.Random(3)
    dots = _clouds(width * 2, rows * 4, (left + (start + end) / 2) * 2, rnd)

    lines = []
    for row in range(rows):
        line = Text(no_wrap=True)
        inside = 0 <= row - top < len(word)
        for column in range(width):
            cell = [dots[row * 4 + j][column * 2 + i] for j in range(4) for i in range(2)]
            place = column - left
            letter = word[row - top].ljust(size)[place] if inside and 0 <= place < size else None
            body = [dot[1] for dot in cell if dot and dot[2] > 0.55]
            back = _mix(_mean(body), _PAPER, 0.62) if len(body) >= 6 else None
            if letter == "█":
                line.append(*_letter(place, start, end, rnd))
                continue
            if letter not in (None, " "):
                ink = _ORANGE if place < (start + end) / 2 else _PURPLE
                line.append(letter, _style(_mix(ink, _PAPER, 0.35), back))
                continue
            bits, lit = 0, []
            for index, dot in enumerate(cell):
                if dot and dot[0]:
                    bits |= _BITS[index // 2][index % 2]
                    # Quieter between the letters, so the words stay in front.
                    lit.append(_mix(dot[1], _PAPER, 0.45) if letter else dot[1])
            line.append(
                chr(0x2800 + bits) if bits else " ", _style(_mean(lit) if lit else _PAPER, back)
            )
        lines.append(line)
    return Text("\n").join(lines)


def _letter(place: int, start: int, end: int, rnd: random.Random) -> tuple[str, Style]:
    """Solid ink, except in the shared S, where purple dots take over the orange."""
    if not start <= place < end:
        return "█", _style(_ORANGE if place < start else _PURPLE, None)
    share = (place - start + 0.5) / (end - start)
    bits = sum(1 << bit for bit in range(8) if rnd.random() < share)
    return (chr(0x2800 + bits) if bits else " "), _style(_PURPLE, _ORANGE)


def _style(ink: RGB, back: RGB | None) -> Style:
    return Style(
        color=Color.from_rgb(*ink), bgcolor=Color.from_rgb(*back) if back is not None else None
    )
