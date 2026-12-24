"""Draw docs/assets/chain.png: how findings of the demo files meet in one role.

Needs Pillow and the Cascadia Mono font. The texts are what these commands show in the screen:
/open examples/demo-investigation-snapshot.json, /cicd examples/insecure-pipeline and
/load examples/demo-load.json. Usage: python scripts/draw_readme_chain.py FONT OUTPUT
"""

import random
import sys

from PIL import Image, ImageDraw, ImageFont

PAPER, INK, MUTED = "#15111C", "#ECE7F2", "#A79DB3"
PURPLE, ORANGE, ALERT = "#B388FF", "#F0803C", "#FF7A9C"
SCALE = 2
WIDTH, HEIGHT = 860, 420


def main(font_path: str, output: str) -> None:
    big = 2 * SCALE  # Drawn larger and scaled down, for round dots.
    image = Image.new("RGB", (WIDTH * big, HEIGHT * big), PAPER)
    draw = ImageDraw.Draw(image)

    def font(size: float, bold: bool = False) -> ImageFont.FreeTypeFont:
        chosen = ImageFont.truetype(font_path, int(size * big))
        chosen.set_variation_by_axes([700 if bold else 400])
        return chosen

    def text(x: float, y: float, words: str, size: float, color: str, bold: bool = False) -> None:
        draw.text((x * big, y * big), words, font=font(size, bold), fill=color, anchor="lm")

    def mix(first: str, second: str, share: float) -> tuple[int, ...]:
        a, b = (tuple(int(c[i : i + 2], 16) for i in (1, 3, 5)) for c in (first, second))
        return tuple(round(p + (q - p) * share) for p, q in zip(a, b))

    def dot(x: float, y: float, radius: float, color) -> None:
        draw.ellipse(
            [(x - radius) * big, (y - radius) * big, (x + radius) * big, (y + radius) * big],
            fill=color,
        )

    def card(x: float, y: float, w: float, h: float, first: str, second: str) -> None:
        draw.rectangle([x * big, y * big, (x + w) * big, (y + h) * big], fill=PAPER)
        across, down = round(w / 5), round(h / 5)
        for n in range(across + 1):
            for edge in (y, y + h):
                dot(x + n * w / across, edge, 0.95, mix(first, second, n / across))
        for n in range(1, down):
            dot(x, y + n * h / down, 0.95, first)
            dot(x + w, y + n * h / down, 0.95, second)

    left, box, role_x, role_w = 28, 424, 588, 244
    rows = (36, 160, 284)
    middle = 160 + 50
    chance = random.Random(4)
    for y in rows:  # Three streams that end in the role.
        for _ in range(520):
            t = chance.random()
            ease = t * t * (3 - 2 * t)
            spread = 26 * (1 - t) ** 1.4 + 5
            x = left + box + t * (role_x - left - box)
            cy = y + 50 + (middle - y - 50) * ease + chance.gauss(0, spread / 2.4)
            shade = mix(
                PAPER, "#%02x%02x%02x" % mix(ORANGE, PURPLE, t), 0.35 + 0.6 * chance.random()
            )
            dot(x, cy, 0.6 + 0.6 * chance.random(), shade)

    cards = (
        (
            ".github/workflows/deploy.yml",
            "runs a pull request's code with its secrets",
            "AWSH-GHA-002",
        ),
        ("example-webhook-handler", "has a public URL that needs no sign-in", "AWSH-LAMBDA-001"),
        ("example-webhook-handler", "refused 16,060 requests in 7 days", "AWSH-LOAD-001"),
    )
    sources = ("GitHub Actions", "Lambda", "CloudWatch")
    for y, (name, what, check), source in zip(rows, cards, sources):
        card(left, y, box, 100, ORANGE, mix_hex(ORANGE, PURPLE, 0.5))
        text(left + 18, y + 22, source, 12, MUTED)
        draw.text(
            ((left + box - 18) * big, (y + 22) * big), check, font=font(12), fill=MUTED, anchor="rm"
        )
        text(left + 18, y + 49, name, 16, INK, bold=True)
        text(left + 18, y + 76, what, 14, INK)
    levels = (1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 2, 4, 7)  # As shown: ▁▁▁▁▁▁▁▁▁▁▁▂▄▇
    for n, level in enumerate(levels):
        x = left + box - 18 - (len(levels) - n) * 6
        base = rows[2] + 82
        draw.rectangle([x * big, (base - level * 3.4) * big, (x + 4) * big, base * big], fill=ALERT)

    card(role_x, middle - 66, role_w, 132, PURPLE, PURPLE)
    text(role_x + 18, middle - 42, "IAM role", 12, MUTED)
    draw.text(
        ((role_x + role_w - 18) * big, (middle - 42) * big),
        "AWSH-IAM-001",
        font=font(12),
        fill=MUTED,
        anchor="rm",
    )
    text(role_x + 18, middle - 10, "example-webhook-role", 16, INK, bold=True)
    text(role_x + 18, middle + 17, "AdministratorAccess", 14, ALERT, bold=True)
    text(role_x + 18, middle + 42, "both run as this role", 14, INK)
    image.resize((WIDTH * SCALE, HEIGHT * SCALE), Image.LANCZOS).save(output, optimize=True)


def mix_hex(first: str, second: str, share: float) -> str:
    a, b = (tuple(int(c[i : i + 2], 16) for i in (1, 3, 5)) for c in (first, second))
    return "#%02x%02x%02x" % tuple(round(p + (q - p) * share) for p, q in zip(a, b))


if __name__ == "__main__":
    main(*sys.argv[1:])
