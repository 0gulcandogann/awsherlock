"""Record docs/assets/demo.gif: the real screen on the demo files, typed line by line.

    python scripts/draw_demo.py

No AWS account, no model and no cost. Needs Pillow and the font Cascadia Mono, or a path to another
monospaced font as the only argument. Run it again when the screen has changed.
"""

import asyncio
import os
from pathlib import Path
import sys
import tempfile

from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "docs/assets/demo.gif"
FONT = "C:/Windows/Fonts/CascadiaMono.ttf"
COLUMNS, ROWS, WIDTH, HEIGHT = 100, 31, 11, 22
PAPER = "#ECEDE7"
# What is typed, and how long somebody needs to read what comes of it.
SCRIPT = (
    ("/open examples/demo-investigation-snapshot.json", 2600),
    ("/leads", 2600),
    ("/cicd examples/insecure-pipeline", 3600),
    ("/findings", 900),
    ("/fix 3", 4200),
)
Cells = list[list[tuple[str, str, str | None, bool]]]


async def record() -> list[tuple[Cells, int]]:
    from awsherlock.screen import night
    from awsherlock.screen.app import HarnessApp, Prompt

    night.SETTINGS = Path(tempfile.mkdtemp()) / "screen.json"  # Not the settings of this computer.
    frames: list[tuple[Cells, int]] = []
    app = HarnessApp()

    def shoot(milliseconds: int) -> None:
        rows = []
        for strip in app.screen._compositor.render_strips():
            row = []
            for text, style, _ in strip:
                front = style.color.triplet.hex if style and style.color else "#1E142E"
                back = style.bgcolor.triplet.hex if style and style.bgcolor else None
                if style and style.reverse:
                    front, back = back or PAPER, front
                row += [(letter, front, back, bool(style and style.bold)) for letter in text]
            rows.append(row)
        frames.append((rows, milliseconds))

    async with app.run_test(size=(COLUMNS, ROWS)) as pilot:
        await pilot.pause(0.5)
        shoot(1400)
        for line, reading in SCRIPT:
            prompt = app.query_one(Prompt)
            for end in range(3, len(line) + 3, 3):
                app.set_prompt(line[:end])
                await pilot.pause()
                app.action_dismiss_menu()
                await pilot.pause()
                shoot(70)
            shoot(350)
            assert prompt.value == line
            await pilot.press("enter")
            await app.workers.wait_for_complete()
            await pilot.pause(0.6)
            shoot(reading)
    return frames


def draw(cells: Cells, font: ImageFont.FreeTypeFont, bold: ImageFont.FreeTypeFont) -> Image.Image:
    picture = Image.new("RGB", (COLUMNS * WIDTH, ROWS * HEIGHT), PAPER)
    pen = ImageDraw.Draw(picture)
    dots = [(0, 0), (0, 1), (0, 2), (1, 0), (1, 1), (1, 2), (0, 3), (1, 3)]  # Braille's order.
    for y, row in enumerate(cells):
        for x, (letter, front, back, strong) in enumerate(row):
            left, top = x * WIDTH, y * HEIGHT
            box = (left, top, left + WIDTH - 1, top + HEIGHT - 1)
            if back:
                pen.rectangle(box, fill=back)
            if letter == "█":
                pen.rectangle(box, fill=front)
            elif 0x2800 <= ord(letter) < 0x2900:
                for bit, (across, down) in enumerate(dots):
                    if (ord(letter) - 0x2800) >> bit & 1:
                        at = left + 1 + across * 5, top + 1 + down * 5.5
                        pen.ellipse((*at, at[0] + 3, at[1] + 3), fill=front)
            elif letter == "●":  # The font's own is much smaller.
                pen.ellipse((left + 1, top + 7, left + 9, top + 15), fill=front)
            elif letter.strip():
                pen.text((left, top + 1), letter, font=bold if strong else font, fill=front)
    return picture


def main() -> None:
    os.chdir(ROOT)
    # Nothing may move but the text, and nothing may come from this computer or from AWS.
    os.environ |= {"TEXTUAL_ANIMATIONS": "none", "COLORTERM": "truecolor"}
    os.environ |= {"AWS_CONFIG_FILE": os.devnull, "AWS_SHARED_CREDENTIALS_FILE": os.devnull}
    os.environ |= {"AWS_DEFAULT_REGION": "eu-central-1", "AWSHERLOCK_NO_HISTORY": "1"}
    path = sys.argv[1] if len(sys.argv) > 1 else FONT
    font, bold = (ImageFont.truetype(path, 18) for _ in range(2))
    if path == FONT:
        bold.set_variation_by_name("Bold")
    frames = asyncio.run(record())
    pictures = [draw(cells, font, bold) for cells, _ in frames]
    every = Image.new("RGB", (pictures[0].width, pictures[0].height * 3 + 60))
    for place, at in enumerate((0, len(pictures) // 2, -1)):
        every.paste(pictures[at], (0, place * pictures[0].height))
    # Few letters have the color of a high finding. A patch of each keeps it from being merged.
    used = {
        front
        for cells, _ in frames
        for row in cells
        for letter, front, _, _ in row
        if letter == "●" or letter.isalnum()
    }
    used |= {back for cells, _ in frames for row in cells for _, _, back, _ in row if back}
    for place, color in enumerate(sorted(used)):
        every.paste(color, (place * 60, every.height - 60, place * 60 + 60, every.height))
    palette = every.quantize(96, dither=Image.Dither.NONE)
    first, *rest = (
        picture.quantize(palette=palette, dither=Image.Dither.NONE) for picture in pictures
    )
    first.save(
        OUTPUT,
        save_all=True,
        append_images=rest,
        duration=[milliseconds for _, milliseconds in frames],
        loop=0,
        disposal=1,
        optimize=False,
    )
    seconds = sum(milliseconds for _, milliseconds in frames) / 1000
    print(f"{len(frames)} frames, {seconds:.0f}s, {first.size}, {OUTPUT.stat().st_size // 1024} KB")


if __name__ == "__main__":
    main()
