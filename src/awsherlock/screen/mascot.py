"""The AWSherlock cat in a sideways snapback cap, for the harness screen."""

from rich.style import Style
from rich.text import Text

from awsherlock.screen.theme import INK, ON_DARK, ORANGE, PAPER, PURPLE, PURPLE_DEEP

_ROWS = """\
           ▗▄▄▄▄▄▄▄▄
       ▗▄  ⠈⠋⠻⣦      ▄
      ▐      ⢀⣿⣷⡀     ▌
             ⣾⠇⠘⣷⡄         ⣀⣀⣠⣤⣤⡶⠶⠒⢲⡄
      ▜     ⠸⠏  ⠈⠛⠃    ▌⠉⠙⠛⠉⠁      ⢰⠇
      ▐ ▗▄▄▖   ▛▀▀▀▀              ⢰⡞
▄▄▄▄●   ▀▀▀▘ ⢠⡴⢞⣷⣦    ⠰⣿⣿⠳⢦⡀     ⣴⠛
▀▀▀▘   ⢀⣈⠙⢷⣆⢰⡟⠁⣿⠁⢸⡆   ⢀⡏⠈⢷⠈⢻⣆⣀⣀⣰⣞⡃
       ⠘⢿⣟⠓⠂⢸  ⢻⡀⣸⠃    ⢷⣤⡾  ⣿⠉⠁⣠⡞⠃
         ⠉⣿⣀⣬⣅ ⠈⠉⠉⠐⠛⠓   ⠉⢀⣠⣄⡭ ⢾⡉
         ⢰⡇ ⠈⠉    ⠶⢶⡖⠒⡇   ⠈⢉⣄⣀⣀⣻⡆
         ⠈⠉⠉⠉⠹⣶⣤⣤⣤⡀ ⠹⠶⠇ ⢤⣴⠾⠋⠉⠉⠉⠉⠁
"""
# Foreground and background of the same cells: c cap, b brim, l lambda, s sticker.
# A dot, or a missing cell, is ink line work on paper.
_FOREGROUND = """\
...........ccccccccc
.......ccccllllccccccc
......cccccccllllcccccc
......ccccccclllllccccc
......ccccccllcclllccccc
......ccbbbbcccccccc
bbbbsbbbbbbb
bbbb




"""
_BACKGROUND = """\

.........cccccccccccc
.......ccccccccccccccc
......ccccccccccccccccc
.......cccccccccccccccc
.......cccccccc
....bbbb





"""
_COLORS = {"c": PURPLE, "b": PURPLE_DEEP, "l": ON_DARK, "s": ORANGE}
WIDTH = 37


def mascot() -> Text:
    """Ink line work under a flat cap whose brim points past the covered left ear."""
    lines = []
    layers = zip(_ROWS.splitlines(), _FOREGROUND.splitlines(), _BACKGROUND.splitlines())
    for row, front, back in layers:
        line = Text(no_wrap=True)
        for character, ink, fill in zip(
            row.ljust(WIDTH), front.ljust(WIDTH, "."), back.ljust(WIDTH, ".")
        ):
            style = Style(color=_COLORS.get(ink, INK), bgcolor=_COLORS.get(fill, PAPER))
            line.append(character, style)
        lines.append(line)
    return Text("\n").join(lines)
