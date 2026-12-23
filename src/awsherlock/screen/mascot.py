"""The AWSherlock cat in a sideways mesh cap, drawn with braille dots like the original."""

from rich.style import Style
from rich.text import Text

from awsherlock.screen.theme import INK, ORANGE, PURPLE, PURPLE_DEEP

_ROWS = """\
               ⢀⣀⣀⠤⠤⠤⠤⠤⠤⣀⡀     ⣠
          ⣀⠤⠖⠎⢉⣥⣤⡄⠁⠅⠅⠅⠅⠅⠅⠍⠦⡀ ⢀⠔⢹
        ⡠⠎⠅⠅⠅⠅⠄⠉⠙⣿⣆⠁⠅⠅⠅⠅⠅⠅⠅⠝⡔⠁⣰⡀⡇
       ⢰⠅⠅⠅⠅⠅⠅⠅⠅⠅⣸⣿⣧⡀⠅⠅⠅⠅⠅⠅⠅⢵⣰⠃⡇⢇
       ⢸⠅⠅⠅⠅⠅⠅⠅⠅⢰⣿⠃⠻⣷⡀⠁⠁⠅⠅⠅⠅⠍⡇ ⢧⢸
       ⢸⠅⠅⠅⠅⠅⠅⠅⠠⣿⠇⠄⠄⠙⠿⠟ ⢅⣅⠥⠕⠋⠁ ⢸⠈⡆
       ⢸⡅⠅⠅⠅⠅⠅⠅⣄⣄⣄⠥⠥⠕⠓⠓⠉⠁       ⣀⡇
 ⣤⣤⣴⣶⣶⣾⣿⣿⣿⣿⣿⣿⣿⠋           ⣀⣀   ⢸ ⠉
⠈⠻⠛⠛⠛⠿⠯⡉⠉⠉⠉⠉⣤⣤⣤⣶⠶⠶⡒  ⢲⢿⣛⡟⠛⠛⡏    ⡱⠦⠄
  ⠠⠤⠤⠤⠄⡸    ⠸⣸⣾⡇ ⢀⠇  ⠈⢞⣿⠃⣀⡰⠁   ⠸⡀⠒⠒⠊⠉⠉
   ⠤⠤⠤⠼⠤⠤⡀   ⠈⠒⠒⠒⠁ ⢲⡶⠂  ⠉     ⡠⠤⠬⠶⠒⠲⠤⠄
         ⠈⠢⣀      ⠤⠞⠑⠲⠖⠚⠁  ⢀⡠⠒⠁
            ⠉⠑⠒⠢⠤⠤⠤⠤⠤⠤⠤⠤⠔⠒⠊⠁
"""
# The color of each cell: c cap and lambda, b brim, o sticker. Anything else is ink.
_COLORS = """\
...............ccccccccccc
..........cccccccccccccccccc
........ccccccccccccccccccccc.cc
.......ccccccccccccccccccccccccc
.......ccccccccccccccccccccccc.c
.......cccccccccccccccc.cccccc.c
.......cccccccccccccccccc
.bbbobbbbbbbbbb
bbbbobbbbbbb

...................ccc


"""
_STYLES = {
    "c": Style(color=PURPLE),
    "b": Style(color=PURPLE_DEEP),
    "o": Style(color=ORANGE),
}
WIDTH = 38


def mascot() -> Text:
    """A half-asleep, unimpressed cat whose cap covers the left ear."""
    lines = []
    for row, colors in zip(_ROWS.splitlines(), _COLORS.splitlines()):
        line = Text(no_wrap=True)
        for character, color in zip(row.ljust(WIDTH), colors.ljust(WIDTH, ".")):
            line.append(character, _STYLES.get(color, Style(color=INK)))
        lines.append(line)
    return Text("\n").join(lines)
