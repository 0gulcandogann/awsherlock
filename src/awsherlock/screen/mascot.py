"""The AWSherlock cat in a tilted hard hat, for the harness screen."""

from rich.style import Style
from rich.text import Text

from awsherlock.screen.theme import INK, ON_DARK, PAPER, RUST

_ROWS = """\
        ▗▄▄▄▄▖
    ▗▄ ⢀⣤⣄     ▙▄
   ▟   ⠈⠉⢻⣦       ▖
  ▟      ⣸⡿⣧⡀      ▄▄⣀⣠⣤⠤⠶⠶⠾⠛⠋⠉⢷
 ▐      ⢰⡿ ⠘⢷⣤    ▀▀▀⠈⠁        ⡟
 ▜      ⠛⠁ ▛▀▀▀   ⢀⣀⣀        ⢀⡿⠁
▄▟   ▛▀▀▘⣶⢛⣽⠿⡆    ⢻⡿⣏⠛⣦⡀    ⣰⠏⠁
▀▀▘⣤⣄⣙⠿⠄⡿⠁⢸⡇ ⣿    ⢼ ⠘⡇⠈⢿⣤⣤⠤⠿⣭
   ⠙⢿⣍⡉ ⣇ ⠈⣧⣠⡏⢀⣀  ⠘⢷⡾⠃ ⢸⡇ ⣠⡾⠉
     ⢸⠧⠴⣶⡄    ⠉⠉⠁⢀   ⠤⣶⡴⠂⠘⢧⡀
     ⣿⣀⣀⣀⡀   ⠘⠛⢿⡉⢹    ⣀⣴⣤⣤⣬⣿
         ⠻⠷⠶⠶⠦  ⠛⠛ ⠐⠶⠟⠋
"""
# The same cells by role: "#" is inside the hat, "+" is its edge, the rest is line work.
_HAT = """\
        ++++++
    ++#########++
   +##############+
  +################++
 +################+++
 +#########++++
++###++++
+++




"""
_STYLES = {
    "#": Style(color=ON_DARK, bgcolor=RUST, bold=True),
    "+": Style(color=RUST, bgcolor=PAPER),
    " ": Style(color=INK, bgcolor=PAPER),
}
WIDTH = 32


def mascot() -> Text:
    """Ink line work, a flat rust hat over the left ear and a light lambda on it."""
    lines = []
    hats = _HAT.splitlines()
    for y, row in enumerate(_ROWS.splitlines()):
        line = Text(no_wrap=True)
        roles = hats[y] if y < len(hats) else ""
        for character, role in zip(row.ljust(WIDTH), roles.ljust(WIDTH)):
            line.append(character, _STYLES[role])
        lines.append(line)
    return Text("\n").join(lines)
