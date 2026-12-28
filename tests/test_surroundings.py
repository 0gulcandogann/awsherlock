"""The screen takes on the background of the terminal and keeps its own purple and orange."""

import pytest
from rich.color import Color, ColorSystem
from textual.geometry import Region

from awsherlock.screen import night, surroundings, theme
from awsherlock.screen.backdrop import Backdrop
from awsherlock.screen.hero import pens
from test_screen import DEMO, drawn, screen

HYPER, SOLARIZED, DRACULA, GRAY = "#ECEDE7", "#002B36", "#282A36", "#1E1E1E"


@pytest.mark.parametrize(
    ("answer", "color"),
    [
        ("\x1b]11;rgb:1515/1111/1c1c\x1b\\\x1b[?62;22c", "#15111C"),
        ("\x1b]11;rgb:EC/ED/E7\x07", "#ECEDE7"),
        ("\x1b]11;rgba:0000/0000/0000/cccc\x07", "#000000"),
        ("\x1b]11;rgb:f/f/f\x07", "#FFFFFF"),
        ("x\x1b]11;rgb:ffff/8080/0000\x07\x1b[?1;2c", "#FF8000"),
        ("\x1b[?62;22c", None),
        ("", None),
        ("\x1b]11;white\x07", None),
    ],
)
def test_background_in_the_answer_of_a_terminal(answer, color):
    assert surroundings.background(answer) == color


def test_waiting_ends_with_the_answer_every_terminal_gives(monkeypatch):
    parts = iter(["\x1b]11;rgb:00/00", "/00\x07\x1b[?6", "2c", "never read"])
    assert surroundings._collect(lambda _: next(parts)).endswith("\x1b[?62c")
    turned = iter(["\x1b[?61c", "", "\x1b]11;rgb:01/02/03\x07", "never read"])
    assert surroundings.background(surroundings._collect(lambda _: next(turned))) == "#010203"
    monkeypatch.setattr(surroundings, "_LATE", 0.02)
    assert surroundings._collect(lambda _: "\x1b[?61c").startswith("\x1b[?61c")
    monkeypatch.setattr(surroundings, "_PATIENCE", 0.02)
    assert surroundings._collect(lambda _: "") == ""  # A terminal that says nothing.


def test_nobody_is_asked_without_a_terminal(monkeypatch):
    monkeypatch.setattr(surroundings, "_ask_posix", lambda: 1 / 0)
    monkeypatch.setattr(surroundings, "_ask_windows", lambda: 1 / 0)
    assert surroundings.ask() is None


@pytest.mark.parametrize(
    ("environ", "named"),
    [
        ({"WSL_DISTRO_NAME": "Ubuntu", "TERM": "xterm-256color"}, "truecolor"),
        ({"WSL_DISTRO_NAME": "Ubuntu", "TERM": "xterm-256color", "TMUX": "x"}, None),
        ({"WSL_DISTRO_NAME": "Ubuntu", "TERM": "xterm-256color", "COLORTERM": "no"}, "no"),
        ({"WSL_DISTRO_NAME": "Ubuntu", "TERM": "screen"}, None),
        ({"TERM": "xterm-256color"}, None),  # Terminal.app of older Macs shows 256 only.
    ],
)
def test_wsl_shows_every_color(environ, named):
    surroundings.name_all_colors(environ)
    assert environ.get("COLORTERM") == named


@pytest.mark.parametrize(
    "paper", [HYPER, SOLARIZED, DRACULA, GRAY, "#FFFFFF", "#000000", "#FDF6E3"]
)
def test_text_is_readable_on_the_background_of_the_terminal(paper):
    colors = dict(night.look("auto", paper).partners)
    for ink in (theme.INK, theme.MUTED, theme.PURPLE, theme.ALERT):
        assert night.contrast(colors[ink], paper) >= 4.5
    assert colors[theme.PAPER] == paper != colors[theme.LENS]
    assert colors[theme.ORANGE] in (theme.ORANGE, theme.NIGHT[theme.ORANGE])
    assert colors[theme.PURPLE] in (theme.PURPLE, theme.NIGHT[theme.PURPLE])


def test_every_gray_background_gets_readable_text():
    for value in range(256):
        paper = f"#{value:02X}{value:02X}{value:02X}"
        colors = dict(night.look("auto", paper).partners)
        assert night.contrast(colors[theme.INK], paper) >= 4.5


def test_a_chosen_theme_uses_the_background_only_if_it_suits():
    assert night.look("auto", SOLARIZED).own and night.look("auto", SOLARIZED).night
    assert night.look("dark", SOLARIZED).own and night.look("light", HYPER).own
    assert night.look("light", SOLARIZED) == night.LIGHT
    assert night.look("dark", HYPER) == night.DARK
    assert night.look("auto") == night.LIGHT and night.look("dark") == night.DARK


def test_dark_text_is_not_pink_with_256_colors():
    for terminal in (None, GRAY):
        ink = dict(night.look("dark", terminal, few=True).partners)[theme.INK]
        red, green, blue = Color.parse(ink).downgrade(ColorSystem.EIGHT_BIT).get_truecolor()
        assert red == green == blue
    assert night.look("light", few=True) == night.LIGHT


def behind(app):
    return {
        (
            segment.style.bgcolor.get_truecolor().hex.upper()
            if segment.style.bgcolor.triplet
            else "terminal"
        )
        for strip in app.screen._compositor.render_strips()
        for segment in strip
        if segment.style and segment.style.bgcolor
    }


@screen(size=(140, 40))
async def test_nothing_is_painted_over_the_background_of_the_terminal(screen):
    app = screen.app
    for terminal in (HYPER, SOLARIZED):
        app.terminal = terminal
        await screen.enter("/theme auto")
        await screen.enter(f"/open {DEMO}")
        colors, found = dict(app.look.partners), behind(app)
        assert "terminal" in found and night.choice() == "auto"
        assert not found & {theme.PAPER, theme.LENS, colors[theme.PAPER], colors[theme.LENS]}
        await screen.enter("/theme " + ("light" if app.look.night else "dark"))
        assert "terminal" not in behind(app)  # The other theme brings its own paper.


@screen(size=(140, 40))
async def test_boxes_have_the_paper_of_the_page_when_the_terminal_does_not_tell(screen):
    await screen.enter(f"/open {DEMO}")
    assert theme.PAPER in behind(screen.app) and theme.LENS not in behind(screen.app)
    assert theme.PURPLE in drawn(screen.app)
    await screen.enter("/theme auto")
    assert "does not tell its color" in " ".join(screen.page().split())
    await screen.enter("/theme #1e1e1e")
    assert "matches your terminal" in screen.page() and screen.app.look.night
    assert "terminal" in behind(screen.app)
    assert (night.told(), night.choice()) == ("#1E1E1E", "auto")  # Used at the next start.


@pytest.mark.parametrize("value", [None, 5, "", "red", "#12", "#12345G", "#1234567"])
def test_unreadable_background_counts_as_untold(value):
    night.write_setting("background", value)
    assert night.told() is None


def test_dots_between_the_updates_leave_the_background_alone():
    backdrop = Backdrop()
    backdrop.look = night.look("auto", SOLARIZED)
    backdrop.fit(80, 24, Region(0, 2, 80, 7))
    backdrop._used = [bytearray(80) for _ in range(24)]
    backdrop._open = [bytearray([1]) * 80 for _ in range(24)]
    codes = backdrop.update(ColorSystem.TRUECOLOR)
    assert "\x1b[49m" in codes and "48;2;0;43;54" not in codes


@pytest.mark.parametrize("dark", [False, True])
@pytest.mark.parametrize("faint", [0, 30, 55, 70])
def test_particles_keep_their_color_in_a_terminal_with_256(dark, faint):
    """Rounded one by one, pale orange turns yellow or green there and pale purple pink."""
    made = pens(dark, faint, None, True)
    paper = tuple(Color.parse(theme.NIGHT[theme.PAPER] if dark else theme.PAPER).triplet)
    assert all(back == paper for _, back in made[:54])
    for index, (ink, _) in enumerate(made[:48]):
        assert tuple(Color.from_rgb(*ink).downgrade(ColorSystem.EIGHT_BIT).get_truecolor()) == ink
        red, green, blue = ink
        assert (blue >= red >= green) if index >= 24 else (red >= green >= blue - 0x28)
