"""Every command is offered once, and the few for every day come first."""

from awsherlock.screen.commands import COMMANDS, DAILY, GROUPS, QUIET
from awsherlock.screen.views import help_view
from test_screen import at_width, aws, screen

__all__ = ["aws"]


@screen()
async def test_all_commands_are_offered_once_and_all_of_them_work(screen):
    names = [name for name, _ in COMMANDS]
    assert len(names) == len(set(names)) and set(names) <= set(screen.app.commands)
    left_out = set(screen.app.commands) - set(names)
    assert left_out == {"/more", "/last", "/quit"}  # Named where they are of use, or older names.


@screen()
async def test_help_is_short_and_help_all_has_everything(screen):
    await screen.enter("/help")
    short = screen.page()
    await screen.enter("/clear")
    await screen.enter("/help all")
    everything = screen.page()
    grouped = [name for _, group in GROUPS for name, _ in group]
    for name, _ in DAILY:
        assert name in short and name in everything
    for name in grouped:
        assert f"{name} " not in short and f"{name} " in everything
    assert f"the other {len(grouped)} commands" in short and "ctrl+c" in everything
    assert not any(f"\n{name} " in everything for name, _ in QUIET)


@screen()
async def test_the_menu_begins_with_the_commands_for_every_day(screen):
    entries, _ = screen.app.offers("/")
    assert [entry.name for entry in entries[: len(DAILY)]] == [name for name, _ in DAILY]
    assert len(entries) == len(COMMANDS)
    entries, _ = screen.app.offers("/cop")  # Not in a list, but found.
    assert entries[0].name == "/copy"


def test_no_line_of_the_short_help_breaks_on_a_usual_terminal():
    assert len(at_width(help_view(), 80)) == len(at_width(help_view(), 200))
