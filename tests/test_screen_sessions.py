"""Going on with an earlier session: only after a clear yes, and gone after a no."""

import hashlib
import json
import os
import time

import pytest
from typer.testing import CliRunner

from awsherlock.agent.session import AgentSession
from awsherlock.agent.subscription import CodexAgent
from awsherlock.cli import app as cli
from awsherlock.screen import night, sessions, views
from awsherlock.screen.app import HarnessApp
from awsherlock.screen.widgets import Prompt
from awsherlock.snapshot import read_snapshot
from test_screen import DEMO, PLANS, Answer, aws, screen  # noqa: F401 - aws is used by every test


def files(ending="*"):
    folder = night.SETTINGS.with_name("sessions")
    return sorted(path.name for path in folder.glob(f"*.{ending}")) if folder.exists() else []


def page(screen):
    return " ".join(screen.page().split())


@pytest.fixture
def codex(monkeypatch):
    """A model that says what it was told before."""
    seen = []

    class Agent:
        def __init__(self, session, *, model, on_tool, on_text):
            self.past = []

        def remember(self, past):
            self.past = [list(pair) for pair in past]

        def ask(self, question):
            seen.append((question, list(self.past)))
            self.past.append([question, f"Answer to {question}"])
            return Answer(f"Answer to {question}", None, 0, 0, "ChatGPT plan")

    monkeypatch.setattr("importlib.util.find_spec", lambda name: object())
    monkeypatch.setattr("awsherlock.screen.settings.find_plans", lambda: PLANS)
    monkeypatch.setattr("awsherlock.screen.settings.codex_plan", lambda: "ChatGPT plan")
    monkeypatch.setitem(__import__("awsherlock").agent.subscription.AGENTS, "codex", Agent)
    return seen


def restart(screen):
    """As after closing the program and opening it again."""
    app = screen.app
    app.command_new("")
    app.provider = app.model = None


# The question before anything is written


@screen()
async def test_nothing_is_kept_without_a_yes(screen):
    await screen.enter("/scan")
    assert files() == [] and "Keep your sessions on this computer?" in page(screen)
    assert "account IDs, resource names" in page(screen)
    await screen.enter("/findings")  # This is no answer.
    assert files() == [] and sessions.is_undecided()
    await screen.enter("yes")  # Too late: now it is only a word, and there is no model for it.
    assert files() == [] and sessions.is_undecided()
    await screen.enter("/scan")
    assert page(screen).count("Keep your sessions") == 1  # Once is enough for one start.
    await screen.enter("/resume")
    assert "Type /keep on to keep them" in page(screen)


@screen()
async def test_a_yes_keeps_this_session_and_asks_never_again(screen):
    await screen.enter("/scan")
    await screen.enter("Yes")
    assert len(files("json")) == len(files("scans")) == 1 and sessions.is_on()
    restart(screen)
    await screen.enter("/scan")
    assert "Keep your sessions" not in page(screen) and len(files("json")) == 2


@screen()
async def test_a_no_is_remembered(screen):
    await screen.enter("/scan")
    await screen.enter("no")
    assert files() == [] and not sessions.is_undecided() and not sessions.is_on()
    screen.app.asked_to_keep = False  # A new start.
    await screen.enter("/scan")
    assert files() == [] and page(screen).count("Keep your sessions") == 1


@screen()
async def test_no_deletes_what_was_kept_and_leaves_the_theme(screen):
    night.remember("dark")
    old = night.SETTINGS.with_name("scans")  # What an older version kept.
    old.mkdir()
    (old / "x.json").write_text("[]")
    await screen.enter("/keep on")
    await screen.enter("/scan")
    assert len(files()) == 2
    await screen.enter("/keep off")
    assert "those that were are deleted" in page(screen) and not old.exists()
    assert not night.SETTINGS.with_name("sessions").exists()
    assert night.choice() == "dark"  # Another choice in the same file.
    await screen.enter("/scan")
    assert files() == []


# Going on


@screen()
async def test_a_session_comes_back_with_its_scan_answers_and_model(screen, codex):
    app = screen.app
    await screen.enter("/keep on")
    await screen.enter("/scan")
    found = [item.finding.id for item in app.items]
    await screen.enter("/model codex")
    await screen.enter("Which role first?")
    restart(screen)
    assert app.at_home and app.scans == [] and app.session.can_scan
    assert "/resume session, just now" in " ".join(str(app.query_one("#keys").render()).split())
    await screen.enter("/resume 1")
    text = page(screen)
    assert "Which role first?" in text and "Answer to Which role first?" in text
    assert "This session is from just now" in text and app.provider == "codex"
    assert [item.finding.id for item in app.items] == found and app.session.can_scan
    await screen.enter("And the second?")
    question, past = codex[-1]
    assert question == "And the second?"
    assert past == [["Which role first?", "Answer to Which role first?"]]
    assert len(files("json")) == 1  # It goes on in the same session.
    assert len(sessions.listed()[0].exchanges) == 2
    await screen.enter("/scan")
    await screen.enter("/diff")
    assert "the scan before" in screen.page()


@screen()
async def test_the_menu_lists_the_sessions_and_enter_takes_the_last(screen, codex):
    app = screen.app
    await screen.enter("/keep on")
    known = set()
    for day, question in enumerate(("First question?", "Second question?"), start=1):
        await screen.enter("/scan")
        await screen.enter("/model codex")
        await screen.enter(question)
        restart(screen)
        [new] = set(files("json")) - known  # Names of the same second are in no order.
        known.add(new)
        os.utime(night.SETTINGS.with_name("sessions") / new, (day * 86_400, day * 86_400))
    await screen.enter("/resume")
    await screen.pilot.pause()
    assert app.query_one(Prompt).value == "/resume "
    entries = list(app.entries.values())
    assert [entry.line for entry in entries] == ["/resume 1", "/resume 2"]
    assert "Second question?" in entries[0].about and "First question?" in entries[1].about
    assert "default profile" in entries[0].about
    assert entries[0].about.startswith("Second question?")  # The rest may be cut off.
    await screen.pilot.press("enter")
    await screen.pilot.pause()
    assert "Answer to Second question?" in page(screen)


@screen()
async def test_an_opened_file_is_a_session_once_somebody_asked(screen, codex):
    await screen.enter("/keep on")
    await screen.enter(f"/open {DEMO}")
    assert files() == []
    await screen.enter("/model codex")
    await screen.enter("Why?")
    assert len(files("json")) == 1
    await screen.enter("/new")
    assert screen.app.snapshot_name is None and screen.app.at_home
    await screen.enter("/resume 1")
    assert screen.app.snapshot_name == DEMO.name and not screen.app.session.can_scan
    assert "Answer to Why?" in page(screen) and len(screen.app.items) == 8


@screen()
@pytest.mark.parametrize("value", ["0", "2", "x", "1 1"])
async def test_a_session_that_is_not_there(screen, value):
    await screen.enter("/keep on")
    await screen.enter("/scan")
    await screen.enter(f"/resume {value}")
    assert "Choose a number from 1 to 1" in page(screen)


@screen()
async def test_a_session_without_its_scans_is_said(screen):
    await screen.enter("/keep on")
    await screen.enter("/scan")
    for path in night.SETTINGS.with_name("sessions").glob("*.scans"):
        path.write_text("{")
    await screen.enter("/resume 1")
    assert "cannot be read any more" in page(screen) and screen.app.scans


@screen()
async def test_a_profile_that_is_gone_still_shows_its_session(screen, monkeypatch):
    from awsherlock.aws.session import SessionError

    await screen.enter("/keep on")
    await screen.enter("/scan")
    (record,) = sessions.listed()
    record.profile = "gone"
    sessions.save(record)

    def refuse(**options):
        raise SessionError("No such profile")

    monkeypatch.setattr("awsherlock.screen.app.open_session", refuse)
    await screen.enter("/resume 1")
    assert screen.app.scans and not screen.app.session.can_scan
    assert "gone, not found any more" in screen.app.snapshot_name


@screen()
async def test_the_scan_of_an_older_version_is_still_there(screen):
    folder = night.SETTINGS.with_name("scans")
    folder.mkdir(parents=True)
    name = hashlib.sha256(b"").hexdigest()[:16]
    (folder / f"{name}.json").write_text(json.dumps([read_snapshot(DEMO).to_dict()]))
    await screen.enter("/last")
    assert len(screen.app.items) == 8 and screen.app.session.can_scan
    await screen.enter("/keep on")
    restart(screen)
    await screen.enter("/last")
    assert "This session is from" in page(screen)


@pytest.mark.parametrize("start,shown", [("continue", "This session is from"), ("resume", None)])
def test_the_program_can_start_with_a_session(start, shown):
    record = sessions.Session(account="000000000000", findings=8)
    assert sessions.turn(True) and sessions.save(record, [read_snapshot(DEMO)])

    async def check(screen):
        await screen.pilot.pause(0.3)
        if shown:
            assert shown in page(screen) and len(screen.app.scans) == 1
        else:
            assert screen.app.at_home and screen.app.query_one(Prompt).value == "/resume "
            assert [entry.line for entry in screen.app.entries.values()] == ["/resume 1"]

    from test_screen import LOOP, Driver

    async def run():
        app = HarnessApp(start=start)
        async with app.run_test(size=(140, 44)) as pilot:
            await pilot.pause()
            await check(Driver(app, pilot))

    LOOP.run_until_complete(run())


@pytest.mark.parametrize("option", ["--resume", "--continue", "-r", "-c"])
def test_the_options_need_a_terminal(option):
    result = CliRunner().invoke(cli, [option])
    assert result.exit_code == 2 and "needs a terminal" in " ".join(result.output.split())


# Files


def test_the_newest_twenty_stay():
    for number in range(sessions.MOST + 3):
        record = sessions.Session(account=str(number))
        assert sessions.save(record, [])
        path = night.SETTINGS.with_name("sessions") / f"{record.session_id}.json"
        os.utime(path, (number + 1, number + 1))
    assert sessions.save(sessions.Session(account="last"), [])
    found = sessions.listed()
    assert len(found) == sessions.MOST == len(files("scans")) and found[0].account == "last"
    assert found[-1].account == "4"


def test_only_the_owner_may_read_them():
    sessions.save(sessions.Session(), [read_snapshot(DEMO)])
    if os.name == "posix":
        for path in night.SETTINGS.with_name("sessions").glob("*"):
            assert path.stat().st_mode & 0o077 == 0


@pytest.mark.parametrize(
    "content",
    [
        "",
        "{",
        "[1]",
        "null",
        "{}",
        '{"unknown": 1}',
        '{"exchanges": [["only one"]]}',
        '{"exchanges": [[1, 2]]}',
        '{"findings": "8"}',
        '{"session_id": "../../other"}',
    ],
)
def test_an_unusable_file_is_left_out(content):
    good, bad = sessions.Session(account="good"), sessions.Session()
    assert sessions.save(good, []) and sessions.save(bad, [])
    path = night.SETTINGS.with_name("sessions") / f"{bad.session_id}.json"
    path.write_text(content, encoding="utf-8")
    assert [session.account for session in sessions.listed()] == ["good"]


def test_a_home_that_cannot_be_written_is_said(tmp_path, monkeypatch):
    blocker = tmp_path / "file"
    blocker.write_text("")
    monkeypatch.setattr(night, "SETTINGS", blocker / "screen.json")
    assert not sessions.turn(True) and not sessions.is_on()
    assert not sessions.save(sessions.Session(), [read_snapshot(DEMO)])
    assert sessions.listed() == [] and sessions.newest_age(time.time()) is None


def test_agents_go_on_with_what_was_said(monkeypatch):
    monkeypatch.setattr("awsherlock.agent.subscription.find_program", lambda name: [name])
    monkeypatch.setattr(CodexAgent, "__init__", CodexAgent.__mro__[1].__init__)
    agent = CodexAgent(AgentSession())
    agent.remember([[f"Question {n}?", f"Answer {n}."] for n in range(9)])
    prompt = agent._prompt("Next?")
    assert "Answer 8." in prompt and "Answer 3." in prompt and "Answer 2." not in prompt


@pytest.mark.parametrize(
    "seconds,text",
    [
        (0, "just now"),
        (59, "just now"),
        (60, "1 minute ago"),
        (7_300, "2 hours ago"),
        (90_000, "1 day ago"),
        (900_000, "10 days ago"),
    ],
)
def test_ages(seconds, text):
    assert views.ago(seconds) == text
