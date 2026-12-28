"""Stopping, waiting lines, completion and history: what people expect of a harness."""

import asyncio
import json
import threading

import boto3
from botocore.config import Config
import pytest
from textual.events import Paste
from textual.widgets import Markdown

from awsherlock.agent.answer import Answer
from awsherlock.agent.session import AgentError, AgentSession, Stopped
from awsherlock.agent.subscription import CodexAgent
from awsherlock.aws.context import ScanContext
from awsherlock.collectors.common import CollectionResult
from awsherlock.screen.commands import COMMANDS
from awsherlock.screen import complete, night, recall, views
from awsherlock.screen.widgets import Prompt
from awsherlock.snapshot import capture_snapshot
from test_screen import DEMO, aws, screen  # noqa: F401 - aws is a fixture for every test here


class Held:
    """A step that lasts until the test lets it go."""

    def __init__(self):
        self.began, self.go = threading.Event(), threading.Event()

    def __call__(self, *args, **kwargs):
        self.began.set()
        assert self.go.wait(10)
        return []


async def until(condition):
    for _ in range(500):
        if condition():
            return
        await asyncio.sleep(0.01)
    raise AssertionError("It never happened.")


async def type_line(screen, line):
    screen.app.set_prompt(line)
    await screen.pilot.pause()
    screen.app.action_dismiss_menu()
    await screen.pilot.press("enter")
    await screen.pilot.pause()


# Stopping


@screen()
async def test_escape_stops_and_nothing_of_it_is_shown(screen):
    app, held, shown = screen.app, Held(), []
    app.work_on("Scanning iam", held, shown.append)
    await until(held.began.is_set)
    await screen.pilot.press("escape")
    assert app.busy.stopping and app.session.stopping.is_set()
    held.go.set()
    await until(lambda: app.busy is None)
    await screen.pilot.pause()
    assert shown == [] and "Stopped after" in screen.page()
    assert not app.session.stopping.is_set()  # The next scan may run.


@screen()
async def test_escape_closes_the_menu_before_it_stops_anything(screen):
    app, held = screen.app, Held()
    app.work_on("Scanning iam", held, lambda result: None)
    await screen.pilot.press("/")
    await screen.pilot.press("escape")
    assert not app.query_one("#menu").has_class("open") and not app.busy.stopping
    await screen.pilot.press("ctrl+c")  # Clears the line first.
    assert not app.busy.stopping
    await screen.pilot.press("ctrl+c")
    assert app.busy.stopping and app.is_running
    held.go.set()
    await until(lambda: app.busy is None)


def session_that(collect, monkeypatch):
    context = ScanContext(
        "000000000000", "arn", "aws", None, "eu-west-1", boto3.Session("id", "secret")
    )
    monkeypatch.setattr(
        "awsherlock.snapshot.service_components", lambda service: (collect, None), raising=True
    )
    # The screen tests replace the scan; here it is the real one with one invented service.
    monkeypatch.setattr("awsherlock.agent.session.capture_snapshot", capture_snapshot)
    return AgentSession(connect=lambda: context, regions=["eu-west-1"])


def test_a_stopped_scan_sends_no_further_request_and_keeps_nothing(monkeypatch):
    sent = []

    def collect(context):
        client = context.session.client(
            "iam", region_name="us-east-1", config=Config(retries={"total_max_attempts": 1})
        )
        client.meta.events.register("before-send", lambda **_: sent.append(1))
        session.stopping.set()  # Somebody presses the key while the service is being read.
        client.list_users()
        return CollectionResult()

    session = session_that(collect, monkeypatch)
    with pytest.raises(Stopped):
        session.run_scan(["iam", "s3"])
    assert sent == [] and session.scans == {}


def test_a_scan_stops_between_two_services(monkeypatch):
    session = session_that(lambda context: CollectionResult(), monkeypatch)
    seen = []

    def progress(stage, completed, total):
        seen.append(stage)
        session.stopping.set()

    session.progress = progress
    with pytest.raises(Stopped):
        session.run_scan(["iam", "s3", "ec2"])
    assert len(seen) == 1


def test_a_stopped_question_is_not_asked_a_second_time(monkeypatch):
    """Codex ends without an answer in both cases; only a refused setting deserves a new try."""
    agent = object.__new__(CodexAgent)
    agent.session, agent.instructed, agent._answered = (
        AgentSession(regions=["eu-west-1"]),
        True,
        False,
    )
    asked = []

    def ask(self, question):
        asked.append(question)
        raise AgentError("codex ended without an answer.")

    monkeypatch.setattr("awsherlock.agent.subscription.SubscriptionAgent.ask", ask)
    agent.session.stopping.set()
    with pytest.raises(Stopped):
        agent.ask("Which role?")
    assert asked == ["Which role?"]


@screen()
async def test_stopping_a_question_ends_the_program(screen):
    held, closed = Held(), threading.Event()

    class Agent:
        def ask(self, question):
            held()
            return Answer("late", None, 1, 1, "plan")

        def close(self):
            closed.set()
            held.go.set()

    app = screen.app
    app.provider, app.agent = "codex", Agent()
    await type_line(screen, "Which role?")
    await until(held.began.is_set)
    await screen.pilot.press("escape")
    await until(lambda: app.busy is None)
    assert closed.is_set() and "late" not in screen.page()


# An answer while it is being written


class Writer:
    """Writes an answer in steps, one each time the test says so."""

    def __init__(self, app, *steps, failure=None):
        self.app, self.steps, self.failure = app, steps, failure
        self.next, self.written = threading.Semaphore(0), 0

    def ask(self, question):
        for step in self.steps:
            assert self.next.acquire(timeout=10)
            self.app._drafted_at = 0.0  # Tests do not wait for the next moment to draw.
            self.app.session.go_on()
            self.app.write(step)
            self.written += 1
        assert self.next.acquire(timeout=10)
        self.app.session.go_on()
        if self.failure:
            raise AgentError(self.failure)
        return Answer(self.steps[-1] + " Then the bucket.", None, 1, 10, "plan")

    def close(self):
        self.next.release()

    async def write(self):
        before = self.written
        self.next.release()
        await until(lambda: self.written > before)
        await asyncio.sleep(0.05)


def markdown(app):
    return [widget.source for widget in app.query(Markdown)]


@screen()
async def test_an_answer_is_shown_while_it_is_written_and_stays_in_its_place(screen):
    app = screen.app
    app.provider = "codex"
    app.agent = writer = Writer(app, "Loo", "Looking.", "Fix the", "Fix the **role**.")
    await type_line(screen, "Which role?")
    seen = []
    for _ in writer.steps:
        await writer.write()
        seen += markdown(app)
    assert seen == list(writer.steps)
    assert "writing the answer" in str(views.activity(app.busy))
    shown = app.query_one(Markdown)
    writer.next.release()
    await until(lambda: app.busy is None)
    await screen.pilot.pause(0.1)
    assert markdown(app) == ["Fix the **role**. Then the bucket."]
    assert app.query_one(Markdown) is shown and app.writing is None  # Nothing jumped.
    assert "Fix the **role**. Then the bucket." in screen.page()


@screen()
@pytest.mark.parametrize("stopped", [True, False])
async def test_half_an_answer_is_not_left_on_the_page(screen, stopped):
    app = screen.app
    app.provider = "codex"
    app.agent = writer = Writer(app, "Fix the \x1b]0;owned\x07role", failure="The plan is used up.")
    await type_line(screen, "Which role?")
    await writer.write()
    assert markdown(app) and "\x1b" not in markdown(app)[0]
    if stopped:
        await screen.pilot.press("escape")
    else:
        writer.next.release()
    await until(lambda: app.busy is None)
    await screen.pilot.pause(0.1)
    assert markdown(app) == [] and app.writing is None
    assert ("Stopped after" if stopped else "used up") in screen.page()


# Lines typed while something runs


@screen()
async def test_lines_wait_for_their_turn_in_order(screen):
    await screen.enter(f"/open {DEMO}")
    app, held = screen.app, Held()
    app.work_on("Scanning iam", held, lambda result: app.show(views.notice("scan is done")))
    await type_line(screen, "/leads")
    await type_line(screen, "/coverage")
    assert app.busy.queue == ["/leads", "/coverage"]
    assert "/leads" in str(views.activity(app.busy))
    held.go.set()
    await until(lambda: app.busy is None)
    await screen.pilot.pause(0.2)
    page = screen.page()
    assert page.index("scan is done") < page.index("\n/leads\n") < page.index("\n/coverage\n")


@screen((100, 24))
async def test_a_waiting_line_is_seen_even_from_further_up(screen):
    await screen.enter(f"/open {DEMO}")
    app, held = screen.app, Held()
    app.work_on("Scanning iam", held, lambda result: None)
    await screen.pilot.pause()
    log = app.query_one("#log")
    log.scroll_home(animate=False)
    await type_line(screen, "/leads")
    await until(lambda: app.busy.region.bottom <= log.region.bottom and app.busy.region.height > 1)
    held.go.set()
    await until(lambda: app.busy is None)


@screen()
async def test_waiting_lines_survive_a_second_step(screen):
    app, first, second, order = screen.app, Held(), Held(), []
    app.commands["/again"] = lambda value: app.work_on(
        "Scanning s3", second, lambda result: order.append("again")
    )
    app.commands["/last"] = lambda value: order.append("last")
    app.work_on("Scanning iam", first, lambda result: order.append("first"))
    await type_line(screen, "/again")
    await type_line(screen, "/last")
    first.go.set()
    await until(second.began.is_set)
    await until(lambda: app.busy is not None and app.busy.queue == ["/last"])
    second.go.set()
    await until(lambda: len(order) == 3)
    assert order == ["first", "again", "last"]


@pytest.mark.parametrize("ending", ["failed", "stopped"])
def test_lines_are_not_sent_after_a_step_that_did_not_finish(ending):
    async def check(screen):
        app, held = screen.app, Held()

        def job():
            held()
            raise AgentError("No access.")

        app.work_on("Scanning iam", job, lambda result: None)
        await type_line(screen, "How many users are there?")
        if ending == "stopped":
            await screen.pilot.press("escape")
        held.go.set()
        await until(lambda: app.busy is None)
        await screen.pilot.pause()
        assert "1 waiting line not sent" in screen.page() and app.waiting is None
        await screen.pilot.press("up")
        assert app.query_one(Prompt).value == "How many users are there?"

    screen()(check)()


@screen()
async def test_help_does_not_wait(screen):
    app, held = screen.app, Held()
    app.work_on("Scanning iam", held, lambda result: None)
    await type_line(screen, "/help")
    assert app.busy.queue == [] and "Commands" in screen.page()
    held.go.set()
    await until(lambda: app.busy is None)


# Completion


@pytest.mark.parametrize(
    "typed, first, sure",
    [
        ("/", "/scan", True),
        ("/fin", "/findings", True),
        ("/LEA", "/leads", True),
        ("/verage", "/coverage", True),
        ("/fdg", "/findings", True),
        ("/administrator", "/paths", False),  # Found by what it does, so not preselected.
    ],
)
def test_commands_are_found_by_more_than_their_first_letters(typed, first, sure):
    entries, preselected = complete.commands(typed, COMMANDS)
    assert (entries[0].line, preselected) == (first, sure)


def test_unrelated_letters_find_nothing():
    assert complete.commands("/qqq", COMMANDS) == ([], False)


def test_lists_complete_their_last_name_and_skip_used_ones():
    lines = [entry.line for entry in complete.values("/scan", "iam,s", {})]
    assert "/scan iam,s3" in lines and not any("iam,iam" in line for line in lines)
    assert complete.values("/scan", "iam", {}) == []
    regions = [entry.name for entry in complete.values("/region", "eu-central", {})]
    assert "eu-central-1" in regions


def test_files_and_folders(tmp_path):
    (tmp_path / "scans").mkdir()
    (tmp_path / ".hidden").mkdir()
    for name in ("b.json", "a.JSON", "notes.txt"):
        (tmp_path / name).write_text("{}")
    start = f"{tmp_path.as_posix()}/"
    entries = complete.values("/open", start, {})
    assert [entry.name for entry in entries] == ["a.JSON", "b.json", "scans/"]
    assert [entry.partial for entry in entries] == [False, False, True]
    folders = complete.values("/cicd", start, {})
    assert [(entry.name, entry.partial) for entry in folders] == [("scans/", False)]
    assert complete.values("/open", f"{start}missing/x", {}) == []


@pytest.mark.parametrize("value", ["\\\\server\\share\\", "//server/share/", '"quoted'])
def test_network_shares_are_never_opened_while_typing(value, monkeypatch):
    monkeypatch.setattr("pathlib.Path.iterdir", lambda self: pytest.fail("It was opened."))
    assert complete.values("/open", value, {}) == []


@screen()
async def test_tab_and_arrows_choose_a_value_but_enter_sends_what_was_typed(screen):
    app, prompt = screen.app, screen.app.query_one(Prompt)
    app.set_prompt("/profile pro")
    await screen.pilot.pause()
    assert [entry.name for entry in app.entries.values()] == ["production"]
    assert app.highlighted_entry() is None
    await screen.pilot.press("tab")
    assert prompt.value == "/profile production"
    app.set_prompt("/theme ")
    await screen.pilot.pause()
    await screen.pilot.press("down", "down", "enter")
    await screen.pilot.pause()
    assert app.look.night and app.history[-1] == "/theme dark"
    app.set_prompt("/scan nothing")
    await screen.pilot.pause()
    await screen.pilot.press("enter")
    assert "Unknown service" in screen.page()


@screen()
async def test_choosing_a_folder_goes_on_inside_it(screen, tmp_path):
    (tmp_path / "scans").mkdir()
    (tmp_path / "scans" / "one.json").write_text(DEMO.read_text(encoding="utf-8"), encoding="utf-8")
    app = screen.app
    app.set_prompt("/open sc")
    await screen.pilot.pause()
    await screen.pilot.press("down", "enter")
    await screen.pilot.pause()
    assert app.query_one(Prompt).value == "/open scans/" and app.history == []
    await screen.pilot.press("down", "enter")
    await screen.pilot.pause()
    assert app.scans and app.snapshot_name == "one.json"


@screen()
async def test_fix_offers_the_findings_by_name(screen):
    await screen.enter(f"/open {DEMO}")
    screen.app.set_prompt("/fix ")
    await screen.pilot.pause()
    entries = list(screen.app.entries.values())
    assert entries[0].name == "1" and "example-webhook-handler" in entries[0].about
    assert entries[-1].name == "all"


@screen()
async def test_a_misspelled_command_gets_a_suggestion(screen):
    await screen.enter("/scna")
    assert "Did you mean /scan?" in screen.page()


# History, pasting and fixes


@screen()
async def test_history_is_there_next_time_and_a_draft_is_not_lost(screen):
    await screen.enter("/help")
    await screen.enter("/help")
    await screen.enter("/theme dark")
    assert recall.lines() == ["/help", "/theme dark"]
    screen.app.set_prompt("half a question")
    await screen.pilot.press("up", "up", "down", "down")
    assert screen.app.query_one(Prompt).value == "half a question"


def test_history_can_be_turned_off_and_broken_lines_are_skipped(monkeypatch):
    recall.add("ask ü")
    file = night.SETTINGS.with_name("history.jsonl")
    file.write_text(file.read_text(encoding="utf-8") + 'not json\n5\n""\n', encoding="utf-8")
    assert recall.lines() == ["ask ü"]
    monkeypatch.setenv(recall.OFF, "1")
    recall.add("secret")
    assert recall.lines() == [] and "secret" not in file.read_text(encoding="utf-8")


def test_history_stays_small():
    for number in range(recall.MOST + 5):
        recall.add(f"{number} " + "x" * 700)
    file = night.SETTINGS.with_name("history.jsonl")
    assert file.stat().st_size < 250_000
    assert json.loads(file.read_text(encoding="utf-8").splitlines()[-1]).startswith("304 ")


@screen()
async def test_pasted_lines_are_joined_instead_of_dropped(screen):
    prompt = screen.app.query_one(Prompt)
    screen.app.set_prompt("Why ")
    prompt.post_message(Paste("is this\n\n   role an\r\nadministrator?\n"))
    await screen.pilot.pause()
    assert prompt.value == "Why is this role an administrator?"


@screen()
async def test_fix_works_from_every_list(screen):
    await screen.enter(f"/open {DEMO}")
    await screen.enter("/leads")
    await screen.enter("/fix 1")
    assert "update-function-url-config" in screen.app.commands_to_copy
    assert "Problem" not in screen.page()
    await screen.enter(f"/cicd {DEMO.parent / 'insecure-pipeline'}")
    await screen.enter("/fix 1")
    assert "What to do" in screen.page()
