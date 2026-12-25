"""A goal: the model goes on by itself until it is met, within limits a person can rely on."""

from types import SimpleNamespace

import pytest

from awsherlock.agent import goal as goals
from awsherlock.agent.answer import Answer
from awsherlock.agent.goal import Goal
from awsherlock.agent.session import AgentError
from awsherlock.agent.subscription import AGENTS
from awsherlock.screen import night, sessions, views
from test_screen import DEMO, aws, claude, plans, screen

__all__ = ["aws", "claude", "plans"]
TABLE = "| Role | Cost |\n| --- | --- |\n| example-webhook-role | none |"


@pytest.mark.parametrize(
    ("last", "verdict", "reason"),
    [
        ("GOAL: met", "met", ""),
        ("**GOAL: met**", "met", ""),
        ("Goal: Not yet, the cost is missing.", "not yet", "the cost is missing."),
        ("`GOAL: impossible` - AWS has no such field", "impossible", "AWS has no such field"),
    ],
)
def test_the_last_line_is_the_verdict(last, verdict, reason):
    assert goals.read(f"{TABLE}\n\n{last}\n") == (TABLE, verdict, reason)


@pytest.mark.parametrize(
    "text", ["Fine.", "The goal: met by nobody\nFine.", "GOAL: maybe", "My goal is met"]
)
def test_other_lines_are_no_verdict(text):
    assert goals.read(text) == (text, None, "")


def test_the_line_for_the_page_is_not_shown_while_it_is_written():
    assert goals.draft("A table\nGOAL: no") == "A table"
    assert goals.draft("A goal\nis here") == "A goal\nis here"


@pytest.fixture
def model(plans, monkeypatch):
    """Answers in turn. Each entry is an answer, or an error."""
    asked, answers = [], []

    class Agent:
        def __init__(self, session, *, model, on_tool, on_text):
            pass

        def remember(self, past):
            asked.append(("remember", [list(pair) for pair in past]))

        def ask(self, question):
            asked.append(question)
            answer = answers.pop(0)
            if isinstance(answer, Exception):
                raise answer
            return answer if isinstance(answer, Answer) else Answer(answer, None, 0, 0, "Plan")

    monkeypatch.setitem(AGENTS, "codex", Agent)
    return SimpleNamespace(asked=asked, answers=answers)


async def rest(screen):
    """Until no round runs and none is due."""
    for _ in range(40):
        await screen.app.workers.wait_for_complete()
        await screen.pilot.pause()
        goal = screen.app.goal
        if screen.app.busy is None and (goal is None or goal.state == goals.PAUSED):
            return
    raise AssertionError("The goal never came to rest")


async def begin(screen, line="/goal roles as a table"):
    await screen.enter(f"/open {DEMO}")
    await screen.enter("/model codex")
    await screen.enter(line)
    await rest(screen)


@screen()
async def test_it_goes_on_until_the_goal_is_met(screen, model):
    model.answers += ["Half\nGOAL: not yet, the cost", f"{TABLE}\nGOAL: met"]
    await begin(screen)
    first, second = (entry for entry in model.asked if isinstance(entry, str))
    assert first.startswith("This is a goal: roles as a table") and "GOAL: met" in first
    assert "Go on with this goal: roles as a table\nStill missing: the cost" in second
    page = screen.page()
    assert "Not yet: the cost" in page and "Goal met after 2 rounds" in page
    assert "GOAL:" not in page and "example-webhook-role" in page
    assert screen.app.goal is None
    assert screen.app.record.exchanges == [["/goal roles as a table", TABLE]]  # Only the whole one.


@screen()
async def test_after_the_limit_a_person_decides(screen, model):
    model.answers += ["Half\nGOAL: not yet, more"] * goals.ROUNDS + ["All\nGOAL: met"]
    await begin(screen)
    assert screen.app.goal.state == goals.PAUSED and len(model.answers) == 1
    assert "The goal is paused. /goal resume goes on." in screen.page()
    await screen.enter("/findings")
    assert len(model.answers) == 1  # Nothing else starts it again.
    await screen.enter("/goal resume")
    await rest(screen)
    assert screen.app.goal is None and f"Goal met after {goals.ROUNDS + 1} rounds" in screen.page()


@screen()
async def test_a_finding_that_no_scan_has_is_not_accepted_as_done(screen, model):
    model.answers += ["Look [AWSH-KMS-002]\nGOAL: met", "Look [AWSH-IAM-001]\nGOAL: met"]
    await begin(screen)
    second = [entry for entry in model.asked if isinstance(entry, str)][1]
    assert "Still missing: No scan has AWSH-KMS-002" in second and screen.app.goal is None


@pytest.mark.parametrize(
    ("answer", "says", "paused"),
    [
        ("No.\nGOAL: impossible, AWS does not say it", "cannot be met. AWS does not say it", False),
        ("I am done.", "does not say whether the goal is met", True),
        (AgentError("The limit of your plan is reached."), "limit of your plan", True),
        (Answer("Half", "Stopped at the limit of 15 model turns.", 15, 9), "limit of 15", True),
    ],
)
def test_it_ends_or_waits_when_going_on_makes_no_sense(answer, says, paused, model, aws):
    @screen()
    async def check(screen):
        model.answers += [answer, "Not wanted\nGOAL: met"]
        await begin(screen)
        assert says in " ".join(screen.page().split()) and len(model.answers) == 1
        assert (screen.app.goal is not None) == paused

    check()


@screen()
async def test_it_waits_for_a_model_and_a_question_goes_first(screen, model):
    model.answers += ["GOAL: not yet, all of it", "Because.", "All\nGOAL: met"]
    await screen.enter(f"/open {DEMO}")
    await screen.enter("/goal roles as a table")
    assert screen.app.waiting == "/goal roles as a table" and screen.app.goal is None
    screen.app.submit("1")  # Chooses Codex, which starts the first round.
    screen.app.submit("Why?")
    await rest(screen)
    asked = [entry for entry in model.asked if isinstance(entry, str)]
    assert [entry.split(":")[0] for entry in asked] == [
        "This is a goal",
        "Why?",
        "Go on with this goal",
    ]


@screen()
async def test_state_pause_and_clear(screen, model):
    await screen.enter("/goal")
    assert "No goal is set" in screen.page()
    await screen.enter("/goal resume")
    assert "Example: /goal" in screen.page()
    model.answers += ["Half"]
    await begin(screen)
    await screen.enter("/clear")
    await screen.enter("/goal")
    page = " ".join(screen.page().split())
    assert "roles as a table" in page and "paused after 1 round" in page
    await screen.enter("/goal cancel")
    assert screen.app.goal is None and "Goal ended: roles as a table" in screen.page()


@screen()
async def test_esc_holds_it(screen, model, monkeypatch):
    model.answers += ["Half\nGOAL: not yet, more", "All\nGOAL: met"]
    real = screen.app.judge

    def judge(*arguments):
        real(*arguments)
        screen.app.submit("/scan")  # Something runs before the next round.
        screen.app.stop()

    monkeypatch.setattr(screen.app, "judge", judge)
    await screen.enter("/region eu-central-1")
    await screen.enter("/model codex")
    await screen.enter("/goal roles as a table")
    await rest(screen)
    assert screen.app.goal.state == goals.PAUSED and len(model.answers) == 1


@screen()
async def test_a_new_goal_or_none_ends_the_running_one(screen, model):
    model.answers += ["Half\nGOAL: not yet, more", "Not wanted\nGOAL: met"]
    await screen.enter(f"/open {DEMO}")
    await screen.enter("/model codex")
    screen.app.submit("/goal roles as a table")
    screen.app.submit("/goal clear")  # At once, also while a round runs.
    assert screen.app.goal is None
    await rest(screen)
    assert len(model.answers) == 1 and "Half" in screen.page()


@screen()
async def test_claude_code_is_opened_once_for_each_yes(screen, claude, monkeypatch):
    await screen.enter(f"/open {DEMO}")
    await screen.enter("/model claude")
    await screen.enter("yes")
    await screen.enter("/goal roles as a table")
    assert len(claude) == 1 and screen.app.goal.state == goals.PAUSED
    await screen.enter("/goal resume")
    assert len(claude) == 2


@screen()
async def test_a_kept_session_brings_its_goal_back_and_does_not_start_it(screen, model):
    model.answers += ["Half"]
    night.write_setting("keep", True)
    await begin(screen)
    assert sessions.listed()[0].goal == "roles as a table"
    await screen.enter("/new")
    assert screen.app.goal is None
    await screen.enter("/resume 1")
    assert screen.app.goal.state == goals.PAUSED and "Its goal was not met yet" in screen.page()
    await screen.enter("/goal clear")
    assert sessions.listed()[0].goal is None and model.answers == []


def test_the_card_names_the_goal_and_its_round():
    from rich.console import Console

    console = Console(width=40, color_system=None)
    with console.capture() as capture:
        console.print(views.side(["demo"], None, [], [], 0, 0, Goal("roles as a table")))
    assert "roles as a table" in capture.get() and "round 1 of 5" in capture.get()


@screen()
async def test_a_goal_that_is_too_long_is_refused(screen, model):
    await screen.enter(f"/open {DEMO}")
    screen.app.submit("/goal " + "x" * (goals.LONGEST + 1))
    await screen.pilot.pause()
    assert "4000 letters" in screen.page() and screen.app.goal is None
