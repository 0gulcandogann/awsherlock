"""The harness screen, driven without a terminal, AWS, a model or the network."""

import asyncio
import contextlib
from dataclasses import replace
import functools
from pathlib import Path
import subprocess
import re
import sys
import threading
import time
from types import SimpleNamespace

import pytest
from rich.color import Color, ColorSystem
from rich.console import Console
from rich.segment import Segment
from rich.style import Style
from textual.geometry import Region
from textual.strip import Strip
from textual.widgets import Static
from typer.testing import CliRunner

from awsherlock.agent.answer import Answer
from awsherlock.agent.plans import Model, Plan
from awsherlock.agent.subscription import AGENTS
from awsherlock.agent.session import AgentError, AgentSession
from awsherlock.aws.context import ScanContext
from awsherlock.aws.session import SessionError
from awsherlock.screen.commands import COMMANDS
from awsherlock import escalation
from awsherlock.cli import app as cli
from awsherlock.collectors.common import CollectionResult
from awsherlock.screen import cards, night, theme, views
from awsherlock.screen.app import HarnessApp
from awsherlock.screen.settings import UPDATE
from awsherlock.screen.widgets import Activity, Prompt
from awsherlock.screen.backdrop import CLEAR, HOME, QUIET, WORKING, Backdrop
from awsherlock.screen.hero import LARGE, SMALL, Field, pens
from awsherlock.snapshot import Snapshot, read_snapshot
from test_workflows import ENTRY, ROLE, steps, write

DEMO = Path(__file__).resolve().parents[1] / "examples/demo-investigation-snapshot.json"
# Windows event loops connect a local socket pair when created; conftest blocks that in tests.
LOOP = asyncio.new_event_loop()


class Driver:
    def __init__(self, app, pilot):
        self.app, self.pilot = app, pilot

    async def enter(self, line):
        self.app.set_prompt(line)
        await self.pilot.pause()
        self.app.action_dismiss_menu()
        await self.pilot.press("enter")
        await self.app.workers.wait_for_complete()
        await self.pilot.pause()

    def page(self):
        """Everything on the page as plain text, including parts scrolled out of view."""
        from rich.console import Console

        console = Console(width=100, color_system=None)
        parts = []
        for widget in self.app.query("#log Static, #log Markdown, #scope, #totals"):
            source = getattr(widget, "source", None)
            content = source if isinstance(source, str) else widget.content
            with console.capture() as capture:
                console.print(content)
            parts.append(capture.get())
        return "\n".join(parts)


@pytest.fixture(autouse=True)
def aws(monkeypatch, tmp_path):
    """No real AWS configuration; scans return the demo snapshot's resources."""
    config = tmp_path / "config"
    config.write_text(
        "[default]\nregion = eu-west-1\n[profile production]\nregion = us-east-1\n"
        "[profile bare]\noutput = json\n"
    )
    monkeypatch.setenv("AWS_CONFIG_FILE", str(config))
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(tmp_path / "none"))
    for name in ("AWS_PROFILE", "AWS_REGION", "AWS_DEFAULT_REGION", "NO_COLOR"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(night, "SETTINGS", tmp_path / "home" / "screen.json")
    monkeypatch.setattr("awsherlock.updates.STATE", tmp_path / "home" / "update.json")
    source = read_snapshot(DEMO)
    state = SimpleNamespace(scans=[], sign_in=[])

    def connect(profile, **options):
        state.sign_in.append((profile, options["region"]))
        return ScanContext("000000000000", "arn", "aws", profile, options["region"], session=None)

    def capture(context, services, progress=None, *, max_workers=1):
        state.scans.append((context.region, list(services)))
        progress("Scanning IAM", 0, len(services))
        return Snapshot(
            replace(source.metadata, region=context.region),
            {name: source.services.get(name, CollectionResult()) for name in services},
            source.relationships,
            source.schema_version,
        )

    monkeypatch.setattr("awsherlock.agent.command.create_scan_context", connect)
    monkeypatch.setattr("awsherlock.agent.session.capture_snapshot", capture)
    return state


def screen(size=(100, 34)):
    def wrap(test):
        # Keep fixtures visible to pytest while running the coroutine on the module's loop.
        @functools.wraps(test)
        def run(*args, **kwargs):
            async def main():
                app = HarnessApp()
                async with app.run_test(size=size) as pilot:
                    await pilot.pause()
                    await test(Driver(app, pilot), *args, **kwargs)

            LOOP.run_until_complete(main())

        import inspect

        parameters = list(inspect.signature(test).parameters.values())[1:]
        run.__signature__ = inspect.Signature(parameters)
        del run.__wrapped__
        return run

    return wrap


@screen()
async def test_opening_shows_the_scope_and_contacts_nothing(screen, aws):
    page = screen.page()
    assert "default profile" in page and "eu-west-1" in page and "no model" in page
    assert screen.app.at_home
    assert isinstance(screen.app.focused, Prompt)
    assert aws.sign_in == [] and aws.scans == []


@pytest.mark.parametrize("size", [(60, 20), (80, 24), (100, 34), (160, 50)])
def test_page_is_paper_and_the_prompt_stays_visible(size):
    async def check(screen):
        assert screen.app.screen.styles.background.hex == theme.PAPER
        entry = screen.app.query_one("#entry").region
        assert entry.height == 5 and entry.bottom <= size[1]
        assert entry.right <= size[0]

    globals()["screen"](size)(check)()


@screen()
async def test_slash_lists_commands_and_keys_choose(screen):
    menu = screen.app.query_one("#menu")
    await screen.pilot.press("/")
    assert menu.has_class("open") and menu.option_count == len(COMMANDS)
    await screen.pilot.press("down")
    await screen.pilot.pause()
    marked = [str(option.prompt).startswith(cards.DOTS) for option in menu.options]
    assert marked == [index == 1 for index in range(len(COMMANDS))]
    await screen.pilot.press("c", "o", "v")
    assert menu.option_count == 1
    await screen.pilot.press("tab")
    assert screen.app.query_one(Prompt).value == "/coverage "
    await screen.pilot.press("escape", "ctrl+c", "/", "down", "enter")
    await screen.pilot.pause()
    assert screen.app.history == ["/fix"]


@screen()
async def test_scan_finds_sorts_and_opens_by_number(screen, aws):
    await screen.enter("/scan")
    assert aws.sign_in == [(None, "eu-west-1")]
    assert aws.scans[0][1][:3] == ["iam", "s3", "ec2"]
    page = screen.page()
    assert "4 high" in page and "8 findings" in page and "2 leads" in page
    assert "/coverage explains why" in page
    severities = [item.finding.severity.value for item in screen.app.items]
    assert severities == ["HIGH"] * 4 + ["MEDIUM"] * 4
    title = screen.app.items[0].finding.title
    listed = page.count(title)
    await screen.enter("1")
    assert screen.page().count(title) == listed + 1 and "What to do" in screen.page()
    await screen.enter("99")
    assert "No item has that number" in screen.page()


@screen()
async def test_paths_lists_ways_to_become_administrator(screen, monkeypatch):
    await screen.enter("/paths")
    assert "Nothing scanned yet" in screen.page()
    await screen.enter("/scan")
    await screen.enter("/paths")
    assert "No way found in the policies of this scan" in screen.page()
    role = next(
        item
        for item in screen.app.scans[0].snapshot.services["iam"].resources
        if item.resource_type == "role"
    )
    method = escalation._ATTACH["role"]
    path = escalation.Path(role, method, (role.resource_id,))
    found = escalation.Paths((path,), ("root",), ("arn:aws:iam::aws:policy/Unknown",))
    monkeypatch.setattr("awsherlock.screen.looking.escalation_paths", lambda snapshot: found)
    await screen.enter("/paths")
    page = " ".join(screen.page().split())
    assert f"1 role {role.resource_id} can attach AdministratorAccess to itself" in page
    assert "1 attached policy could not be read" in page and "not tried" in page
    await screen.enter("1")
    page = " ".join(screen.page().split())
    assert "How to close it" in page and "iam:AttachRolePolicy" in page
    await screen.enter("/more")
    assert "no longer list to continue" in screen.page()


@screen()
async def test_cis_shows_what_fails_and_what_is_open(screen):
    await screen.enter("/scan")
    await screen.enter("/cis")
    page = " ".join(screen.page().split())
    assert "CIS AWS Foundations Benchmark 5.0.0" in page and "not a certification" in page
    assert "● fails 5.7 Instances require IMDSv2 1 finding" in page
    assert "rds was not scanned." in page
    assert "For all of them: /scan iam,s3,ec2,cloudtrail,config,kms,rds" in page


@screen()
async def test_paths_need_iam(screen):
    await screen.enter("/scan s3")
    await screen.enter("/paths")
    assert "This needs IAM" in screen.page()


@screen()
async def test_fix_shows_commands_for_a_number_or_the_open_finding(screen):
    await screen.enter("/fix 1")
    assert "Nothing scanned yet" in screen.page()
    await screen.enter("/scan")
    await screen.enter("/fix")  # The one that "Start here" names.
    assert "example-webhook-handler" in screen.page()
    await screen.enter("/clear")

    def number(check):
        items = enumerate(screen.app.items, start=1)
        return next(index for index, item in items if item.finding.id == check)

    await screen.enter(f"/fix {number('AWSH-LAMBDA-001')}")
    page = "".join(screen.page().split())  # Long commands are broken anywhere.
    assert "awslambdaupdate-function-url-config" in page and "--auth-typeAWS_IAM" in page
    assert "Careful" in page and "Undo" in page and "Terraform" in page
    assert "AWSherlockrunsnoneofthis" in page
    await screen.enter("/copy")
    assert screen.app.clipboard.startswith("aws lambda update-function-url-config")
    assert "\n" not in screen.app.clipboard and "1 command on the clipboard" in screen.page()
    await screen.enter(str(number("AWSH-S3-003")))
    await screen.enter("/fix")
    assert "put-bucket-versioning" in screen.page()
    await screen.enter("/fix 99")
    assert screen.page().count("Name a number from the list") == 1


@screen()
async def test_all_fixes_are_saved_to_a_new_file(screen, tmp_path):
    await screen.enter("/scan")
    await screen.enter("/fix all")
    (path,) = tmp_path.glob("awsherlock-fixes-*.md")
    text = path.read_text(encoding="utf-8")
    assert text.count("\n## ") == 8 and "ran none of them" in text


@screen()
async def test_diff_compares_with_the_scan_before(screen, monkeypatch):
    app = screen.app
    await screen.enter("/scan")
    await screen.enter("/diff")
    assert "There is no earlier scan" in screen.page()
    first = app.scans[0].snapshot
    fewer = replace(
        first,
        services={
            name: replace(result, resources=[]) if name == "iam" else result
            for name, result in first.services.items()
        },
        relationships=(),
    )
    scan = AgentSession(snapshot=fewer).scans["scan-1"]
    monkeypatch.setattr(app.session, "run_scan", lambda services, refresh: [scan])
    await screen.enter("/scan")
    assert "/diff shows what changed" in screen.page()
    await screen.enter("/diff")
    page = " ".join(screen.page().split())
    assert "Compared with the scan before" in page and "0 new" in page
    assert "Gone" in page and "example-batch-role global" in page


@screen()
async def test_saved_scans_can_be_compared_later(screen, tmp_path):
    await screen.enter("/save")
    assert "Nothing scanned yet" in screen.page()
    await screen.enter(f"/open {DEMO}")
    await screen.enter("/save before.json")
    assert (tmp_path / "before.json").is_file()
    await screen.enter("/save before.json")
    assert "already exists" in screen.page()
    await screen.enter("/diff before.json")
    page = " ".join(screen.page().split())
    assert "Compared with before.json" in page and "0 new" in page and "8 unchanged" in page
    text = (tmp_path / "before.json").read_text(encoding="utf-8")
    other = text.replace('"region": "eu-central-1"', '"region": "us-east-1"')
    other = other.replace("eu-central-1", "us-east-1")
    (tmp_path / "other.json").write_text(other, encoding="utf-8")
    await screen.enter("/diff other.json")
    assert "another account or region" in " ".join(screen.page().split())


@screen()
async def test_each_scan_is_fresh_and_services_can_be_chosen(screen, aws):
    for _ in range(5):
        await screen.enter("/scan iam,lambda")
    assert [services for _, services in aws.scans] == [["iam", "lambda"]] * 5
    await screen.enter("/scan nothing")
    assert "Unknown service" in screen.page() and len(aws.scans) == 5


@screen()
async def test_filters_leads_and_coverage(screen):
    await screen.enter("/findings")
    assert "Nothing scanned yet" in screen.page()
    await screen.enter(f"/open {DEMO}")
    await screen.enter("/findings high")
    assert len(screen.app.items) == 4
    await screen.enter("/findings s3")
    assert {item.finding.service for item in screen.app.items} == {"s3"}
    await screen.enter("/leads")
    await screen.enter("1")
    page = screen.page()
    assert "Anonymous reachability is not proven." in page and "Observed" in page
    await screen.enter("/coverage")
    page = " ".join(screen.page().split())
    assert "partial" in page
    assert "Not checked Block Public Access of the whole account" in page
    assert "Server access logging (AWSH-S3-004): example-demo-bucket" in page
    assert "Why The scan does not contain this" in page and "What to do Scan s3 again." in page
    assert "type /profile to leave this saved scan, then /scan s3." in page
    assert "Requested scope" not in page and "registered evaluation" not in page
    await screen.enter("/coverage kms")
    assert "That service was not scanned. Example: /coverage s3" in screen.page()


@screen()
async def test_cicd_reads_files_then_joins_scanned_roles(screen, tmp_path, aws):
    repository = tmp_path / "repo"
    write(repository, ENTRY.replace("ROLE", ROLE), "deploy.yml")
    await screen.enter("/cicd")
    assert "No .github/workflows folder here." in screen.page()
    await screen.enter(f"/cicd {repository}")
    page = " ".join(screen.page().split())
    assert "deploy.yml:8" in page and "not in an AWS scan yet" in page and aws.scans == []
    assert "/scan iam,codebuild,codepipeline" in page
    await screen.enter("/scan iam")
    await screen.enter(f"/cicd {repository}")
    assert "which has AdministratorAccess" in " ".join(screen.page().split())
    await screen.enter("1")
    assert "This job enters AWS role example-webhook-role" in " ".join(screen.page().split())
    assert screen.app.session.workflow_root == repository.resolve()


@screen()
async def test_long_workflow_lists_continue(screen, tmp_path):
    lines = [f"- uses: some/action{number}@v1" for number in range(25)]
    write(tmp_path, steps("push", *lines))
    await screen.enter("/cicd")
    assert "5 more" in screen.page()
    await screen.enter("/more")
    await screen.enter("25")
    assert "some/action24" in screen.page()


@screen()
async def test_open_snapshot_replaces_the_aws_scope(screen, aws):
    await screen.enter(f"/open {DEMO}")
    scope = str(screen.app.query_one("#scope").content)
    assert "demo-investigation-snapshot.json" in scope and "default profile" not in scope
    await screen.enter("/scan")
    assert "A saved snapshot is open" in screen.page() and aws.scans == []
    await screen.enter("/profile production")
    assert screen.app.regions == ["us-east-1"] and screen.app.scans == []
    await screen.enter("/scan iam")
    assert aws.sign_in == [("production", "us-east-1")]


@screen()
async def test_profile_and_region_problems_keep_the_page_working(screen):
    await screen.enter("/profile")
    assert "production" in screen.page() and "bare" in screen.page()
    await screen.enter("/profile missing")
    assert "Could not read that AWS profile" in screen.page()
    assert screen.app.profile is None and screen.app.regions == ["eu-west-1"]
    await screen.enter("/profile bare")
    await screen.enter("/scan")
    assert "Which region?" in screen.page()
    await screen.enter("/region not/valid")
    assert "Problem" in screen.page()
    await screen.enter("/region eu-west-1, us-east-1")
    assert screen.app.regions == ["eu-west-1", "us-east-1"]


@screen()
async def test_report_is_saved_once_and_never_overwritten(screen, tmp_path):
    await screen.enter(f"/open {DEMO}")
    await screen.enter("/report out.html")
    assert "AWS security report" in (tmp_path / "out.html").read_text(encoding="utf-8")
    await screen.enter("/report out.html")
    assert "already exists" in screen.page()


@screen()
async def test_several_regions_save_one_report_each(screen, tmp_path):
    await screen.enter("/region eu-west-1,us-east-1")
    await screen.enter("/scan iam,lambda")
    # A global finding seen in both regions is listed once.
    assert len(screen.app.scans) == 2 and len(screen.app.items) == 4
    await screen.enter("/report r.html")
    names = sorted(path.name for path in tmp_path.glob("r-*.html"))
    assert names == ["r-eu-west-1.html", "r-us-east-1.html"]


@screen()
async def test_expired_sign_in_is_a_short_problem(screen, monkeypatch):
    def expired(*args, **kwargs):
        raise SessionError("AWS SSO session expired.")

    monkeypatch.setattr("awsherlock.agent.command.create_scan_context", expired)
    await screen.enter("/scan")
    assert "SSO session expired" in screen.page() and screen.app.busy is None


@screen()
async def test_question_without_a_model_costs_nothing(screen, plans):
    await screen.enter("What should I fix first?")
    assert "Choose who answers" in screen.page()
    assert screen.app.agent is None and screen.app.waiting == "What should I fix first?"


@screen(size=(100, 24))
async def test_a_result_that_comes_later_is_brought_into_view(screen, monkeypatch):
    await screen.enter("/help")
    done = threading.Event()
    monkeypatch.setattr(
        "awsherlock.screen.settings.find_plans", lambda: done.wait(5) and [PLANS[0]] * 20
    )
    screen.app.submit("/model")
    await screen.pilot.pause()
    done.set()
    await screen.app.workers.wait_for_complete()
    await screen.pilot.pause()
    log, asked = screen.app.query_one("#log"), screen.app.asked
    for _ in range(100):  # A slow computer lays the page out later.
        if asked.region.y == log.region.y:
            break
        await asyncio.sleep(0.01)
    assert log.scroll_offset.y > 0 and asked.region.y == log.region.y
    await screen.pilot.press("pageup")
    before = log.scroll_offset.y
    screen.app.show(views.help_view())
    await screen.pilot.pause(0.1)
    assert log.scroll_offset.y == before  # Whoever scrolls is not pulled back.


def hint(app):
    return " ".join(str(app.query_one("#keys").render()).split())


@pytest.mark.parametrize("size", [(100, 34), (232, 43)])
def test_a_line_and_no_scrollbar_says_that_the_page_goes_on(size):
    async def check(screen):
        app = screen.app
        await screen.enter("/keep")
        await screen.pilot.pause(0.4)
        assert "more below" not in hint(app) and "/ commands" in hint(app)
        await screen.enter(f"/open {DEMO}")
        await screen.enter("/help")
        await screen.pilot.pause(0.4)
        log = app.query_one("#log")
        assert log.scrollbar_size_vertical == 0
        assert ("page down more below" in hint(app)) == (log.scroll_y < log.max_scroll_y)
        await screen.pilot.press(*["pageup"] * 9)
        await screen.pilot.pause(0.4)
        assert log.scroll_y == 0 and hint(app).startswith("page down more below")
        await screen.pilot.press(*["pagedown"] * 19)
        await screen.pilot.pause(0.4)
        assert round(log.scroll_y) == log.max_scroll_y > 0 and "more below" not in hint(app)

    globals()["screen"](size)(check)()


@screen()
async def test_the_model_stays_chosen_for_the_next_start(screen, plans, monkeypatch):
    assert HarnessApp().provider is None
    await screen.enter("/model codex m-1")
    assert "stays your choice" in " ".join(screen.page().split())
    again = HarnessApp()
    assert (again.provider, again.model) == ("codex", "m-1")
    monkeypatch.setattr("awsherlock.screen.settings.find_program", lambda name: [name])
    await screen.enter("/model claude")  # Without a yes it changes nothing.
    assert HarnessApp().provider == "codex"
    await screen.enter("/model codex")
    assert (HarnessApp().provider, HarnessApp().model) == ("codex", None)
    await screen.enter("/model none")
    assert HarnessApp().provider is None


@pytest.mark.parametrize(
    "kept", ["x", 3, [], ["codex"], ["other", None], ["codex", 3], ["codex", "a b"], ["codex", ""]]
)
def test_a_remembered_model_that_makes_no_sense_is_nobody(kept):
    night.write_setting("model", kept)
    assert (HarnessApp().provider, HarnessApp().model) == (None, None)


@screen()
async def test_model_choice_needs_its_package(screen, monkeypatch):
    monkeypatch.setattr("importlib.util.find_spec", lambda name: None)
    await screen.enter("/model bedrock")
    assert "pipx install --force awsherlock" in screen.page() and screen.app.provider is None


@screen()
async def test_chosen_model_answers_and_the_answer_is_checked(screen, monkeypatch):
    asked = []

    class Agent:
        def remember(self, past):
            pass

        def ask(self, question):
            asked.append(question)
            screen.app.session.begin_question()
            screen.app.session.get("scan-1")
            screen.app.step("Reading findings")
            if question == "fail":
                raise AgentError("Amazon Bedrock denied the request.")
            return Answer("Fix it [AWSH-KMS-002]. \x1b]0;owned\x07", None, turns=2, tokens=1234)

    monkeypatch.setattr("importlib.util.find_spec", lambda name: object())
    monkeypatch.setattr(HarnessApp, "create_agent", lambda self, session: Agent())
    await screen.enter(f"/open {DEMO}")
    await screen.enter("/model bedrock")
    page = " ".join(screen.page().split())
    assert "Your provider bills each one" in page and "Secret values are never collected" in page
    await screen.enter("Keys?")
    page = screen.page()
    assert "Fix it" in page and "\x1b]" not in page and "\x07" not in page
    assert "Not backed by a scan" in page and "Not fully checked" in page and "1,234" in page
    await screen.enter("fail")
    assert "Bedrock denied" in screen.page()
    await screen.enter("/model none")
    await screen.enter("Again?")
    assert asked == ["Keys?", "fail"]


@screen()
async def test_load_page_reads_a_file_opens_items_and_joins_findings(screen):
    load = DEMO.with_name("demo-load.json")
    await screen.enter(f"/open {DEMO}")
    await screen.enter("/load")
    assert "A saved snapshot is open" in screen.page()
    await screen.enter(f"/load {load}")
    page = " ".join(screen.page().split())
    assert "Load and scaling" in page and "example-webhook-handler AWSH-LOAD" in page
    assert "Also HIGH: Lambda URL does not require IAM authentication" in page
    await screen.enter("1")
    page = " ".join(screen.page().split())
    assert "Load finding" in page and "of the limit" in page and "What to do" in page
    assert "eu-central-1" in screen.app.session.loads
    await screen.enter("/load nothing.json")
    assert "was not found" in screen.page()


def drawn(app):
    """Every color on the screen after filters, as a set of hex values."""
    colors = set()
    for strip in app.screen._compositor.render_strips():
        for segment in strip:
            for color in (segment.style.color, segment.style.bgcolor) if segment.style else ():
                if color is not None and color.triplet is not None:
                    colors.add(color.triplet.hex.upper())
    return colors


@screen()
async def test_dark_theme_recolors_the_whole_page_and_is_remembered(screen):
    await screen.enter(f"/open {DEMO}")
    light = drawn(screen.app)
    assert theme.PAPER in light and night.remembered() is False
    await screen.enter("/theme dark")
    dark = drawn(screen.app)
    assert not dark & {theme.PAPER, theme.INK, theme.PURPLE, theme.ALERT}
    assert {theme.NIGHT[theme.PAPER], theme.NIGHT[theme.INK], theme.NIGHT[theme.ALERT]} <= dark
    assert night.remembered() is True and HarnessApp().night is True
    await screen.enter("/theme")  # Without a word it switches.
    assert theme.PAPER in drawn(screen.app) and night.remembered() is False
    await screen.enter("/theme blue")
    assert "/theme dark or /theme light" in screen.page() and screen.app.night is False


@pytest.mark.parametrize("content", ["", "[]", "{}", "not json", '{"theme": 1}'])
def test_unreadable_theme_choice_means_light(content):
    night.SETTINGS.parent.mkdir()
    night.SETTINGS.write_text(content)
    assert night.remembered() is False


def test_theme_choice_that_cannot_be_saved_is_reported(monkeypatch, tmp_path):
    blocker = tmp_path / "file"
    blocker.write_text("")
    monkeypatch.setattr(night, "SETTINGS", blocker / "screen.json")
    assert night.remember(True) is False


def test_night_colors_keep_text_readable():
    def light(value):
        channels = [int(value[i : i + 2], 16) / 255 for i in (1, 3, 5)]
        linear = [c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4 for c in channels]
        return 0.2126 * linear[0] + 0.7152 * linear[1] + 0.0722 * linear[2]

    def contrast(a, b):
        high, low = sorted((light(a), light(b)), reverse=True)
        return (high + 0.05) / (low + 0.05)

    for palette in ({color: color for color in theme.NIGHT}, theme.NIGHT):
        for ink in (theme.INK, theme.PURPLE, theme.ALERT, theme.MUTED):
            assert contrast(palette[ink], palette[theme.PAPER]) >= 4.5
        assert contrast(palette[theme.ON_DARK], palette[theme.PURPLE]) >= 4.5


def at_width(body, width):
    console = Console(width=width, color_system=None)
    with console.capture() as capture:
        console.print(body)
    return capture.get().splitlines()


def test_wide_screens_use_columns_and_narrow_ones_do_not():
    from awsherlock.agent.command import open_session

    session = open_session(profile=None, regions=None, snapshot_path=DEMO, expect_account=None)
    items = views.ordered_findings(list(session.scans.values()))
    page = views.findings_view(items, "Findings")
    narrow, wide = at_width(page, 100), at_width(page, 200)
    assert narrow[0] == wide[0] == "Findings"
    first = next(line for line in wide if "Lambda URL does not" in line)
    assert "example-webhook-handler" in first and "AWSH-LAMBDA-001" in first
    assert "example-webhook-handler" not in next(
        line for line in narrow if "Lambda URL does not" in line
    )
    detail = at_width(views.finding_view(items[0]), 200)
    assert any("Severity" in line and "Evidence" in line for line in detail)
    assert max(map(len, wide)) <= 200


@screen(size=(232, 43))
async def test_wide_conversation_has_a_side_column(screen):
    app = screen.app
    side = app.query_one("#side")
    assert not side.display
    await screen.enter(f"/open {DEMO}")
    assert side.display
    facts = " ".join("\n".join(at_width(app.query_one("#facts").content, 32)).split())
    assert re.search(r"high ⠶{12} 4 ", facts) and re.search(r"low ⠶{12} 0 ", facts)
    assert all(f" {title} ⠉" in facts for title in ("Account", "Findings", "Checked"))
    assert "Model" not in facts  # Only a chosen model gets a card.
    assert "2 to look at first" in facts and "s3 only partly" in facts
    assert app.query_one("#main").region.right <= side.region.x
    assert "leads" not in str(app.query_one("#totals").render())  # Not said twice.


@screen()
async def test_conversation_starts_with_the_first_command_and_clear_goes_home(screen):
    app = screen.app
    assert app.at_home and not app.query_one("#log").display
    await screen.enter("/help")
    assert not app.at_home and app.query_one("#log").display
    assert not app.query_one("#side").display  # Too narrow for a second column.
    await screen.enter("/clear")
    assert app.at_home and not app.query_one("#log").children


@pytest.mark.parametrize("lines", [[], ["/help"]])
@pytest.mark.parametrize("size", [(80, 24), (100, 34), (232, 43)])
def test_menu_opens_above_the_prompt_and_never_covers_it(size, lines):
    async def check(screen):
        for line in lines:
            await screen.enter(line)
        await screen.pilot.press("/")
        await screen.pilot.pause()
        box, entry = (screen.app.query_one(name).region for name in ("#menu-box", "#entry"))
        assert screen.app.query_one("#menu").region.height == min(10, box.height - 2)
        assert box.height >= 10 and box.y >= 0
        assert box.bottom == entry.y and box.x == entry.x
        await screen.pilot.press("l", "o")
        await screen.pilot.pause()
        box = screen.app.query_one("#menu-box").region
        assert box.height == 3 and box.bottom == entry.y  # As tall as its content.

    globals()["screen"](size)(check)()


PLANS = [
    Plan("codex", "Codex", "ChatGPT plan", "ready", models=(Model("m-1", "M One", "Fast."),)),
    Plan("claude", "Claude Code", "Claude Pro plan", "opens in Claude Code"),
    Plan("kiro", "Kiro", "", "kiro-cli was not found.", ready=False),
    Plan("bedrock", "Amazon Bedrock", "your AWS account", billed=True),
]


@pytest.fixture
def plans(monkeypatch):
    asked = []

    class Agent:
        def __init__(self, session, *, model, on_tool, on_text):
            self.model = model

        def remember(self, past):
            pass

        def ask(self, question):
            asked.append((self.model, question))
            return Answer("Fine.", None, 0, 0, "ChatGPT plan")

    monkeypatch.setattr("importlib.util.find_spec", lambda name: object())
    monkeypatch.setattr("awsherlock.screen.settings.find_plans", lambda: PLANS)
    monkeypatch.setattr("awsherlock.screen.settings.codex_plan", lambda: "ChatGPT plan")
    monkeypatch.setitem(AGENTS, "codex", Agent)
    return asked


@screen()
async def test_model_page_lists_the_plans_and_a_number_chooses(screen, plans):
    await screen.enter("/model")
    page = screen.page()
    assert re.search(r"1 +Codex +ChatGPT plan  ready", page)
    assert re.search(r"2 +M One +Fast\.", page) and re.search(r"3 +Claude Code", page)
    assert re.search(r"4 +Amazon Bedrock +your AWS account", page)
    assert re.search(r"Not ready\s+Kiro +kiro-cli was not found", page)
    await screen.enter("2")
    assert (screen.app.provider, screen.app.model) == ("codex", "m-1") and plans == []
    await screen.enter("/model")
    last = views.models_view(PLANS, screen.app.items, ("codex", "m-1"), False)
    marked = [line for line in at_width(last, 80) if cards.DOTS in line]
    assert len(marked) == 1 and "M One" in marked[0]


@screen()
async def test_a_question_waits_until_somebody_can_answer(screen, plans):
    await screen.enter("Which role first?")
    assert "Your question is sent after that" in screen.page() and plans == []
    await screen.enter("1")
    assert plans == [(None, "Which role first?")] and "Fine." in screen.page()
    assert screen.app.waiting is None


@pytest.fixture
def claude(plans, monkeypatch):
    """Claude Code answers each question; the terminal is not really handed over."""
    asked = []

    class Stand:
        def __init__(self, session, *, model=None):
            self.model = model

        def remember(self, past):
            pass

        def ask(self, question):
            asked.append((self.model, question))
            if question == "Fail?":
                raise AgentError("Claude Code could not be started.")
            if question == "Nothing?":
                return Answer("", "Claude Code was closed before it saved an answer.", 0, 0, "x")
            return Answer("The hook role [AWSH-LAMBDA-002].", None, 0, 0, "Claude Code")

    monkeypatch.setattr("awsherlock.screen.asking.ClaudeCode", Stand)
    monkeypatch.setattr("awsherlock.screen.settings.find_program", lambda name: [name])
    monkeypatch.setattr(HarnessApp, "suspend", lambda self: contextlib.nullcontext())
    return asked


@screen()
@pytest.mark.parametrize("choice", ["3", "/model claude", "/model Claude opus"])
async def test_claude_code_asks_for_a_yes_and_answers_on_the_page(screen, claude, choice):
    await screen.enter(f"/open {DEMO}")
    await screen.enter("Which role first?")
    await screen.enter(choice)
    page = " ".join(screen.page().split())
    assert "Type yes or no" in page and "Never secret values" in page
    assert claude == [] and screen.app.provider is None and HarnessApp().provider is None
    await screen.enter("Yes")
    model = "opus" if "opus" in choice else None
    assert claude == [(model, "Which role first?")] and screen.app.provider == "claude"
    assert "The hook role" in screen.page() and "Claude Code" in screen.page()
    assert (HarnessApp().provider, HarnessApp().model) == ("claude", model)
    await screen.enter("And then?")  # A yes is enough once.
    assert claude[-1] == (model, "And then?") and len(claude) == 2


@screen()
async def test_without_a_yes_nothing_goes_to_claude_code(screen, claude, plans):
    await screen.enter("/model codex")
    await screen.enter("/model claude")
    await screen.enter("no")
    assert screen.app.provider == "codex" and "Nothing was changed" in screen.page()
    await screen.enter("/model claude")
    await screen.enter("Which role first?")  # A question is no yes; it goes where it went before.
    assert claude == [] and plans == [(None, "Which role first?")]
    await screen.enter("yes")  # Too late: now it is only a word.
    assert claude == [] and screen.app.provider == "codex"


@screen()
async def test_claude_code_that_fails_or_says_nothing(screen, claude):
    await screen.enter("/model claude")
    await screen.enter("yes")
    await screen.enter("Fail?")
    assert "could not be started" in screen.page()
    await screen.enter("Nothing?")
    assert "before it saved an answer" in " ".join(screen.page().split())


@screen()
async def test_a_waiting_question_is_dropped_when_something_else_comes_first(screen, plans):
    await screen.enter("Which role first?")
    await screen.enter("/help")
    await screen.enter("/model codex")
    assert plans == [] and screen.app.provider == "codex"


@screen()
async def test_subscriptions_are_offered_and_claude_code_gets_the_terminal(screen, monkeypatch):
    monkeypatch.setattr("importlib.util.find_spec", lambda name: object())
    monkeypatch.setattr("awsherlock.screen.settings.codex_plan", lambda: "ChatGPT plan")
    monkeypatch.setattr("awsherlock.screen.settings.find_program", lambda name: [name])
    opened = []

    def open_claude(session):
        opened.append(session)
        session.add_snapshot(read_snapshot(DEMO))

    monkeypatch.setattr("awsherlock.screen.settings.open_claude", open_claude)
    monkeypatch.setattr(HarnessApp, "suspend", lambda self: contextlib.nullcontext())
    await screen.enter("/model codex")
    assert "They use your ChatGPT plan" in screen.page() and screen.app.provider == "codex"
    await screen.enter("/claude")
    assert len(opened) == 1 and len(screen.app.scans) == 1
    assert "were not checked" in " ".join(screen.page().split())
    assert screen.app.provider == "codex"


@screen()
async def test_unknown_command_history_and_clear(screen):
    await screen.enter("/nope")
    assert "Unknown command /nope" in screen.page()
    await screen.enter("/help")
    await screen.pilot.press("up", "up")
    assert screen.app.query_one(Prompt).value == "/nope"
    await screen.enter("/region us-east-1")
    await screen.enter("/clear")
    page = screen.page()
    assert "/nope" not in page and screen.app.at_home and "us-east-1" in page


@screen()
async def test_unexpected_failure_keeps_the_screen_open(screen, monkeypatch):
    def broken(value):
        raise ValueError("internal detail")

    screen.app.commands["/coverage"] = broken
    await screen.enter("/coverage")
    assert "Unexpected failure (ValueError)" in screen.page()
    assert "internal detail" not in screen.page() and screen.app.is_running


@screen()
async def test_markup_and_control_codes_from_aws_stay_text(screen):
    await screen.enter(f"/open {DEMO}")
    finding = screen.app.items[0].finding
    object.__setattr__(finding, "resource_id", "[red]x[/red]\x1b[2J")
    await screen.enter("1")
    page = screen.page()
    assert "[red]x[/red]" in page and "\x1b[2J" not in page


@screen()
async def test_ctrl_c_clears_first_and_leaves_on_the_second_press(screen):
    screen.app.set_prompt("half")
    await screen.pilot.press("ctrl+c")
    assert screen.app.query_one(Prompt).value == ""
    await screen.pilot.press("ctrl+c")
    assert screen.app.is_running
    assert "Ctrl+C again" in str(screen.app.query_one("#totals").content)
    await screen.pilot.press("ctrl+c")
    assert screen.app._exit


def test_long_lists_continue_with_more():
    async def check(screen):
        await screen.enter(f"/open {DEMO}")
        report = screen.app.scans[0].report
        first = report.findings[0]
        for number in range(30):
            other = {"id": f"AWSH-X-{number}", "resource_id": f"copy-{number}"}  # No group.
            clone = type(first)(**{**first.__dict__, **other})
            report.findings.append(clone)
        await screen.enter("/findings")
        assert "18 more" in screen.page()
        await screen.enter("/more")
        assert "copy-29" in screen.page()
        await screen.enter("/more")
        assert "end of the list" in screen.page()

    globals()["screen"]()(check)()


def lit(row):
    return [bool(cell) for cell in row]


def test_particles_cover_the_whole_terminal_and_flow_evenly():
    field = Field(120, 40, 60, 14)
    frames = [field.frame(step * 0.08 / 24) for step in range(48)]  # Two seconds at home.
    assert [len(row) for row in frames[0]] == [120] * 40
    assert frames[0] == Field(120, 40, 60, 14).frame(0)
    for top in range(0, 40, 10):  # Every part of the terminal has some.
        for left in range(0, 120, 30):
            assert any(any(lit(row[left : left + 30])) for row in frames[0][top : top + 10])
    changed = [
        sum(a != b for old, new in zip(before, after) for a, b in zip(old, new))
        for before, after in zip(frames, frames[1:])
    ]
    assert min(changed) > 50 and max(changed) < 120 * 40 / 4  # Always moving, never jumping.
    assert max(changed) < 3 * min(changed)


def test_aws_is_orange_sherlock_is_purple_and_they_share_the_s():
    orange, purple = (tuple(Color.parse(value).triplet) for value in (theme.ORANGE, theme.PURPLE))
    inks = pens(False, 0)
    for mark in (LARGE, SMALL):
        for y, row in enumerate(mark.rows):
            for x, letter in enumerate(row):
                cell = mark.cell(x, y, 0.3, 0)
                assert (cell is None) == (letter == " ")
                if letter != "█":
                    continue
                if mark.start <= x < mark.end:
                    assert inks[cell >> 16] == (purple, orange)
                else:
                    assert chr(cell & 0xFFFF) == "█"
                    assert inks[cell >> 16][0] == (orange if x < mark.start else purple)


def test_words_crumble_until_nothing_is_left():
    def solid(gone):
        found = [
            LARGE.cell(x, y, 0, gone) for y in range(len(LARGE.rows)) for x in range(LARGE.width)
        ]
        return sum(bool(cell) for cell in found)

    counts = [solid(gone / 10) for gone in range(11)]
    assert counts == sorted(counts, reverse=True) and counts[0] > 200 and counts[-1] == 0


@pytest.mark.parametrize("dark", [False, True])
def test_particles_fade_evenly_into_the_paper(dark):
    paper = tuple(Color.parse(theme.NIGHT[theme.PAPER] if dark else theme.PAPER).triplet)

    def distance(faint):
        return [sum(abs(a - b) for a, b in zip(ink, paper)) for ink, _ in pens(dark, faint)[:48]]

    levels = [distance(faint) for faint in range(0, 101, 20)]
    for before, after in zip(levels, levels[1:]):
        assert all(a >= b for a, b in zip(before, after))
    assert max(levels[-1]) == 0
    assert all(behind == paper for _, behind in pens(dark, 60)[:48])  # No glow behind an answer.


def cells(app):
    """Every character on the screen with its background, as the terminal gets it."""
    lines = []
    for strip in app.screen._compositor.render_strips():
        line = []
        for text, style, _ in strip:
            back = style.bgcolor.triplet.hex.upper() if style and style.bgcolor else None
            line += [(letter, back) for letter in text]
        lines.append(line)
    return lines


@screen()
async def test_new_version_is_announced_in_the_corner(screen, monkeypatch):
    app = screen.app
    corner = app.query_one("#edition")
    assert "available" not in str(corner.content)
    monkeypatch.setattr(app, "call_from_thread", lambda call, *args: call(*args))
    monkeypatch.setattr("awsherlock.updates.available", lambda: None)
    app.look_for_update()
    assert "available" not in str(corner.content)
    monkeypatch.setattr("awsherlock.updates.available", lambda: "99.1.0")
    app.look_for_update()
    assert "99.1.0 is available  /update" in str(corner.content)


@pytest.mark.parametrize(
    "latest,left,said",
    [
        ("99.1.0", True, ""),
        ("0.0.1", False, "is the newest version"),
        (None, False, "PyPI did not answer"),
    ],
)
def test_update_leaves_only_for_a_newer_version(monkeypatch, latest, left, said):
    monkeypatch.setattr("awsherlock.updates.is_working_copy", lambda: False)
    monkeypatch.setattr("awsherlock.updates.fetch_latest", lambda: latest)

    async def check(screen):
        await screen.enter("/update")
        await screen.app.workers.wait_for_complete()
        await screen.pilot.pause()
        assert (screen.app.return_value == UPDATE) is left
        assert left or said in screen.page()

    globals()["screen"]()(check)()


def test_the_aws_sdk_is_not_loaded_to_open_the_screen():
    code = "import sys, awsherlock.cli, awsherlock.screen.app; print('boto3' in sys.modules)"
    done = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=True)
    assert done.stdout.strip() == "False"


@screen()
async def test_a_command_typed_early_waits_for_the_region(screen, monkeypatch):
    app = screen.app
    app.use_scope(None, [])  # As it is right after the page opened.
    app._loaded, seen = threading.Event(), []
    app.refresh_status()
    assert "…" in str(app.query_one("#scope").content)
    real = app.call_from_thread
    monkeypatch.setattr(
        app,
        "call_from_thread",
        lambda call, *rest: seen.append(call) if call == app.finish_scope else real(call, *rest),
    )
    loader = threading.Timer(0.2, app.load_scope)
    loader.start()
    app.submit("/scan")
    await app.workers.wait_for_complete()
    await screen.pilot.pause()
    assert app.regions == ["eu-west-1"] and "4 high" in screen.page()
    loader.join()
    app.finish_scope()  # The loader's own call comes later and changes nothing.
    assert app.scans


@screen()
async def test_working_copy_is_never_replaced(screen, monkeypatch):
    monkeypatch.setattr("awsherlock.updates.is_working_copy", lambda: True)
    await screen.enter("/update")
    assert "git pull" in screen.page() and screen.app.return_value is None


async def settled(app):
    for _ in range(500):
        if app.backdrop.faint == app.backdrop.mood[0] and app.backdrop.gone in {0, 1}:
            return
        await asyncio.sleep(0.01)
    raise AssertionError("The particles did not settle.")


def is_dot(letter):
    return 0x2800 < ord(letter) < 0x2900


@pytest.mark.parametrize("size", [(80, 24), (100, 34), (232, 43)])
def test_particles_never_touch_text_or_the_prompt(size):
    async def check(screen):
        app = screen.app
        await screen.enter(f"/open {DEMO}")
        await settled(app)
        await screen.pilot.pause()
        entry, dots = app.query_one("#entry").region, 0

        def particle(y, x):  # The boxes have dots too, but those are drawn by the page.
            return app.backdrop._open[y][x] and app.backdrop._rows[y][x]

        for y, line in enumerate(cells(app)):
            for x, (letter, _) in enumerate(line):
                if not (particle(y, x) and is_dot(letter)):
                    continue
                dots += 1
                assert not entry.contains(x, y)
                near = [
                    line[n]
                    for n in range(x - CLEAR, x + CLEAR + 1)
                    if 0 <= n < size[0] and not particle(y, n)
                ]
                assert not [other for other, back in near if other != " " and back == theme.PAPER]
        assert dots > 50

    globals()["screen"](size)(check)()


@screen(size=(160, 45))
async def test_first_command_makes_the_words_vanish_and_fades_the_particles(screen):
    app = screen.app
    backdrop, center = app.backdrop, app.backdrop.place
    assert backdrop.mark is LARGE and backdrop.gone == 0 and backdrop.faint == HOME[0]
    seen, advance = [], backdrop.advance

    def watch(seconds):  # Every frame, because a slow computer shows only a few.
        advance(seconds)
        seen.append((backdrop.gone, backdrop.faint))
        assert backdrop.place == center  # They crumble where they are.

    backdrop.advance = watch
    app.submit("/help")
    await screen.pilot.pause()
    top = app.query_one("#log").region
    while backdrop.gone < 1:
        await asyncio.sleep(0.01)
    assert any(0 < gone < 1 for gone, _ in seen) and seen == sorted(seen)
    await settled(app)
    await screen.pilot.pause()
    assert app.query_one("#log").region == top and top.y == 1  # The answer has the whole page.
    assert not any(letter in "█╗╝" for line in cells(app) for letter, _ in line)
    await screen.enter("/clear")
    await settled(app)
    assert backdrop.gone == 0 and backdrop.faint == HOME[0] and backdrop.place == center


@screen()
async def test_particles_are_lively_while_working_slow_while_reading_and_pause_in_back(screen):
    app = screen.app
    backdrop = app.backdrop

    def moved():
        before = backdrop.flow
        app._rest, app._drawn = 0, app._drawn - 0.1
        app.drift()
        return backdrop.flow > before

    assert moved()
    app.app_focus = False
    assert not moved()
    app.app_focus = True
    await screen.enter("/help")
    assert backdrop.mood is QUIET and moved()
    release = threading.Event()
    app.work_on("Scanning iam, s3", lambda: release.wait(10), lambda result: None)
    await screen.pilot.pause()
    assert backdrop.mood is WORKING and moved()
    app.busy.step("lambda", (3, 7))
    text = str(app.busy.content.renderable)
    assert "Scanning  lambda" in text and "3 of 7" in text
    release.set()
    await app.workers.wait_for_complete()
    await screen.pilot.pause()
    assert app.busy is None and backdrop.mood is QUIET
    assert HOME[1] > QUIET[1] and WORKING[1] > HOME[1]


@screen()
async def test_one_heavy_frame_does_not_stop_the_motion(screen):
    app = screen.app
    draw = app.backdrop.draw

    def heavy():
        time.sleep(0.3)
        draw()

    app.backdrop.draw = heavy
    app._rest = 0
    app.drift()
    app.backdrop.draw = draw
    assert 0 < app._rest <= 0.15


def replay(codes, width, rows):
    """What a terminal shows after these codes: characters only, with '?' where none was sent."""
    shown, x, y = [["?"] * width for _ in range(rows)], 0, 0
    for move, letter in re.findall(r"\x1b\[([\d;]*[Hm])|([^\x1b])", codes):
        if move.endswith("H"):
            y, x = (int(part) - 1 for part in move[:-1].split(";"))
        elif letter:
            shown[y][x] = letter
            x += 1
    return shown


@screen(size=(100, 34))
async def test_only_changed_dots_are_sent_and_they_match_the_page(screen):
    app = screen.app
    await screen.enter(f"/open {DEMO}")
    await settled(app)
    app.app_focus = False  # Hold the timer; the frames below are drawn by hand.
    app.screen.refresh()
    await screen.pilot.pause()
    backdrop = app.backdrop
    page = cells(app)
    first = replay(backdrop.update(ColorSystem.TRUECOLOR), 100, 34)
    for sent, line in zip(first, page):
        assert all(letter == "?" or letter == there for letter, (there, _) in zip(sent, line))
    assert backdrop.update(ColorSystem.TRUECOLOR) == ""  # Nothing moved, nothing is sent.
    backdrop.advance(0.1)
    second = replay(backdrop.update(ColorSystem.TRUECOLOR), 100, 34)
    count = sum(letter != "?" for line in second for letter in line)
    assert 0 < count < 100 * 34 / 4
    merged = [[b if b != "?" else a for a, b in zip(*pair)] for pair in zip(first, second)]
    for sent, line in zip(merged, cells(app)):
        assert all(letter == "?" or letter == there for letter, (there, _) in zip(sent, line))


@screen(size=(100, 34))
async def test_every_row_is_sent_again_in_turn(screen):
    app, repaired = screen.app, set()
    paint = app.backdrop.paint

    def watch(y, line, paper, span):
        repaired.add(y)
        paint(y, line, paper, span)

    app.backdrop.paint = watch
    for _ in range(300):
        await asyncio.sleep(0.01)
        if len(repaired) == 34:
            return
    raise AssertionError(f"Rows {sorted(set(range(34)) - repaired)} were never repaired.")


def test_wide_letters_keep_their_room():
    backdrop = Backdrop()
    backdrop.fit(40, 20, Region(0, 2, 40, 7))
    paper = tuple(Color.parse(theme.PAPER).triplet)
    line = {0: Strip([Segment("日本 " + " " * 35, Style(bgcolor=theme.PAPER))])}
    backdrop.paint(0, line, paper, (0, 40))
    assert line[0].cell_length == 40 and line[0].text.startswith("日本")
    assert list(backdrop._used[0][:5]) == [1, 1, 1, 1, 0] and not any(backdrop._open[0][:6])


@screen()
async def test_still_screen_shows_the_end_of_every_change_at_once(screen):
    app = screen.app
    app.animation_level = "none"
    await screen.enter("/help")
    assert app.backdrop.gone == 1 and app.backdrop.faint == QUIET[0]
    await screen.enter("/clear")
    await screen.pilot.pause()
    assert app.backdrop.gone == 0 and app.backdrop.faint == HOME[0]


@screen(size=(160, 45))
async def test_leaving_while_the_words_are_moving_is_clean(screen):
    screen.app.submit("/help")
    assert screen.app.backdrop.gone < 1
    screen.app.exit()


def test_activity_lists_finished_steps_and_the_current_one():
    job = Activity("Thinking")
    job.steps, job.now = ["Reading findings", "Reading leads"], "Reading a lead's evidence"
    lines = views.activity(job).plain.splitlines()
    assert lines[:2] == ["✓ Reading findings", "✓ Reading leads"]
    assert "Thinking  Reading a lead's evidence  0s" in lines[2]
    assert views.took("Thinking", 12.4).plain == "✓ Thought for 12s"


@screen(size=(60, 40))
async def test_a_typed_line_is_a_raised_block_in_line_with_the_answer(screen):
    question = "Which role should I fix first in this account, and what may break? [bold]"
    await screen.enter(question)  # No model is chosen, so it stays without an answer.
    block = screen.app.query_one(".asked")
    assert block.styles.background.hex == theme.RAISED and block.region.width == 52
    rows = [row for row in cells(screen.app) if any(back == theme.RAISED for _, back in row)]
    assert len(rows) == block.region.height >= 4
    lines = ["".join(letter for letter, back in row if back == theme.RAISED) for row in rows]
    words = [line.strip("▌ ") for line in lines if line.strip("▌ ")]
    assert " ".join(words) == question
    starts = {line.index(word) for line, word in zip(lines[1:], words)}
    assert starts == {3}  # As many columns as every answer.


def test_boxes_have_the_two_colors_of_the_title():
    for line in (cards.lid(30), cards.base(30)):
        orange = [span for span in line.spans if str(span.style) == theme.ORANGE]
        assert len(line) == 30 and len(orange) == 1 and 8 <= orange[0].end <= 12
    assert (
        cards.lid(30, "Account").plain.startswith("⡎⠉ Account ⠉") and len(cards.lid(30, "A")) == 30
    )
    assert cards.meter(0, 12, theme.ALERT).plain == cards.DOTS * 12
    filled = [cards.meter(share, 12, theme.ALERT).spans[0] for share in (0.01, 0.5, 1)]
    assert [span.end - span.start for span in filled] == [1, 6, 12]


@screen()
async def test_labels_in_the_prompt_do_what_their_command_does(screen, plans):
    app = screen.app
    assert app.screen.styles.background.hex != theme.LENS  # Particles stay out of the boxes.
    where = app.query_one("#scope").region
    text = str(app.query_one("#scope").content)
    await screen.pilot.click(offset=(where.x + text.index("eu-west-1") + 2, where.y))
    assert app.query_one(Prompt).value == "/region "
    app.set_prompt("")
    await screen.pilot.click(offset=(where.x + text.index("no model") + 2, where.y))
    await app.workers.wait_for_complete()
    await screen.pilot.pause()
    assert app.history == ["/model"] and "Choose who answers" in screen.page()


@screen(size=(62, 24))
async def test_long_names_are_shortened_in_a_small_window(screen):
    await screen.enter(f"/open {DEMO}")
    text = str(screen.app.query_one("#scope").content)
    assert "…" in text and "eu-central-1" in text and "no model" in text
    assert len(text) <= screen.app.query_one("#scope").region.width


def test_very_small_space_has_no_words_to_draw():
    backdrop = Backdrop()
    backdrop.fit(40, 20, Region(0, 2, 40, 7))
    assert backdrop.mark is None and backdrop.field is not None


@pytest.mark.parametrize("size", [(50, 20), (80, 24), (100, 34), (140, 30), (200, 26), (232, 43)])
def test_first_page_fits_without_scrolling(size):
    async def check(screen):
        app = screen.app
        await screen.pilot.pause()
        words, entry, hints = (app.query_one(name).region for name in ("#hero", "#entry", "#hints"))
        assert 0 <= words.y and words.bottom < entry.y < entry.bottom < hints.y
        assert hints.bottom < app.query_one("#edition").region.y < size[1]
        assert "/scan your own" in str(app.query_one("#keys").render())
        mark = app.backdrop.mark
        if mark is None:
            assert "awsherlock" in str(app.query_one("#hero").render())
        else:
            top = app.backdrop.place[1]
            assert words.y <= top and top + len(mark.rows) <= words.bottom

    globals()["screen"](size)(check)()


@screen(size=(140, 40))
async def test_changed_window_size_gives_the_same_page_as_starting_with_it(screen):
    def layout(app):
        return [app.query_one(name).region for name in ("#hero", "#entry", "#hints", "#edition")]

    await screen.pilot.resize_terminal(80, 24)
    await screen.pilot.pause(0.1)
    assert not screen.app.query_one("#page").has_class("wide")
    fresh = HarnessApp()
    async with fresh.run_test(size=(80, 24)) as pilot:
        await pilot.pause(0.1)
        assert layout(screen.app) == layout(fresh)
        assert screen.app.backdrop.place == fresh.backdrop.place
    await screen.pilot.resize_terminal(140, 40)
    await screen.pilot.pause(0.1)
    assert screen.app.query_one("#page").has_class("wide")


def test_only_a_person_at_a_terminal_gets_the_screen(monkeypatch):
    from awsherlock.cli import opens_screen

    terminal, pipe = (SimpleNamespace(isatty=lambda value=value: value) for value in (True, False))
    monkeypatch.setenv("TERM", "xterm")
    for stdin, stdout, expected in (
        (terminal, terminal, True),
        (pipe, terminal, False),
        (terminal, pipe, False),
    ):
        monkeypatch.setattr(sys, "stdin", stdin)
        monkeypatch.setattr(sys, "stdout", stdout)
        assert opens_screen() is expected
    monkeypatch.setattr(sys, "stdout", terminal)
    monkeypatch.setenv("TERM", "dumb")
    assert opens_screen() is False


def test_bare_command_opens_the_screen_or_prints_help(monkeypatch):
    opened = []
    monkeypatch.setattr("awsherlock.screen.app.run_screen", lambda start: opened.append(start))
    assert "Everything happens there" in CliRunner().invoke(cli, []).output and opened == []
    monkeypatch.setattr("awsherlock.cli.opens_screen", lambda: True)
    for options in ([], ["--resume"], ["-c"]):
        result = CliRunner().invoke(cli, options)
        assert result.exit_code == 0 and result.output == ""
    assert opened == [None, "resume", "continue"]
    assert CliRunner().invoke(cli, ["--resume", "--continue"]).exit_code == 2


def test_other_commands_do_not_load_the_screen():
    code = (
        "import sys; import awsherlock.cli; "
        "sys.exit(any(name.split('.')[0] == 'textual' for name in sys.modules))"
    )
    assert subprocess.run([sys.executable, "-c", code]).returncode == 0


@screen((160, 45))
async def test_the_cards_are_drawn_again_only_when_they_change(screen, monkeypatch):
    """Each line once made the cards on the right vanish for a moment."""
    await screen.enter(f"/open {DEMO}")
    drawn = []
    update = Static.update

    def watched(self, *args, **options):
        drawn.append(self.id)
        return update(self, *args, **options)

    monkeypatch.setattr(Static, "update", watched)
    lines = ("/help", "3", "/leads", "/nothing")
    for line in lines:
        await screen.enter(line)
        await screen.pilot.pause(0.3)
    assert not {"facts", "scope", "totals"} & set(drawn)
    assert drawn.count("keys") <= len(lines)  # It may say something new once for each.
    await screen.enter("/region us-east-1")
    assert "facts" in drawn and "scope" in drawn


@screen((160, 45))
async def test_particles_never_cover_text_that_was_not_part_of_an_update(screen):
    """An update of the left half shows the right half as empty. Its text is still there."""
    await screen.enter(f"/open {DEMO}")
    screen.app.screen.refresh()
    await screen.pilot.pause()
    facts = screen.app.query_one("#facts").region
    before = [bytes(row[facts.x : facts.right]) for row in screen.app.backdrop._open]
    assert any(b"\0" in row for row in before)  # There is text the particles must avoid.
    for line in ("/help", "/nothing", "3"):
        await screen.enter(line)
        after = [bytes(row[facts.x : facts.right]) for row in screen.app.backdrop._open]
        assert after == before


@screen(size=(110, 40))
async def test_an_answer_stays_in_view_when_the_window_changes_later(screen):
    app = screen.app

    async def resize(*size):
        await screen.pilot.resize_terminal(*size)
        await screen.pilot.pause(0.1)
        await screen.pilot.pause()

    await screen.enter("/help")  # So that there is a page to scroll.
    await screen.enter("/scan")
    await screen.enter("/profile")
    asked = app.asked
    log = app.query_one("#log")
    for _ in range(60):  # A busy computer needs longer to lay the page out.
        if round(log.scroll_y) == log.max_scroll_y:
            break
        app.show_answer()
        await screen.pilot.pause(0.05)
    app._following = 0.0  # As a second later.
    assert round(log.scroll_y) == log.max_scroll_y
    await resize(90, 24)
    assert round(log.scroll_y) == min(log.max_scroll_y, round(asked.virtual_region.y))
    await resize(110, 40)
    assert round(log.scroll_y) == min(log.max_scroll_y, round(asked.virtual_region.y))

    app.action_scroll_log(-1)  # Somebody reads further up: the page stays there.
    await screen.pilot.pause()
    place = round(log.scroll_y)
    assert place < log.max_scroll_y
    await resize(110, 30)
    assert round(log.scroll_y) == place


@screen(size=(110, 30))
async def test_a_smaller_window_shortens_the_profile_and_not_the_model(screen):
    app = screen.app
    app.profile = "a-very-long-profile-name-of-some-account-in-an-organization"
    app.refresh_status()
    await screen.enter("/help")

    def line():
        lines = ["".join(letter for letter, _ in row) for row in cells(app)]
        return next(line for line in lines if "a-very-long" in line)

    assert app.profile in line() and "no model" in line()
    await screen.pilot.resize_terminal(70, 30)
    await screen.pilot.pause(0.1)
    await screen.pilot.pause()
    assert "…" in line() and "no model" in line(), line()
