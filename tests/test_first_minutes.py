"""Somebody new: no AWS, no repository, no model. Every page has to say what comes next."""

from pathlib import Path

from botocore.exceptions import NoCredentialsError
import pytest
from typer.testing import CliRunner

from awsherlock import accepted, demo
from awsherlock.agent.session import AgentSession
from awsherlock.aws.session import SessionError
from awsherlock.cli import app as cli
from awsherlock.leads import CORRELATION_RULES
from awsherlock.models import Severity
from awsherlock.screen import first, sessions, timeline, views
from awsherlock.screen.app import HarnessApp
from awsherlock.screen.complete import regions
from awsherlock.snapshot import read_snapshot
from test_screen import DEMO, LOOP, Driver, aws, screen

__all__ = ["aws"]


def words(screen):
    return " ".join(screen.page().split())


@pytest.fixture
def no_region(aws, monkeypatch, tmp_path):
    (tmp_path / "config").write_text("[default]\noutput = json\n")
    return aws


@screen(size=(120, 60))
async def test_the_demo_needs_no_path_and_no_aws(screen, no_region):
    await screen.enter("/demo")
    page = words(screen)
    assert "An invented account" in page and "● 4 high" in page and demo.NAME in page
    assert "example-webhook-handler has a web address without a sign-in" in page.replace("⢸ ⡇ ", "")
    await screen.enter("/fix")  # What "Start here" names, without a number.
    assert "update-function-url-config" in words(screen)
    await screen.enter("/cicd")
    assert "enters AWS role example-webhook-role" in words(screen)
    await screen.enter("/load")
    assert "16,060 requests were refused" in words(screen)
    await screen.enter("/leads")
    await screen.enter("/evidence 1")
    assert "Evidence saved" in words(screen)
    assert no_region.sign_in == [] and no_region.scans == []


@screen()
async def test_the_demo_leaves_nothing_behind(screen):
    await screen.enter("/keep on")
    await screen.enter("/demo")
    assert timeline.notes("000000000000") == [] and sessions.listed() == []
    await screen.enter("/new")
    assert screen.app.workflow_root is None and screen.app.loads == []
    assert demo.NAME not in screen.page() and screen.app.session.can_scan


@screen()
async def test_scan_in_the_demo_reads_the_own_account(screen, aws):
    await screen.enter("/demo")
    await screen.enter("/scan iam")
    assert aws.scans == [("eu-west-1", ["iam"])] and not screen.app.in_demo


@screen()
async def test_a_missing_region_is_asked_for_and_the_scan_goes_on(screen, no_region):
    await screen.enter("/scan iam")
    assert "Which region?" in screen.page() and no_region.scans == []
    prompt = screen.app.query_one("#prompt")
    assert prompt.value == "/region " and len(screen.app.entries) == min(60, len(regions()))
    assert ("eu-central-1", "Europe (Frankfurt)") in regions()
    lid = screen.app.query_one("#menu-box > Rim")
    assert "Which region?" in lid.render().plain
    await screen.enter("/region /region eu-north-1")  # The first one stood there already.
    assert "Which region?" not in lid.render().plain
    assert no_region.scans == [("eu-north-1", ["iam"])]


@screen()
async def test_something_else_first_forgets_the_waiting_scan(screen, no_region):
    await screen.enter("/scan iam")
    await screen.enter("/help")
    await screen.enter("/region eu-north-1")
    assert no_region.scans == [] and "Type /scan to begin" in screen.page()


@pytest.mark.parametrize(
    ("recovery", "profile", "says", "not_there"),
    [
        ("configuration", None, "aws login signs in", "--profile"),
        ("configuration", "work", "aws login --profile work", "sso login"),
        ("sso", "work", "aws sso login --profile work", "aws configure"),
        ("profiles", "gone", "/profile shows", "aws login"),
        ("sso", "a&b", "aws sso login signs in", "a&b"),
    ],
)
def test_a_missing_sign_in_names_the_command(recovery, profile, says, not_there):
    from rich.console import Console

    console = Console(width=140, color_system=None)
    with console.capture() as capture:
        console.print(views.sign_in_view(recovery, profile, has_cli=False))
    text = " ".join(capture.get().split())
    assert says in text and not_there not in text and "/demo" in text
    assert ("getting-started-install" in text) == (recovery != "profiles")


@screen()
async def test_the_page_shows_the_way_into_aws(screen, monkeypatch):
    def refuse(profile, **options):
        raise SessionError("No AWS sign-in was found.", recovery="configuration")

    monkeypatch.setattr("awsherlock.agent.command.create_scan_context", refuse)
    monkeypatch.setattr("awsherlock.cervus.recommended", lambda: False)
    await screen.enter("/scan")
    assert "No AWS sign-in was found" in words(screen)
    assert "How do you want to sign in to AWS?" in words(screen)
    await screen.enter("1")
    assert "Then type /scan again" in words(screen)


def test_the_error_of_the_sdk_leads_there(monkeypatch):
    from awsherlock.aws import session

    class Session:
        region_name, profile_name = "eu-west-1", "default"

        def client(self, *_, **__):
            raise NoCredentialsError()

    monkeypatch.setattr(session.boto3, "Session", lambda **_: Session())
    with pytest.raises(SessionError, match="No AWS sign-in") as error:
        session.create_scan_context(profile=None, region="eu-west-1")
    assert error.value.recovery == "configuration" and "SDK" not in str(error.value)


def scan():
    return AgentSession(snapshot=read_snapshot(DEMO)).scans["scan-1"]


def test_every_kind_of_lead_has_a_sentence():
    assert set(first._SENTENCES) == {rule.pattern_id for rule in CORRELATION_RULES}
    for pattern in first._SENTENCES:
        lead = {"pattern_id": pattern, "subjects": [{"resource_id": "it"}], "related_resources": []}
        text = first.sentence(lead)
        assert "it" in text and "{" not in text and text.endswith(".")
        assert not any(word in text.lower() for word in ("attack", "exploit", "anybody", "hacked"))


def test_first_comes_what_is_critical_then_a_lead_then_the_worst():
    one = scan()
    assert first.first_step([one]).lead["pattern_id"] == "LAMBDA-URL-BROAD-ROLE"
    worst = one.report.findings[0]
    object.__setattr__(worst, "severity", Severity.CRITICAL)
    assert first.first_step([one]).finding is worst
    one = scan()
    one.report.findings[:] = [f for f in one.report.findings if f.service == "s3"]
    assert first.first_step([one]).finding.id == "AWSH-S3-001"
    for finding in one.report.findings:
        object.__setattr__(finding, "severity", Severity.LOW)
    assert first.first_step([one]) is None


def test_a_lead_that_is_accepted_is_not_the_first_step():
    for finding in scan().report.findings:
        if finding.resource_id == "example-webhook-handler":
            accepted.accept(finding, "known")
    item = first.first_step([scan()])
    assert item.lead["pattern_id"] == "PUBLIC-EC2-IMDSV1-BROAD-ROLE"


def test_demo_option_opens_it_at_once(aws):
    async def main():
        app = HarnessApp(start="demo")
        async with app.run_test(size=(100, 34)) as pilot:
            for _ in range(100):  # A busy computer needs longer than an idle one.
                if app.in_demo and app.scans:
                    break
                await pilot.pause(0.1)
            await pilot.pause()
            page = Driver(app, pilot).page()
            assert "/demo" in page and "Start here" in page and app.in_demo

    LOOP.run_until_complete(main())


def test_demo_option_needs_a_terminal_and_stands_alone():
    for line in (["--demo"], ["--demo", "--resume"]):
        assert CliRunner().invoke(cli, line).exit_code == 2


def test_the_demo_files_are_there_and_go_into_the_package():
    assert demo.snapshot().is_file() and demo.load().is_file()
    assert (demo.pipeline() / ".github/workflows/deploy.yml").is_file()
    build = (Path(__file__).parents[1] / "pyproject.toml").read_text(encoding="utf-8")
    for path in (demo.snapshot(), demo.load(), demo.pipeline()):
        assert f'"examples/{path.name}" = "awsherlock/demo_files/{path.name}"' in build
