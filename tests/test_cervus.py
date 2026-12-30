"""Signing in with Cervus. A stand-in plays its program; no secret may ever pass through here."""

import contextlib
import json
import os
import subprocess
from types import SimpleNamespace

from botocore.exceptions import CredentialRetrievalError
import pytest

from awsherlock import cervus
from awsherlock.agent.answer import Answer
from awsherlock.agent.subscription import AGENTS
from awsherlock.aws import session
from awsherlock.aws.session import SessionError
from awsherlock.screen import night, views
from awsherlock.screen.app import HarnessApp
from test_first_minutes import words
from test_screen import DEMO, aws, screen

__all__ = ["aws"]

ADMIN = "arn:aws:iam::123456789012:role/Admin"
CONFIG = {
    "version": 1,
    "identities": {
        "work": {"region": "eu-west-1", "mfa_serial": "arn:aws:iam::123456789012:mfa/me"},
        "bare": {},
        "firm": {"region": "eu-north-1", "sso": {"start_url": "https://example.com"}},
    },
    "roles": {
        "audit": {"identity": "work", "arn": "arn:aws:iam::123456789012:role/Audit", "mfa": "once"},
        "prod": {"identity": "bare", "arn": ADMIN, "confirm": True, "region": "us-east-1"},
        "office": {"identity": "firm", "arn": "arn:aws:iam::123456789012:role/Office"},
    },
}


@pytest.fixture
def program(aws, monkeypatch, tmp_path):
    """Cervus as a stand-in that notes what it was asked."""
    state = SimpleNamespace(calls=[], ends=0, session="s-0a1b2c3d", config=tmp_path / "cervus.json")
    state.config.write_text(json.dumps(CONFIG))
    with open(tmp_path / "config", "a") as file:
        file.write("[profile cervus]\ncredential_process = /usr/bin/cervus credential-process\n")

    def run(arguments, *, env=None, **options):
        given = {key: value for key, value in (env or {}).items() if key.startswith("CERVUS")}
        state.calls.append((arguments[1:], given))
        if arguments[1] == "session":
            return subprocess.CompletedProcess(arguments, 0, state.session + "\n", "")
        return subprocess.CompletedProcess(arguments, state.ends)

    monkeypatch.setenv("CERVUS_CONFIG", str(state.config))
    for name in ("CERVUS_SESSION", "CERVUS_SESSION_OWNER"):
        monkeypatch.setenv(name, "before")  # Restored after the test.
    monkeypatch.setattr(cervus, "runs_here", lambda: True)
    monkeypatch.setattr(cervus, "recommended", lambda: True)
    monkeypatch.setattr(cervus, "command", lambda: ["cervus"])
    monkeypatch.setattr(cervus.subprocess, "run", run)
    monkeypatch.setattr(HarnessApp, "suspend", lambda self: contextlib.nullcontext())
    return state


def used(state):
    return [arguments[1] for arguments, _ in state.calls if arguments[0] == "use"]


def test_roles_and_users_are_read(program):
    found = {entry.name: entry for entry in cervus.entries()}
    assert list(found) == ["audit", "office", "prod", "user:bare", "user:firm", "user:work"]
    assert (
        found["audit"].how == "with MFA, once for a while" and found["audit"].region == "eu-west-1"
    )
    assert found["prod"].how == "without MFA, asks before switching"
    assert found["prod"].region == "us-east-1" and not found["prod"].has_mfa
    assert found["office"].how == "the sign-in of your company"
    assert found["prod"].without_mfa and not found["office"].without_mfa


@pytest.mark.parametrize(
    "text",
    ["", "[]", "{", '{"roles": []}', '{"roles": {"a": 1}}', "[" * 100_000, '{"identities": 3}'],
    ids=["empty", "list", "cut", "roles-list", "role-number", "deep", "users-number"],
)
def test_a_broken_file_has_no_roles(program, text):
    program.config.write_text(text)
    assert cervus.entries() == []


def test_strange_names_and_regions_are_not_used(program):
    role = {"identity": "work", "arn": "x\n", "region": "--profile", "mfa": "maybe"}
    program.config.write_text(
        json.dumps({"roles": {"--help": role, "A": role, "ok": role}, "identities": {}})
    )
    (only,) = cervus.entries()
    assert (only.name, only.arn, only.region, only.mfa) == ("ok", None, None, "none")


def test_a_role_opens_in_a_session_of_our_own(program):
    cervus.open_role(cervus.entry("cervus:audit"))
    ours = {"CERVUS_SESSION": "s-0a1b2c3d", "CERVUS_SESSION_OWNER": str(os.getpid())}
    assert program.calls[0][0] == ["session", "new"]
    assert program.calls[1][0] == ["use", "audit"]
    assert program.calls[1][1].items() >= ours.items()
    assert os.environ["CERVUS_SESSION"] == "s-0a1b2c3d"


@pytest.mark.parametrize("ends, session", [(1, "s-0a1b2c3d"), (0, "error: no; rm")])
def test_a_refusal_changes_nothing(program, ends, session):
    program.ends, program.session = ends, session
    with pytest.raises(cervus.CervusError):
        cervus.open_role(cervus.entry("cervus:audit"))
    assert os.environ["CERVUS_SESSION"] == "before"


@pytest.mark.parametrize("line", ["aws_access_key_id = AKIAEXAMPLE", "aws_session_token = x"])
def test_other_credentials_in_its_profile_are_refused(program, monkeypatch, tmp_path, line):
    (tmp_path / "keys").write_text(f"[cervus]\n{line}\n")
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(tmp_path / "keys"))
    with pytest.raises(cervus.CervusError, match="other credentials") as error:
        cervus.open_role(cervus.entry("cervus:audit"))
    assert program.calls == [] and "AKIA" not in str(error.value)


def test_a_missing_profile_says_how_to_add_it(program, tmp_path):
    (tmp_path / "config").write_text("[default]\nregion = eu-west-1\n")
    with pytest.raises(cervus.CervusError, match="cervus aws-profile --install"):
        cervus.open_role(cervus.entry("cervus:audit"))


def test_not_installed_and_windows(monkeypatch):
    monkeypatch.setattr(cervus, "runs_here", lambda: False)
    assert cervus.command() is None and cervus.entries() == []
    with pytest.raises(cervus.CervusError, match="WSL"):
        cervus.entry("cervus:audit")
    monkeypatch.setattr(cervus, "runs_here", lambda: True)
    monkeypatch.setattr(cervus, "command", lambda: None)
    with pytest.raises(cervus.CervusError, match="not installed"):
        cervus.entry("cervus:audit")


def test_refused_credentials_are_told_without_its_words(monkeypatch):
    class Session:
        region_name, profile_name = "eu-west-1", "cervus"

        def client(self, *_, **__):
            raise CredentialRetrievalError(provider="custom-process", error_msg="sensitive-marker")

    monkeypatch.setattr(session.boto3, "Session", lambda **_: Session())
    with pytest.raises(SessionError, match="Cervus gave no credentials") as error:
        session.create_scan_context(profile="cervus", region="eu-west-1")
    assert error.value.recovery == "cervus" and "sensitive" not in str(error.value)


def refuse_once(monkeypatch, aws, recovery):
    """AWS lets nobody in the first time."""
    from awsherlock.agent import command

    connect, asked = command.create_scan_context, []

    def first(profile, **options):
        asked.append(profile)
        if len(asked) == 1:
            raise SessionError("No AWS sign-in was found.", recovery=recovery)
        return connect(profile, **options)

    monkeypatch.setattr(command, "create_scan_context", first)
    return asked


@screen()
async def test_from_no_sign_in_to_a_scan(screen, program, aws, monkeypatch):
    asked = refuse_once(monkeypatch, aws, "configuration")
    await screen.enter("/scan iam")
    assert "1 With Cervus, recommended" in words(screen)
    await screen.enter("1")
    assert "Roles in Cervus" in words(screen) and "does not see it" in words(screen)
    await screen.enter("1")
    assert used(program) == ["audit"]
    assert asked == [None, "cervus"]  # The SDK gets the profile of Cervus, not our name for it.
    assert aws.scans == [("eu-west-1", ["iam"])]  # The scan went on by itself.
    assert screen.app.profile == "cervus:audit" and night.setting("profile") == "cervus:audit"


@screen()
async def test_something_else_in_between_starts_no_scan(screen, program, aws, monkeypatch):
    refuse_once(monkeypatch, aws, "configuration")
    await screen.enter("/scan iam")
    await screen.enter("/help")
    await screen.enter("/profile cervus:audit")
    assert aws.scans == [] and "Type /scan to begin" in words(screen)


@screen()
async def test_the_region_of_the_role_is_used(screen, program, aws):
    await screen.enter("/profile cervus:prod")
    await screen.enter("/scan iam")
    assert aws.scans == [("us-east-1", ["iam"])] and used(program) == ["prod"]


@screen()
async def test_a_refused_role_keeps_the_old_one(screen, program, aws):
    program.ends = 1
    await screen.enter("/profile cervus:audit")
    assert "did not switch to audit. Nothing was changed" in words(screen)
    assert screen.app.profile is None and night.setting("profile") is None


@screen()
async def test_ended_credentials_open_the_role_again(screen, program, aws, monkeypatch):
    await screen.enter("/profile cervus:audit")
    refuse_once(monkeypatch, aws, "cervus")
    await screen.enter("/scan iam")
    assert "Cervus asks for what it needs" in words(screen)
    await screen.enter("/scan iam")
    assert used(program) == ["audit", "audit"] and len(aws.scans) == 1


@screen()
async def test_a_question_opens_the_role_before_the_model_is_asked(screen, program, monkeypatch):
    order = []

    class Agent:
        def __init__(self, session, **options):
            pass

        def remember(self, past):
            pass

        def ask(self, question):
            order.append(used(program)[:])
            return Answer("Nothing.", None, 0, 0, "x")

    monkeypatch.setitem(AGENTS, "codex", Agent)
    night.write_setting("profile", "cervus:audit")
    screen.app.use_scope(HarnessApp.kept_profile(), None)
    screen.app.provider = "codex"
    program.ends = 1
    await screen.enter("Which role first?")
    assert order == [] and "did not switch to audit" in words(screen)
    program.ends = 0
    await screen.enter("Which role first?")
    assert order == [["audit", "audit"]]


@screen()
async def test_profiles_lists_both_kinds(screen, program):
    await screen.enter("/profile")
    page = words(screen)
    assert "production us-east-1" in page and "cervus:audit with MFA, once for a while" in page
    assert " cervus no region" not in page and "With Cervus" not in page
    await screen.enter("/profile production")
    assert night.setting("profile") is None and used(program) == []


@screen()
async def test_without_it_the_page_leads_there(screen, aws, monkeypatch):
    monkeypatch.setattr(cervus, "command", lambda: None)
    monkeypatch.setattr(cervus, "runs_here", lambda: True)
    await screen.enter("/profile")
    await screen.enter(str(len(screen.app.items)))
    page = words(screen)
    assert cervus.SITE in page and "beta" in page and "reviewed" in page


@pytest.mark.parametrize("variable, kept", [(None, True), ("cervus", True), ("other", False)])
def test_the_last_role_is_kept_unless_the_terminal_names_one(program, monkeypatch, variable, kept):
    night.write_setting("profile", "cervus:audit")
    if variable:
        monkeypatch.setenv("AWS_PROFILE", variable)
    assert HarnessApp.kept_profile() == ("cervus:audit" if kept else None)
    assert HarnessApp(profile="production").profile == "production"
    program.config.write_text("{}")
    assert HarnessApp.kept_profile() is None


@screen()
async def test_the_role_page_shows_how_somebody_gets_in(screen, program, monkeypatch):
    await screen.enter(f"/open {DEMO}")
    story = next(story for story in screen.app.stories() if story.strong)
    config = json.loads(program.config.read_text())
    config["roles"]["prod"]["arn"] = story.role.resource_arn
    program.config.write_text(json.dumps(config))
    await screen.enter(f"/role {story.name}")
    page = words(screen)
    assert "In Cervus on this computer" in page and "prod, without MFA" in page
    assert "cervus identity mfa-setup bare" in page
    assert "cervus role edit prod --mfa always --confirm" in page


def test_words_of_the_choice(monkeypatch):
    monkeypatch.setattr(cervus, "runs_here", lambda: True)
    monkeypatch.setattr(cervus, "recommended", lambda: False)
    assert views._way(views.SignInItem("cervus"))[0] == "With Cervus"
    monkeypatch.setattr(cervus, "runs_here", lambda: False)
    assert "WSL" in views._way(views.SignInItem("cervus"))[1]


def test_the_terminal_comes_back_after_an_error():
    """Textual does not take it back by itself when the job inside fails."""
    seen = []

    class Page:
        @contextlib.contextmanager
        def suspend(self):
            yield
            seen.append("back")

    def fail():
        raise cervus.CervusError("no")

    with pytest.raises(cervus.CervusError):
        HarnessApp.hand_over(Page(), "words", fail)
    assert seen == ["back"]


@pytest.mark.parametrize("ends", [0, 1])
def test_a_refusal_can_be_read_before_the_page_covers_it(program, monkeypatch, capsys, ends):
    read = []
    terminal = SimpleNamespace(isatty=lambda: True, readline=lambda: read.append("line"))
    monkeypatch.setattr(cervus.sys, "__stdin__", terminal)
    program.ends = ends
    with contextlib.suppress(cervus.CervusError):
        cervus.open_role(cervus.entry("cervus:audit"))
    assert len(read) == ends and ("Press Enter" in capsys.readouterr().out) is bool(ends)
