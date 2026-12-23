"""`awsherlock agent` output and exit codes, with a scripted agent and no SDK."""

from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace

import pytest
from typer.testing import CliRunner

from awsherlock.agent.answer import Answer
from awsherlock.agent.session import AgentError
from awsherlock.aws.session import SessionError
from awsherlock.cli import app

DEMO = str(Path(__file__).resolve().parents[1] / "examples/demo-investigation-snapshot.json")


@pytest.fixture
def agent(monkeypatch):
    """Replace the SDK-backed loop; record how the command configured it."""
    state = SimpleNamespace(replies=[], questions=[], client=None, options=None)

    class FakeLoop:
        def __init__(self, session, client, **options):
            state.session, state.options = session, options

        def ask(self, question):
            state.questions.append(question)
            state.session.begin_question()
            state.options["on_tool"]("list_findings", {"scan_id": "scan-1"})
            state.session.get("scan-1")
            reply = state.replies.pop(0)
            if isinstance(reply, BaseException):
                raise reply
            text, stopped = reply
            return Answer(text, stopped, turns=2, tokens=1234)

    def create_client(**options):
        state.client = options

    module = SimpleNamespace(
        AgentLoop=FakeLoop,
        create_client=create_client,
        default_model=lambda region: f"model-for-{region}",
    )
    monkeypatch.setitem(sys.modules, "awsherlock.agent.loop", module)
    monkeypatch.setattr("awsherlock.agent.loop", module, raising=False)
    monkeypatch.setattr("importlib.util.find_spec", lambda name: object())
    monkeypatch.setattr(
        "awsherlock.agent.command.create_scan_context",
        lambda *args, **kwargs: pytest.fail("A saved snapshot must not open an AWS session"),
    )
    return state


def run(*arguments, **options):
    base = ["agent", *arguments, "--snapshot", DEMO, "--model-region", "eu-west-1"]
    return CliRunner().invoke(app, base, **options)


def test_answer_gaps_and_progress_use_the_right_streams(agent):
    agent.replies = [("Fix the role [AWSH-LAMBDA-002].", None)]
    result = run("What first?", "--profile", "production")
    assert result.exit_code == 0
    assert "Fix the role [AWSH-LAMBDA-002]." in result.stdout
    assert "Not fully checked:" in result.stdout and "s3" in result.stdout
    assert "Not backed" not in result.stdout
    assert "Reading findings" in result.stderr and "1,234 tokens" in result.stderr
    assert "sent to a model" in result.stderr and "sent to a model" not in result.stdout
    assert agent.client == {"profile": "production", "region": "eu-west-1"}
    assert agent.options["model"] == "model-for-eu-west-1"


def test_invented_finding_is_flagged_by_code(agent):
    agent.replies = [("Your keys are open [AWSH-KMS-002].", None)]
    assert "Not backed by a scan result: AWSH-KMS-002" in run("Keys?").stdout


def test_control_characters_in_an_answer_are_escaped(agent):
    agent.replies = [("Safe\x1b]0;owned\x07 text", None)]
    output = run("Hi").stdout
    assert "\x1b" not in output and "\x07" not in output and "Safe" in output


def test_stopped_answer_and_error_exit_one(agent):
    agent.replies = [("Partial", "Stopped at the limit of 2 model turns.")]
    result = run("Long")
    assert result.exit_code == 1 and "Partial" in result.stdout and "limit" in result.stderr
    agent.replies = [AgentError("Amazon Bedrock denied the request.")]
    result = run("Denied")
    assert result.exit_code == 1 and "Bedrock denied" in result.stderr
    assert "Traceback" not in result.output


def test_conversation_continues_after_an_error_and_ends_on_exit(agent):
    agent.replies = [AgentError("Try later."), ("Second answer", None)]
    result = run(input="first\n\nsecond\nexit\nnever\n")
    assert result.exit_code == 0 and agent.questions == ["first", "second"]
    assert "Try later." in result.stderr and "Second answer" in result.stdout


def test_conversation_ends_at_end_of_input(agent):
    agent.replies = [("Only", None)]
    assert run(input="one\n").exit_code == 0


def test_ctrl_c_exits_130(agent):
    agent.replies = [KeyboardInterrupt()]
    result = run("Slow")
    assert result.exit_code == 130 and "Cancelled" in result.stderr


def test_live_session_scans_only_the_given_regions(agent, monkeypatch):
    seen = []

    def context(profile, **options):
        seen.append((profile, options))
        raise SessionError("AWS SSO session expired.")

    monkeypatch.setattr("awsherlock.agent.command.create_scan_context", context)
    agent.replies = [AgentError("done")]
    CliRunner().invoke(
        app, ["agent", "Hi", "--profile", "prod", "--regions", "eu-west-1,us-east-1"]
    )
    assert seen == []  # Signing in waits for the first scan.
    with pytest.raises(AgentError, match="SSO session expired"):
        agent.session.run_scan(["iam"])
    assert seen == [("prod", {"region": "eu-west-1", "expect_account": None})]
    assert agent.session.regions == ("eu-west-1", "us-east-1")
    assert agent.client["region"] == "eu-west-1"


def test_anthropic_provider_needs_no_bedrock_region(agent):
    agent.replies = [("Hi", None)]
    result = CliRunner().invoke(
        app, ["agent", "Hi", "--snapshot", DEMO, "--provider", "anthropic", "--profile", "prod"]
    )
    assert result.exit_code == 0 and agent.client["region"] is None
    notice = " ".join(result.stderr.split())
    assert "through the Anthropic API." in notice and "Bedrock" not in notice


def test_model_account_can_differ_from_the_scanned_one(agent):
    agent.replies = [("Hi", None)]
    run("Hi", "--profile", "prod", "--model-profile", "ai", "--model", "custom")
    assert agent.client["profile"] == "ai" and agent.options["model"] == "custom"


@pytest.mark.parametrize(
    "arguments",
    [
        ["agent", " "],
        ["agent", "Hi", "--snapshot", DEMO, "--regions", "eu-west-1"],
        ["agent", "Hi", "--regions", "not a region"],
        ["agent", "Hi", "--expect-account", "12"],
        ["agent", "Hi", "--max-turns", "0"],
        ["agent", "Hi", "--provider", "other"],
        ["agent", "Hi", "--provider", "anthropic", "--model-region", "eu-west-1"],
    ],
)
def test_invalid_input_stops_before_any_session(agent, arguments):
    result = CliRunner().invoke(app, arguments)
    assert result.exit_code == 2 and agent.questions == [] and agent.client is None


def test_wrong_snapshot_account_and_missing_file(agent):
    result = run("Hi", "--expect-account", "111111111111")
    assert result.exit_code == 1 and agent.questions == []
    result = CliRunner().invoke(app, ["agent", "Hi", "--snapshot", "missing.json"])
    assert result.exit_code == 1 and "Could not read" in result.stderr


def test_missing_package_shows_the_repair_command(monkeypatch):
    monkeypatch.setattr("importlib.util.find_spec", lambda name: None)
    result = run("Hi")
    assert result.exit_code == 1 and "pipx install --force awsherlock" in result.stderr


def test_other_commands_never_import_the_optional_sdks():
    code = (
        "import sys; from awsherlock.cli import app; import awsherlock.agent.command; "
        "sys.exit(any(name.split('.')[0] in {'anthropic', 'mcp'} for name in sys.modules))"
    )
    assert subprocess.run([sys.executable, "-c", code]).returncode == 0
