"""Questions answered by an installed AI program, with stand-ins for Codex, Kiro and Claude Code."""

import json
from pathlib import Path
import signal
import subprocess
import sys
from time import monotonic

import pytest
from typer.testing import CliRunner

from awsherlock.agent import exchange, subscription
from awsherlock.agent.session import AgentError, AgentSession
from awsherlock.agent.subscription import CodexAgent, KiroAgent
from awsherlock.cli import app
from awsherlock.snapshot import read_snapshot

DEMO = Path(__file__).resolve().parents[1] / "examples/demo-investigation-snapshot.json"

# Behaves like `codex`: reads the question from standard input, uses the shared folder that the
# MCP server would use, and prints Codex's JSON events. Its mode is the file next to it.
FAKE = r"""
import json, os, re, subprocess, sys, time
from pathlib import Path

arguments = sys.argv[1:]
here = Path(__file__).parent
mode = (here / "mode").read_text()
if arguments[:2] == ["login", "status"]:
    print({"key": "Logged in using an API key - sk-1", "out": "Not logged in"}.get(
        mode, "Logged in using ChatGPT"), file=sys.stderr)
    sys.exit(mode == "out")
if arguments == ["--version"]:
    print((here / "version").read_text() if (here / "version").exists() else "codex-cli 0.179.0")
    sys.exit()
if mode == "refuses" and any("include_permissions" in part for part in arguments):
    print("unknown setting", file=sys.stderr)
    sys.exit(1)
if arguments[:2] == ["features", "list"]:
    print("shell_tool stable true\nunified_exec stable true\nother stable true")
    sys.exit()

from awsherlock.agent import exchange
from awsherlock.agent.session import AgentSession
from awsherlock.snapshot import read_snapshot

prompt = sys.stdin.read()
folder = Path.cwd()
instructions = folder / "instructions.md"
if instructions.exists():
    (here / "instructions").write_text(instructions.read_text(encoding="utf-8"), encoding="utf-8")
with (here / "calls").open("a", encoding="utf-8") as calls:
    calls.write(json.dumps({"arguments": arguments, "prompt": prompt, "folder": str(folder)}) + "\n")

def event(**values):
    print(json.dumps(values), flush=True)

if mode == "crash":
    sys.exit(3)
if mode == "limit":
    event(type="turn.failed", error={"message": "private detail"})
    sys.exit(1)
if mode == "hang":
    child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
    child.wait()
if mode == "kiro":
    print("\x1b[1m> \x1b[0mRotate it [AWSH-KMS-002].\x1b[0m")
    sys.exit()
session = AgentSession()
exchange.load(session, folder)
if mode == "scan":
    session.add_snapshot(read_snapshot(folder / "scan-1.json"))
    session.get("scan-2")
else:
    session.get("scan-1")
exchange.save(session, folder)
print("not json")
event(type="item.started", item={"type": "mcp_tool_call", "tool": "list_findings",
                                 "arguments": {"scan_id": "scan-1"}})
event(type="item.completed", item={"type": "agent_message", "text": "Looking."})
event(type="item.completed", item={"type": "agent_message", "text": "Fix it [AWSH-KMS-002]."})
event(type="turn.completed", usage={"input_tokens": 1200, "output_tokens": 34})
"""


class Program:
    def __init__(self, folder):
        self.folder = folder
        (folder / "fake.py").write_text(FAKE, encoding="utf-8")
        self.mode("answer")

    def mode(self, name):
        (self.folder / "mode").write_text(name)

    @property
    def calls(self):
        path = self.folder / "calls"
        lines = path.read_text(encoding="utf-8").splitlines() if path.exists() else []
        return [json.loads(line) for line in lines]


@pytest.fixture
def program(tmp_path, monkeypatch):
    fake = Program(tmp_path)
    monkeypatch.setattr(
        subscription, "find_program", lambda name: [sys.executable, str(tmp_path / "fake.py")]
    )
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "do-not-print-me")
    return fake


def demo(**options):
    return AgentSession(snapshot=read_snapshot(DEMO), **options)


def test_codex_answers_from_the_shared_scans(program):
    tools = []
    session = demo()
    agent = CodexAgent(session, on_tool=lambda name, arguments: tools.append((name, arguments)))
    answer = agent.ask("Which key first?")

    assert answer.text == "Fix it [AWSH-KMS-002]." and answer.stopped is None
    assert answer.usage == "ChatGPT plan, 1,234 tokens"
    assert tools == [("list_findings", {"scan_id": "scan-1"})]
    assert session.used_scans() == ["scan-1"] and session.gaps()
    call = program.calls[0]
    assert "Question: Which key first?" in call["prompt"]
    assert not Path(call["folder"]).exists()


def test_codex_gets_only_read_only_tools_and_no_secrets(program):
    CodexAgent(demo()).ask("A private question")
    arguments = program.calls[0]["arguments"]
    line = " ".join(arguments)
    assert arguments[0] == "exec" and arguments[-1] == "-"
    assert {"--ignore-user-config", "--ignore-rules", "--ephemeral"} <= set(arguments)
    assert arguments[arguments.index("--sandbox") + 1] == "read-only"
    disabled = [arguments[i + 1] for i, value in enumerate(arguments) if value == "--disable"]
    assert disabled == ["shell_tool", "unified_exec"]
    assert "web_search='disabled'" in arguments
    assert "mcp_servers.awsherlock.required=true" in arguments
    assert "'--max-scans', '3'" in line and "'-P'" in line
    assert "AWS_SECRET_ACCESS_KEY" in line and "do-not-print-me" not in line
    assert "A private question" not in line


def test_follow_up_questions_include_earlier_answers(program):
    agent = CodexAgent(demo())
    agent.ask("First?")
    agent.ask("Second?")
    prompt = program.calls[1]["prompt"]
    assert "Question: First?\nAnswer: Fix it [AWSH-KMS-002]." in prompt
    assert prompt.endswith("Question: Second?")


def test_scans_made_by_the_program_come_back(program):
    program.mode("scan")
    session = demo()
    CodexAgent(session).ask("Scan again")
    assert list(session.scans) == ["scan-1", "scan-2"] and session.used_scans() == ["scan-2"]


def test_a_failed_program_is_not_an_answer(program):
    agent = CodexAgent(demo())
    program.mode("crash")
    with pytest.raises(AgentError, match="ended without an answer"):
        agent.ask("One?")
    program.mode("limit")
    answer = agent.ask("Two?")
    assert "limit may be reached" in answer.stopped and "private detail" not in answer.stopped
    program.mode("answer")
    agent.ask("Three?")
    assert "One?" not in program.calls[-1]["prompt"]


def test_time_limit_also_stops_what_the_program_started(program, monkeypatch):
    monkeypatch.setattr(subscription, "TIMEOUT", 3)
    agent = CodexAgent(demo())
    program.mode("hang")
    started = monotonic()
    assert agent.ask("Slow?").stopped == "Stopped after 15 minutes."
    assert monotonic() - started < 30
    agent.close()


@pytest.mark.parametrize(
    ("mode", "expected"),
    [("answer", "ChatGPT plan"), ("key", "OpenAI API key, billed by use")],
)
def test_codex_sign_in_says_who_pays(program, mode, expected):
    program.mode(mode)
    assert subscription.codex_plan() == expected


def test_codex_without_a_sign_in_is_explained(program):
    program.mode("out")
    with pytest.raises(AgentError, match="Run codex login"):
        CodexAgent(demo())


def test_kiro_uses_an_agent_without_built_in_tools(program, tmp_path):
    program.mode("kiro")
    agent = KiroAgent(demo(), model="auto")
    answer = agent.ask("Which key?")
    assert answer.text == "Rotate it [AWSH-KMS-002]." and answer.usage == "Kiro plan"
    arguments = program.calls[0]["arguments"]
    assert arguments[:3] == ["chat", "--v3", "--no-interactive"]
    assert "--trust-tools=@awsherlock" in arguments and "--trust-all-tools" not in arguments
    assert arguments[-2:] == ["--model", "auto"] and "Which key?" not in arguments

    agent.command(tmp_path)
    configuration = json.loads((tmp_path / ".kiro/agents/awsherlock.json").read_text())
    assert configuration["tools"] == ["@awsherlock"]
    assert "awsherlock" in (tmp_path / ".kiro/settings/mcp.json").read_text()


@pytest.mark.parametrize("found", [None, ".\\codex.cmd", "codex"])
def test_a_program_in_the_current_folder_is_never_started(monkeypatch, found):
    monkeypatch.setattr("shutil.which", lambda name: found)
    with pytest.raises(AgentError, match="codex was not found"):
        subscription.find_program("codex")


@pytest.mark.parametrize("name", ["a&calc", "a'b", 'a"b', "%PATH%", "a|b", "a\nb"])
def test_unsafe_names_never_reach_a_command_line(program, name):
    with pytest.raises(AgentError, match="cannot be passed on safely"):
        CodexAgent(demo(), model=name)
    with pytest.raises(AgentError, match="cannot be passed on safely"):
        CodexAgent(demo(workflow_root=Path(name))).ask("Hi")
    assert program.calls == []


def test_server_gets_the_same_scope_as_the_session(tmp_path):
    session = AgentSession(
        connect=lambda: pytest.fail("No sign-in before a scan"),
        regions=["eu-west-1", "us-east-1"],
        profile="production",
        expect_account="000000000000",
    )
    line = " ".join(subscription.server_command(session, tmp_path))
    assert "--regions eu-west-1,us-east-1 --profile production" in line
    assert "--expect-account 000000000000" in line and "--max-scans" not in line


def test_claude_code_is_opened_unmodified_with_the_tools(monkeypatch):
    seen = {}

    def start(command, **options):
        config = Path(command[2])
        seen.update(command=command, options=options, config=json.loads(config.read_text()))
        shared = AgentSession()
        exchange.load(shared, config.parent)
        shared.add_snapshot(read_snapshot(DEMO))
        exchange.save(shared, config.parent)
        return subprocess.CompletedProcess(command, 0)

    monkeypatch.setattr(subscription, "find_program", lambda name: [f"/bin/{name}"])
    monkeypatch.setattr("subprocess.run", start)
    before = signal.getsignal(signal.SIGINT)
    session = demo()
    assert subscription.open_claude(session) == 0
    assert signal.getsignal(signal.SIGINT) is before
    assert seen["command"][0] == "/bin/claude" and "-p" not in seen["command"]
    assert seen["options"] == {}
    assert "--session-dir" in seen["config"]["mcpServers"]["awsherlock"]["args"]
    assert list(session.scans) == ["scan-1", "scan-2"]


def test_agent_command_uses_the_plan(program):
    pytest.importorskip("mcp")
    result = CliRunner().invoke(
        app, ["agent", "Which key?", "--provider", "codex", "--snapshot", str(DEMO)]
    )
    assert result.exit_code == 0, result.output
    assert "Fix it" in result.stdout and "ChatGPT plan" in result.stderr


def test_claude_is_not_a_provider():
    result = CliRunner().invoke(app, ["agent", "Hi", "--provider", "claude"])
    assert result.exit_code == 2 and "awsherlock claude" in " ".join(result.output.split())


def test_codex_gets_our_instructions_instead_of_its_own(program):
    CodexAgent(demo()).ask("Which key first?")
    call = program.calls[0]
    settings = [b for a, b in zip(call["arguments"], call["arguments"][1:]) if a == "-c"]
    assert "agents.enabled=false" in settings and "skills.include_instructions=false" in settings
    path = next(s for s in settings if s.startswith("model_instructions_file="))
    # Inside the private folder that is deleted afterwards. macOS has two names for it.
    assert Path(call["folder"]).name in path
    text = (program.folder / "instructions").read_text(encoding="utf-8")
    assert "You are AWSherlock" in text and "Use only the awsherlock tools" in text
    assert "You are AWSherlock" not in call["prompt"]  # Not paid for twice.
    assert "Question: Which key first?" in call["prompt"]


@pytest.mark.parametrize("shown", ["codex-cli 0.150.2", "strange"])
def test_older_codex_keeps_the_instructions_in_the_question(program, shown):
    (program.folder / "version").write_text(shown)
    CodexAgent(demo()).ask("Which key first?")
    call = program.calls[0]
    assert (
        "You are AWSherlock" in call["prompt"] and "agents.enabled=false" not in call["arguments"]
    )


def test_a_refused_setting_does_not_cost_the_answer(program):
    program.mode("refuses")
    agent = CodexAgent(demo())
    assert "Fix it" in agent.ask("One?").text and "Fix it" in agent.ask("Two?").text
    assert [("You are AWSherlock" in call["prompt"]) for call in program.calls] == [True, True]


def test_a_real_failure_is_not_tried_twice(program):
    program.mode("limit")
    answer = CodexAgent(demo()).ask("One?")
    assert "limit" in answer.stopped and len(program.calls) == 1


@pytest.mark.parametrize(
    "mode,agent,expected",
    [
        ("answer", CodexAgent, ["Looking.", "Fix it [AWSH-KMS-002]."]),
        ("kiro", KiroAgent, ["Rotate it [AWSH-KMS-002]."]),
    ],
)
def test_text_is_handed_on_as_soon_as_it_comes(program, mode, agent, expected):
    program.mode(mode)
    seen = []
    assert agent(demo(), on_text=seen.append).ask("Which key?").text == expected[-1]
    assert seen == expected
